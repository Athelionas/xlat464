//! Delivery of translated IPv6 packets: to the client, or as a CLAT to the
//! network.

use core::{
    mem::{MaybeUninit, size_of, zeroed},
    ptr::null_mut,
};

use aya_ebpf::{
    EbpfContext as _,
    bindings::{
        BPF_FIB_LKUP_RET_FRAG_NEEDED, BPF_FIB_LKUP_RET_NO_NEIGH, BPF_FIB_LKUP_RET_SUCCESS, bpf_fib_lookup as FibLookup,
        bpf_redir_neigh as RedirectNeighbour,
    },
    helpers::{bpf_fib_lookup, bpf_redirect_neigh},
};
use xlat464_common::{
    maps::Counter,
    proto::{AF_INET6, ETH_P_IPV6},
};

use crate::{
    config,
    outcome::{Action, CONTINUE, Failure, Result, redirect},
    packet::Packet,
};

/// The lookup parameters, aligned for [`clear`].
#[repr(C, align(8))]
struct Aligned<T>(T);

/// Clears the lookup parameters in place. The compiler clears a structure
/// of this size by calling a `memset` that loops over single bytes, for
/// every packet; volatile writes keep it to one store per eight bytes.
#[inline(always)]
fn clear(parameters: &mut MaybeUninit<Aligned<FibLookup>>) -> &mut FibLookup {
    const WORDS: usize = size_of::<Aligned<FibLookup>>() / size_of::<u64>();
    const { assert!(size_of::<Aligned<FibLookup>>() == WORDS * size_of::<u64>()) };
    let words = parameters.as_mut_ptr().cast::<u64>();
    for index in 0..WORDS {
        // SAFETY: inside the structure, which is aligned to eight bytes.
        unsafe { words.add(index).write_volatile(0) };
    }
    // SAFETY: every byte is written, and all-zero is a valid value of this
    // plain C struct.
    unsafe { &mut parameters.assume_init_mut().0 }
}

/// An Ethernet header, as [`to_client`] writes it in one helper call.
#[repr(C)]
struct EthernetHeader {
    addresses: [[u8; 6]; 2],
    ether_type: [u8; 2],
}

/// Offsets inside the IPv6 header.
const NEXT_HEADER_OFFSET: usize = 6;
const SRC_OFFSET: usize = 8;
const DST_OFFSET: usize = 24;

/// Looks up the route to the (already translated) packet's destination and
/// sends it out of LAN interface `interface`: the one its pool is routed to,
/// whose packets have a link-layer header of `link_header_len` bytes.
/// The egress program is already there; the slow path's packets come from
/// the TAP device.
///
/// A client that is not reached through that interface gets nothing: the
/// IPv4 stack has routed and filtered the packet for `interface`, and the
/// translator must not deliver it elsewhere behind the firewall's back.
///
/// * To a layer-3 interface the packet is sent as it is. The kernel removes
///   the TAP device's Ethernet header when it redirects to a device without
///   one.
/// * To an Ethernet interface with a resolved neighbour, the Ethernet header
///   is written here, EtherType included (`Packet::replace_headers` leaves
///   it to this function); staying on the current interface then needs no
///   redirect at all. Unresolved neighbours are left to the kernel's
///   neighbour subsystem, which writes the header itself.
///
/// Lookup with a zero `tot_len` lets the kernel check the MTU GSO-aware.
///
/// As a CLAT, `interface` is the uplink and the packet goes to the network.
/// The lookup helper serves only interfaces that forward, which a host's do
/// not, and must not be made to: forwarding changes how a host treats
/// router advertisements. The kernel's output path routes the packet through
/// the uplink and resolves the next hop instead.
#[inline(never)]
pub fn to_client(pkt: &Packet, interface: u32, link_header_len: usize) -> Result<Action> {
    if config::is_clat() {
        if link_header_len == 0 {
            return Ok(send_on(pkt.ifindex(), interface));
        }
        // SAFETY: without a next hop the helper takes no parameters.
        return Ok(unsafe { bpf_redirect_neigh(interface, null_mut(), 0, 0) } as Action);
    }
    let [next_header] = pkt.header(pkt.l3 + NEXT_HEADER_OFFSET).ok_or(Failure::INTERNAL)?;
    let mut parameters = MaybeUninit::uninit();
    let params = clear(&mut parameters);
    params.family = AF_INET6;
    params.l4_protocol = next_header;
    params.ifindex = interface;
    params.__bindgen_anon_3.ipv6_src = address_words(pkt.header(pkt.l3 + SRC_OFFSET).ok_or(Failure::INTERNAL)?);
    params.__bindgen_anon_4.ipv6_dst = address_words(pkt.header(pkt.l3 + DST_OFFSET).ok_or(Failure::INTERNAL)?);

    // SAFETY: `params` is a valid, correctly sized lookup structure.
    let result = unsafe { bpf_fib_lookup(pkt.ctx().as_ptr(), params, size_of::<FibLookup>() as i32, 0) } as u32;
    let resolved = match result {
        BPF_FIB_LKUP_RET_SUCCESS => true,
        BPF_FIB_LKUP_RET_NO_NEIGH => false,
        BPF_FIB_LKUP_RET_FRAG_NEEDED => return Err(Failure::Drop(Counter::DroppedTooBig)),
        _ => return Err(Failure::Drop(Counter::DroppedNoRoute)),
    };
    if params.ifindex != interface {
        return Err(Failure::Drop(Counter::DroppedNoRoute));
    }
    if link_header_len == 0 {
        // Layer-3 devices have no neighbours to resolve: a missing entry
        // only means the kernel has not sent anything there itself yet.
        return Ok(send_on(pkt.ifindex(), interface));
    }
    if !pkt.has_ethernet_header() {
        return Err(Failure::INTERNAL);
    }
    if resolved {
        // SAFETY: a successful lookup fills in the MAC addresses.
        let macs = unsafe { params.__bindgen_anon_6.__bindgen_anon_2 };
        let header = EthernetHeader { addresses: [macs.dmac, macs.smac], ether_type: ETH_P_IPV6.to_be_bytes() };
        pkt.store_l2(0, &header)?;
        return Ok(send_on(pkt.ifindex(), interface));
    }
    // SAFETY: plain C struct for which all-zero is a valid value.
    let mut next_hop: RedirectNeighbour = unsafe { zeroed() };
    next_hop.nh_family = AF_INET6 as u32;
    // SAFETY: on NO_NEIGH the kernel stored the next hop in `ipv6_dst`.
    next_hop.__bindgen_anon_1.ipv6_nh = unsafe { params.__bindgen_anon_4.ipv6_dst };
    // SAFETY: `next_hop` is a valid, correctly sized structure.
    Ok(unsafe { bpf_redirect_neigh(interface, &mut next_hop, size_of::<RedirectNeighbour>() as i32, 0) } as Action)
}

/// Transmits on `target`: unchanged if that is the current interface.
#[inline(always)]
fn send_on(current: u32, target: u32) -> Action {
    if target == current { CONTINUE } else { redirect(target, 0) }
}

/// An IPv6 address as the kernel's `__be32[4]`: the bytes in wire order.
#[inline(always)]
fn address_words(address: [u8; 16]) -> [u32; 4] {
    let (words, _) = address.as_chunks::<4>();
    [0, 1, 2, 3].map(|index| u32::from_ne_bytes(words[index]))
}
