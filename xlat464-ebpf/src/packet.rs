//! Packet access and restructuring on top of the TC context.
//!
//! # Keeping `skb->csum` consistent
//!
//! With `CHECKSUM_COMPLETE`, the kernel caches the sum of everything from the
//! network header onwards. Every modification has to keep it accurate,
//! otherwise conntrack recomputes the checksum in software and logs
//! "hw csum failure". The rules followed here are:
//!
//! * bytes at or after the network header are written with
//!   `BPF_F_RECOMPUTE_CSUM` ([`Packet::store`]);
//! * link-layer bytes are written without it ([`Packet::store_l2`]);
//! * transport checksums that only change because of the pseudo-header are
//!   updated with `BPF_F_PSEUDO_HDR` ([`Packet::update_l4_checksum`]), which
//!   also handles `CHECKSUM_PARTIAL` (GRO/GSO) packets correctly;
//! * header bytes added or removed by the kernel helpers are accounted for by
//!   the kernel itself.

use core::ptr;

use aya_ebpf::{
    EbpfContext as _,
    bindings::{
        __sk_buff, BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR, BPF_F_RECOMPUTE_CSUM, bpf_adj_room_mode::BPF_ADJ_ROOM_NET,
    },
    helpers::bpf_csum_diff,
    programs::TcContext,
};
use xlat464_common::{
    checksum::Sum,
    proto::{ETH_HLEN, ETH_P_IPV6, IPV4_HLEN, IPV6_HLEN},
};

use crate::{
    config,
    outcome::{Failure, OrInternal as _, Result},
};

/// Offset of the EtherType inside the Ethernet header.
const ETHER_TYPE_OFFSET: usize = 12;

const IP_HEADER_DIFFERENCE: usize = IPV6_HLEN - IPV4_HLEN;

/// [`Packet::sum`] processes blocks of this size with one helper call each.
const SUM_BLOCK: usize = 256;
const SUM_MAX_BLOCKS: usize = 36;
/// Longest range [`Packet::sum`] accepts (covers 9000-byte jumbo frames).
pub const SUM_MAX_LEN: usize = SUM_BLOCK * SUM_MAX_BLOCKS;

/// `skb->protocol`: the EtherType of the network header, also on layer-3
/// devices. It costs nothing to read, so the programs look at it first.
#[inline(always)]
pub fn protocol_of(ctx: &TcContext) -> u16 {
    // SAFETY: the context pointer is the `__sk_buff` handed to the program,
    // valid for as long as the program runs.
    u16::from_be(unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).protocol } as u16)
}

pub struct Packet<'a> {
    ctx: &'a TcContext,
    /// Offset of the network header: the link-layer header's length.
    pub l3: usize,
}

impl<'a> Packet<'a> {
    /// A packet on one of the configured LAN interfaces, whose link-layer
    /// header length depends on the interface. `None` on any other.
    #[inline(always)]
    pub fn on_lan(ctx: &'a TcContext) -> Option<Self> {
        // SAFETY: the context pointer is the `__sk_buff` handed to the
        // program, valid for as long as the program runs.
        let ifindex = unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).ifindex };
        Some(Self { ctx, l3: config::link_header_len_of(ifindex)? })
    }

    /// A packet on another interface than the LANs, with the given
    /// link-layer header length.
    #[inline(always)]
    pub fn with_link_header(ctx: &'a TcContext, l3: usize) -> Self {
        Self { ctx, l3 }
    }

    /// `skb->protocol`: the EtherType of the network header, also on
    /// layer-3 devices.
    #[inline(always)]
    pub fn protocol(&self) -> u16 {
        protocol_of(self.ctx)
    }

    /// Whether the packet is a GSO aggregate of several segments.
    #[inline(always)]
    pub fn is_gso(&self) -> bool {
        self.skb().gso_size != 0
    }

    /// Whether the packet carries an Ethernet header.
    #[inline(always)]
    pub fn has_ethernet_header(&self) -> bool {
        self.l3 == ETH_HLEN
    }

    #[inline(always)]
    pub fn ctx(&self) -> &TcContext {
        self.ctx
    }

    /// Length from the link-layer header to the end of the packet.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.ctx.len() as usize
    }

    /// Index of the interface the packet is being processed on.
    #[inline(always)]
    pub fn ifindex(&self) -> u32 {
        self.skb().ifindex
    }

    /// The context fields the aya wrapper has no accessor for.
    #[inline(always)]
    fn skb(&self) -> &__sk_buff {
        // SAFETY: the context pointer is the `__sk_buff` handed to the
        // program, valid for as long as the program runs.
        unsafe { &*self.ctx.as_ptr().cast::<__sk_buff>() }
    }

    /// Reads `N` header bytes at a constant offset through direct packet
    /// access. Headers that are not in the linear part yet are pulled in
    /// first.
    #[inline(always)]
    pub fn header<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let end = offset + N;
        if self.ctx.data() + end > self.ctx.data_end() {
            self.ctx.pull_data(end as u32).ok()?;
        }
        let start = self.ctx.data();
        if start + end > self.ctx.data_end() {
            return None;
        }
        // SAFETY: `N` bytes are inside the packet (checked above), and any
        // bytes are a valid `[u8; N]`, which has no alignment.
        Some(unsafe { ptr::read((start + offset) as *const [u8; N]) })
    }

    /// Copies a value from any offset, including non-linear data.
    #[inline(always)]
    pub fn load<T: Copy>(&self, offset: usize) -> Result<T> {
        self.ctx.load(offset).map_err(|_| Failure::MALFORMED)
    }

    /// Writes bytes at or after the network header.
    #[inline(always)]
    pub fn store<T>(&self, offset: usize, value: &T) -> Result<()> {
        self.ctx.store(offset, value, BPF_F_RECOMPUTE_CSUM as u64).or_internal()
    }

    /// Writes link-layer bytes, which `skb->csum` does not cover.
    #[inline(always)]
    pub fn store_l2<T>(&self, offset: usize, value: &T) -> Result<()> {
        self.ctx.store(offset, value, 0).or_internal()
    }

    /// Switches the packet to `ether_type` (IPv4 or IPv6) and resizes the
    /// header region at the start of the network header from `old_len` to
    /// `new_len` bytes. Everything after the region is preserved; the region
    /// itself must be overwritten by the caller.
    ///
    /// `bpf_skb_change_proto` adds or removes the 20-byte IPv4/IPv6
    /// difference at the start of the network header (and fixes up GSO
    /// metadata); `bpf_skb_adjust_room` then adds or removes the remainder
    /// right after the new base header. `new_len` is never shorter than that
    /// base header, so removed bytes always lie inside the region.
    ///
    /// An IPv6 packet's Ethernet header is left to `forward::to_client`,
    /// which every such packet goes through and which writes or replaces
    /// the whole of it: one helper call per packet less.
    #[inline(always)]
    pub fn replace_headers(&self, ether_type: u16, old_len: usize, new_len: usize) -> Result<()> {
        self.ctx.change_proto(ether_type.to_be(), 0).or_internal()?;
        if ether_type != ETH_P_IPV6 && self.has_ethernet_header() {
            self.store_l2(ETHER_TYPE_OFFSET, &ether_type.to_be_bytes())?;
        }
        let switched_len =
            if ether_type == ETH_P_IPV6 { old_len + IP_HEADER_DIFFERENCE } else { old_len - IP_HEADER_DIFFERENCE };
        let delta = new_len as i32 - switched_len as i32;
        if delta == 0 {
            return Ok(());
        }
        self.ctx.adjust_room(delta, BPF_ADJ_ROOM_NET, 0).or_internal()
    }

    /// Trims or extends the packet to `len` bytes (link layer included).
    #[inline(always)]
    pub fn resize(&self, len: usize) -> Result<()> {
        if len == self.len() {
            return Ok(());
        }
        self.ctx.change_tail(len as u32, 0).or_internal()
    }

    /// Makes the whole packet available to direct access.
    #[inline(always)]
    pub fn linearize(&self) -> Result<()> {
        self.ctx.pull_data(0).or_internal()
    }

    /// Applies a pseudo-header change to the transport checksum at `offset`.
    /// A zero UDP checksum ("none") is left alone.
    #[inline(always)]
    pub fn update_l4_checksum(&self, offset: usize, delta: Sum, is_udp: bool) -> Result<()> {
        let mut flags = BPF_F_PSEUDO_HDR as u64;
        if is_udp {
            flags |= BPF_F_MARK_MANGLED_0 as u64;
        }
        self.ctx.l4_csum_replace(offset, 0, delta.to_kernel() as u64, flags).or_internal()
    }

    /// One's-complement sum of `len` bytes at `offset`. Requires a linear
    /// packet (see [`Packet::linearize`]); callers check `len` against
    /// [`SUM_MAX_LEN`] before they modify the packet.
    #[inline(always)]
    pub fn sum(&self, offset: usize, len: usize) -> Result<Sum> {
        if len > SUM_MAX_LEN {
            return Err(Failure::INTERNAL);
        }
        let end = offset + len;
        let mut pos = offset;
        let mut wsum = 0u32;
        for _ in 0..SUM_MAX_BLOCKS {
            if pos + SUM_BLOCK > end {
                break;
            }
            wsum = self.sum_block::<SUM_BLOCK>(pos, wsum)?;
            pos += SUM_BLOCK;
        }
        for _ in 0..SUM_BLOCK / 4 {
            if pos + 4 > end {
                break;
            }
            wsum = self.sum_block::<4>(pos, wsum)?;
            pos += 4;
        }
        // `pos - offset` is a multiple of 4, so word alignment is preserved.
        let mut sum = Sum::from_kernel(wsum);
        if pos + 2 <= end {
            sum = sum.add_word(u16::from_be_bytes(self.load(pos)?));
            pos += 2;
        }
        if pos < end {
            sum = sum.add_word((self.load::<u8>(pos)? as u16) << 8);
        }
        Ok(sum)
    }

    #[inline(always)]
    fn sum_block<const N: usize>(&self, pos: usize, seed: u32) -> Result<u32> {
        let block = self.ctx.data() + pos;
        if block + N > self.ctx.data_end() {
            return Err(Failure::MALFORMED);
        }
        // SAFETY: `block..block + N` lies inside the packet (checked above).
        let wsum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, block as *mut u32, N as u32, seed) };
        if wsum < 0 { Err(Failure::INTERNAL) } else { Ok(wsum as u32) }
    }
}
