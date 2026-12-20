//! IPv4 → IPv6, on the egress of every LAN interface.
//!
//! The IPv4 stack has already routed, filtered and de-masqueraded these
//! packets towards a pool address, whose route points to the interface of
//! the pool's domain. After translation they are delivered
//! straight to the client via a FIB lookup, skipping a second pass through
//! the stack.
//!
//! Translation runs as a flat pipeline of sibling subprograms (classify,
//! translate, forward) sharing a per-CPU [`Ipv4Packet`] record, which keeps
//! the combined BPF stack depth well below the verifier's 512-byte limit.

mod icmp;
mod payload;

use aya_ebpf::{bindings::BPF_NOEXIST, programs::TcContext};
use xlat464_common::{
    checksum::{self, Sum},
    header::{FragmentHeader, IcmpHeader, Ipv4Header, ToIpv6, translate_ipv4_header},
    icmp::Translation,
    maps::{CLAT_GATEWAY_MAC, Counter, DatagramKey, DatagramState, PUNT_TO_IPV6, PuntHeader, datagram_state},
    proto::{
        ETH_P_IP, ETH_P_IPV6, IPPROTO_FRAGMENT, IPPROTO_ICMP, IPPROTO_UDP, IPV6_HLEN, pseudo_header_checksum_offset,
    },
};

pub use self::payload::Payload;
use crate::{
    addresses,
    config::{self, DomainId},
    forward, mapping,
    maps::{PUNTED_DATAGRAMS, Scratchpad},
    outcome::{self, Action, CONTINUE, Failure, Result},
    packet::{Packet, SUM_MAX_LEN},
    slow_path, stats,
};

/// Address offsets in the IPv4 header.
const IPV4_SRC_OFFSET: usize = 12;
const IPV4_DST_OFFSET: usize = 16;
/// UDP checksum field offset.
const UDP_CHECKSUM_OFFSET: usize = 6;

/// The IPv4 packet being translated, as established by [`classify`].
pub struct Ipv4Packet {
    /// The domain whose pool the destination lies in.
    pub domain: DomainId,
    pub header: Ipv4Header,
    pub payload: Payload,
    /// The IPv6 destination: as a NAT64, the client owning the destination
    /// pool address.
    pub client: [u8; 16],
    /// UDP without checksum, which IPv6 requires to be computed.
    pub lacks_udp_checksum: bool,
    /// For ICMP only: the message header and its translation.
    pub icmp: IcmpHeader,
    pub translation: Translation,
    /// For ICMP errors only: the quoted IPv4 header.
    pub quoted: Ipv4Header,
}

enum Kind {
    Transport,
    /// An ICMP error whose RFC 4884 extension the slow path moves.
    IcmpErrorWithExtension,
    /// A fragment of an ICMP message or of a UDP datagram without checksum:
    /// the slow path translates the whole datagram.
    SlowPath,
    IcmpInformational,
    IcmpError,
}

pub fn run(ctx: &mut TcContext) -> Action {
    let (ctx, mut scratchpad) = Scratchpad::of(ctx);
    let Some(pkt) = Packet::on_lan(ctx) else {
        return CONTINUE;
    };
    let Some((domain, slot)) = pool_slot_of(&pkt) else {
        if is_for_clat_gateway(&pkt) {
            return Failure::Drop(Counter::DroppedForeignSource).egress_action();
        }
        return CONTINUE;
    };
    translate(&pkt, domain, slot, &mut scratchpad).unwrap_or_else(Failure::egress_action)
}

/// Domain and slot of an IPv4 packet addressed to a pool of this interface.
/// A pool of another interface is none of this program's business: its
/// route does not point here. This runs for every packet leaving the
/// interface, so it reads as little as possible.
#[inline(always)]
fn pool_slot_of(pkt: &Packet) -> Option<(DomainId, u32)> {
    if pkt.protocol() != ETH_P_IP {
        return None;
    }
    if config::is_clat() {
        // As a CLAT: what this host sends from its CLAT address.
        let src: [u8; 4] = pkt.header(pkt.l3 + IPV4_SRC_OFFSET)?;
        return (src == config::clat_ipv4()).then_some((DomainId::CLAT, 0));
    }
    config::domain_of_pool(u32::from_be_bytes(pkt.header(pkt.l3 + IPV4_DST_OFFSET)?))
        .filter(|(domain, _)| domain.ifindex() == pkt.ifindex())
}

/// Whether an IPv4 packet that is not translated took a CLAT's default
/// route on Ethernet: one the host forwards without masquerading it, or
/// sends from another address than the CLAT's. Its next hop is a
/// placeholder, and a switch floods frames for an unknown address to every
/// port. IPv4 of the network's own, on a dual-stack uplink, has a real next
/// hop and passes. A layer-3 uplink has no link-layer address to tell them
/// apart by, and its packets reach one peer only.
#[inline(always)]
fn is_for_clat_gateway(pkt: &Packet) -> bool {
    config::is_clat()
        && pkt.protocol() == ETH_P_IP
        && pkt.has_ethernet_header()
        && pkt.header(0) == Some(CLAT_GATEWAY_MAC)
}

#[inline(always)]
fn translate(pkt: &Packet, domain: DomainId, slot: u32, scratchpad: &mut Scratchpad) -> Result<Action> {
    let packet = scratchpad.ipv4_packet.get()?;
    packet.domain = domain;
    match classify(pkt, slot, packet)? {
        Kind::SlowPath => return punt(pkt, packet),
        Kind::Transport => translate_transport(pkt, packet)?,
        Kind::IcmpInformational => icmp::translate_informational(pkt, packet)?,
        Kind::IcmpErrorWithExtension => return icmp::punt_error(pkt, packet),
        Kind::IcmpError => icmp::translate_error(pkt, packet, &mut scratchpad.ipv6_rewrite)?,
    }
    forward::to_client(pkt, pkt.ifindex())
}

/// Validates the packet and records what the translation needs. Does not
/// modify the packet.
#[inline(never)]
fn classify(pkt: &Packet, slot: u32, packet: &mut Ipv4Packet) -> Result<Kind> {
    packet.header = Ipv4Header::from_bytes(&pkt.header(pkt.l3).ok_or(Failure::MALFORMED)?);
    packet.payload = Payload::parse(pkt, &packet.header)?;
    packet.client = addresses::ipv6_destination(packet.header.dst, packet.domain, slot)?;
    if needs_whole_datagram(pkt, &packet.header, &packet.payload)? {
        return Ok(Kind::SlowPath);
    }
    if packet.payload.protocol != IPPROTO_ICMP {
        packet.lacks_udp_checksum = lacks_udp_checksum(pkt, &packet.payload)?;
        return Ok(Kind::Transport);
    }
    if !icmp::classify(pkt, packet)? {
        return Ok(Kind::IcmpInformational);
    }
    if icmp::has_movable_extension(packet) { Ok(Kind::IcmpErrorWithExtension) } else { Ok(Kind::IcmpError) }
}

/// TCP, UDP and any other non-ICMP payload.
#[inline(never)]
fn translate_transport(pkt: &Packet, packet: &Ipv4Packet) -> Result<()> {
    let ipv4 = &packet.header;
    let payload = &packet.payload;
    let protocol = payload.protocol;
    let src = addresses::ipv6_source(ipv4.src, packet.domain);
    let ipv6 = translate_ipv4_header(
        ipv4,
        &ToIpv6 {
            src: &src,
            dst: &packet.client,
            next_header: if payload.fragment.is_some() { IPPROTO_FRAGMENT } else { protocol },
            payload_len: payload.len + payload.fragment_header_len(),
        },
    );

    pkt.replace_headers(ETH_P_IPV6, payload.header_len, IPV6_HLEN + payload.fragment_header_len())?;
    pkt.store(pkt.l3, &ipv6)?;
    if let Some(fragment) = payload.fragment {
        // RFC 7915 §4.1: IPv4 fragments carry their fields in a Fragment header.
        pkt.store(pkt.l3 + IPV6_HLEN, &FragmentHeader::new(protocol, fragment))?;
    }

    let transport = pkt.l3 + IPV6_HLEN + payload.fragment_header_len();
    if packet.lacks_udp_checksum {
        let pseudo = checksum::ipv6_pseudo_header(&src, &packet.client, IPPROTO_UDP, payload.len as u32);
        store_udp_checksum(pkt, transport, payload.len, pseudo)?;
    } else if payload.has_transport_header()
        && let Some(offset) = pseudo_header_checksum_offset(protocol)
    {
        let delta = checksum::address_delta(&ipv4.src, &ipv4.dst, &src, &packet.client);
        pkt.update_l4_checksum(transport + offset, delta, protocol == IPPROTO_UDP)?;
    }
    stats::count(Counter::TranslatedToIpv6);
    Ok(())
}

/// Gives the packet to the slow path, with its IPv6 addresses.
#[inline(never)]
fn punt(pkt: &Packet, packet: &Ipv4Packet) -> Result<Action> {
    let header = PuntHeader {
        direction: PUNT_TO_IPV6,
        src: addresses::ipv6_source(packet.header.src, packet.domain),
        dst: packet.client,
        ..PuntHeader::default()
    };
    slow_path::punt(pkt, &header)?;
    Ok(outcome::consumed_on_egress())
}

/// Whether the slow path must translate the packet: a fragment of an ICMP
/// message, or UDP whose checksum the data path cannot provide.
#[inline(always)]
fn needs_whole_datagram(pkt: &Packet, ipv4: &Ipv4Header, payload: &Payload) -> Result<bool> {
    match payload.protocol {
        IPPROTO_ICMP => Ok(payload.fragment.is_some()),
        IPPROTO_UDP => udp_needs_whole_datagram(pkt, ipv4, payload),
        _ => Ok(false),
    }
}

/// UDP without checksum needs one computed over the whole datagram: in the
/// data path for unfragmented datagrams up to [`SUM_MAX_LEN`], in the slow
/// path otherwise.
///
/// Whether a fragmented datagram has a checksum is known from its first
/// fragment only, while fragments may arrive in any order. The decision is
/// therefore recorded per datagram: a later fragment arriving first is held
/// by the slow path (`HELD`, inserted atomically), and the first fragment
/// then follows it there whatever its checksum. Otherwise the first fragment
/// decides, replacing any state left by an earlier datagram with the same
/// identification. Receive-side scaling hashes fragments by addresses only,
/// so the fragments of one datagram are handled on one CPU, one at a time.
#[inline(always)]
fn udp_needs_whole_datagram(pkt: &Packet, ipv4: &Ipv4Header, payload: &Payload) -> Result<bool> {
    let Some(fragment) = payload.fragment else {
        if payload.len <= SUM_MAX_LEN || !has_zero_udp_checksum(pkt, payload)? {
            return Ok(false);
        }
        // A GSO aggregate holds several datagrams under one header.
        return if pkt.is_gso() { Err(Failure::UNSUPPORTED) } else { Ok(true) };
    };
    let key = DatagramKey { src: ipv4.src, dst: ipv4.dst, id: ipv4.id, protocol: IPPROTO_UDP, padding: 0 };
    let now = mapping::now_ns();
    let current = datagram_state(&key, now);
    if fragment.is_first() {
        let slow = current == Some(datagram_state::HELD) || has_zero_udp_checksum(pkt, payload)?;
        let state = if slow { datagram_state::SLOW } else { datagram_state::FAST };
        PUNTED_DATAGRAMS.insert(&key, &DatagramState::new(state, now), 0).map_err(|_| Failure::INTERNAL)?;
        return Ok(slow);
    }
    match current {
        Some(state) => Ok(state != datagram_state::FAST),
        None => {
            let held = DatagramState::new(datagram_state::HELD, now);
            if PUNTED_DATAGRAMS.insert(&key, &held, BPF_NOEXIST as u64).is_err() {
                // A stale entry, or the first fragment just decided.
                if let Some(state) = datagram_state(&key, now) {
                    return Ok(state != datagram_state::FAST);
                }
                PUNTED_DATAGRAMS.insert(&key, &held, 0).map_err(|_| Failure::INTERNAL)?;
            }
            Ok(true)
        }
    }
}

/// How the datagram's fragments are translated, if that is decided and the
/// decision is recent enough to concern this datagram.
#[inline(always)]
fn datagram_state(key: &DatagramKey, now: u64) -> Option<u32> {
    // SAFETY: the value is copied out at once.
    unsafe { PUNTED_DATAGRAMS.get(key) }.and_then(|state| state.current(now))
}

#[inline(always)]
fn has_zero_udp_checksum(pkt: &Packet, payload: &Payload) -> Result<bool> {
    if !payload.has_transport_header() {
        return Ok(false);
    }
    let checksum: [u8; 2] = pkt.load(payload.offset + UDP_CHECKSUM_OFFSET)?;
    Ok(checksum == [0, 0])
}

/// IPv4 UDP may omit its checksum; IPv6 UDP may not (RFC 7915 §4.5).
/// Fragmented datagrams without checksum are the slow path's.
#[inline(always)]
fn lacks_udp_checksum(pkt: &Packet, payload: &Payload) -> Result<bool> {
    if payload.protocol != IPPROTO_UDP || !has_zero_udp_checksum(pkt, payload)? {
        return Ok(false);
    }
    if payload.len > SUM_MAX_LEN {
        return Err(Failure::UNSUPPORTED);
    }
    Ok(true)
}

#[inline(always)]
fn store_udp_checksum(pkt: &Packet, offset: usize, len: usize, pseudo_header: Sum) -> Result<()> {
    pkt.linearize()?;
    let sum = pkt.sum(offset, len)?.add(pseudo_header);
    pkt.store(offset + UDP_CHECKSUM_OFFSET, &sum.udp_checksum().to_be_bytes())
}
