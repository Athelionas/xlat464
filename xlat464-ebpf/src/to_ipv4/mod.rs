//! IPv6 → IPv4, on the ingress of every LAN interface.
//!
//! Translated packets continue up the stack as IPv4, so routing, conntrack,
//! the firewall and masquerading apply to them like to any other IPv4 packet.
//!
//! Translation runs as two sibling subprograms (classify, translate) sharing
//! a per-CPU [`Ipv6Packet`] record, which keeps the combined BPF stack depth
//! well below the verifier's 512-byte limit.

mod icmp;
mod payload;

use aya_ebpf::{helpers::bpf_get_prandom_u32, programs::TcContext};
use xlat464_common::{
    checksum,
    header::{Fragment, IcmpHeader, Ipv4Header, Ipv6Header, ToIpv4, may_be_fragmented, translate_ipv6_header},
    icmp::Translation,
    maps::{Counter, Domain, PUNT_TO_IPV4, PuntHeader},
    proto::{ETH_P_IP, ETH_P_IPV6, IPPROTO_ICMPV6, IPPROTO_UDP, IPV4_HLEN, IPV6_HLEN, pseudo_header_checksum_offset},
};

pub use self::payload::Payload;
use crate::{
    addresses, config,
    maps::Scratchpad,
    outcome::{Action, CONTINUE, Failure, Result, SHOT},
    packet::{self, Packet},
    slow_path, stats,
};

/// Destination address offset in the IPv6 header.
const IPV6_DST_OFFSET: usize = 24;

/// The IPv6 packet being translated, as established by [`classify`].
pub struct Ipv6Packet {
    /// The domain whose prefix the destination lies in.
    pub domain: Domain,
    pub header: Ipv6Header,
    pub payload: Payload,
    /// The IPv4 address embedded in the destination.
    pub dst: [u8; 4],
    /// For ICMPv6 only: the message header and its translation.
    pub icmp: IcmpHeader,
    pub translation: Translation,
    /// For ICMPv6 errors only: the quoted IPv6 header.
    pub quoted: Ipv6Header,
}

enum Kind {
    Transport,
    /// An ICMP error whose RFC 4884 extension the slow path moves.
    IcmpErrorWithExtension,
    /// Fragmented ICMPv6: the slow path translates the whole message.
    SlowPath,
    IcmpInformational,
    IcmpError,
}

pub fn run(ctx: &mut TcContext) -> Action {
    let (ctx, mut scratchpad) = Scratchpad::of(ctx);
    if packet::protocol_of(ctx) != ETH_P_IPV6 {
        return CONTINUE;
    }
    let Some(pkt) = Packet::on_lan(ctx) else {
        return CONTINUE;
    };
    let Some(domain) = domain_of_destination(&pkt) else {
        return CONTINUE;
    };
    translate(&pkt, domain, &mut scratchpad).unwrap_or_else(Failure::ingress_action)
}

/// The domain of an IPv6 packet addressed to a NAT64 prefix that is served
/// on the interface it arrived on. This runs for
/// every packet entering the interface, so it reads as little as possible.
#[inline(always)]
fn domain_of_destination(pkt: &Packet) -> Option<&'static Domain> {
    let dst = pkt.header(pkt.l3 + IPV6_DST_OFFSET)?;
    if config::is_clat() {
        // As a CLAT: what is addressed to the CLAT address.
        return if dst == config::clat_ipv6() { config::clat_domain() } else { None };
    }
    config::domain_of_prefix(pkt.ifindex(), &dst)
}

#[inline(always)]
fn translate(pkt: &Packet, domain: &Domain, scratchpad: &mut Scratchpad) -> Result<Action> {
    let packet = scratchpad.ipv6_packet.get()?;
    packet.domain = *domain;
    match classify(pkt, packet)? {
        Kind::SlowPath => return punt(pkt, packet),
        Kind::Transport => translate_transport(pkt, packet),
        Kind::IcmpInformational => icmp::translate_informational(pkt, packet),
        Kind::IcmpErrorWithExtension => return icmp::punt_error(pkt, packet),
        Kind::IcmpError => icmp::translate_error(pkt, packet, &mut scratchpad.ipv4_rewrite),
    }?;
    Ok(CONTINUE)
}

/// Validates the packet and records what the translation needs. Does not
/// modify the packet.
#[inline(never)]
fn classify(pkt: &Packet, packet: &mut Ipv6Packet) -> Result<Kind> {
    packet.header = Ipv6Header::from_bytes(&pkt.header(pkt.l3).ok_or(Failure::MALFORMED)?);
    if packet.header.version() != 6 {
        return Err(Failure::MALFORMED);
    }
    packet.payload = Payload::parse(pkt, &packet.header)?;
    packet.dst = addresses::ipv4_destination(&packet.header.dst, &packet.domain)?;
    if packet.payload.protocol != IPPROTO_ICMPV6 {
        return Ok(Kind::Transport);
    }
    if packet.payload.is_fragmented() {
        return Ok(Kind::SlowPath);
    }
    if !icmp::classify(pkt, packet)? {
        return Ok(Kind::IcmpInformational);
    }
    if icmp::has_movable_extension(packet) { Ok(Kind::IcmpErrorWithExtension) } else { Ok(Kind::IcmpError) }
}

/// Gives the packet to the slow path, with the client's pool address.
#[inline(never)]
fn punt(pkt: &Packet, packet: &Ipv6Packet) -> Result<Action> {
    let src = addresses::ipv4_source(&packet.header.src, &packet.domain)?;
    let mut header = PuntHeader { direction: PUNT_TO_IPV4, ..PuntHeader::default() };
    header.src[..4].copy_from_slice(&src);
    header.dst[..4].copy_from_slice(&packet.dst);
    slow_path::punt(pkt, &header)?;
    Ok(SHOT)
}

/// TCP, UDP and any other non-ICMP payload.
#[inline(never)]
fn translate_transport(pkt: &Packet, packet: &Ipv6Packet) -> Result<()> {
    let ipv6 = &packet.header;
    let payload = &packet.payload;
    let src = addresses::ipv4_source(&ipv6.src, &packet.domain)?;
    let ipv4 = translate_ipv6_header(
        ipv6,
        &ToIpv4 {
            src,
            dst: packet.dst,
            protocol: payload.protocol,
            payload_len: payload.len,
            fragment: payload.fragment,
            random_id: random_id(payload.fragment, payload.len),
        },
    );
    replace_ipv6_headers(pkt, &ipv4, payload.extension_len)?;

    if payload.has_transport_header()
        && let Some(offset) = pseudo_header_checksum_offset(payload.protocol)
    {
        let delta = checksum::address_delta(&ipv6.src, &ipv6.dst, &src, &packet.dst);
        pkt.update_l4_checksum(pkt.l3 + IPV4_HLEN + offset, delta, payload.protocol == IPPROTO_UDP)?;
    }
    stats::count(Counter::TranslatedToIpv4);
    Ok(())
}

/// Replaces the IPv6 header and its extension headers by `ipv4`.
#[inline(always)]
fn replace_ipv6_headers(pkt: &Packet, ipv4: &Ipv4Header, extension_len: usize) -> Result<()> {
    pkt.replace_headers(ETH_P_IP, IPV6_HLEN + extension_len, IPV4_HLEN)?;
    pkt.store(pkt.l3, ipv4)
}

/// Identification for an IPv4 packet that routers may fragment. Fragments
/// keep their own, and larger packets are sent with DF set: the common case,
/// which is spared the helper call.
#[inline(always)]
fn random_id(fragment: Option<Fragment>, payload_len: usize) -> u16 {
    if fragment.is_some() || !may_be_fragmented(payload_len) {
        return 0;
    }
    // SAFETY: helper without preconditions.
    unsafe { bpf_get_prandom_u32() as u16 }
}
