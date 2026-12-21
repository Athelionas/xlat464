//! ICMPv4 → ICMPv6 (RFC 7915 §4.2, §4.3).

use xlat464_common::{
    checksum,
    header::{IcmpHeader, Ipv6Header, ToIpv6, ipv6_next_header_for, translate_ipv4_header},
    icmp::{self, Class, PseudoHeader},
    maps::{Counter, PUNT_TO_IPV6, PuntHeader},
    proto::{ETH_P_IPV6, ICMP_HLEN, IPPROTO_ICMPV6, IPV4_HLEN, IPV6_HLEN, IPV6_MIN_MTU},
};

use super::Ipv4Packet;
use crate::{
    addresses,
    icmp_error::{self, IcmpErrorRewrite},
    maps::Slot,
    outcome::{self, Action, Failure, Result},
    packet::{Packet, SUM_MAX_LEN},
    quoted::{HeaderChange, QuotedPatch, QuotedTransport},
    slow_path, stats,
};

/// Translated errors must fit the IPv6 minimum MTU (RFC 4443 §2.4).
const MAX_ICMPV6_ERROR_LEN: usize = IPV6_MIN_MTU - IPV6_HLEN;

/// Loads and translates the ICMPv4 header of an unfragmented message
/// (fragments are the slow path's). Returns whether it is an error.
#[inline(always)]
pub fn classify(pkt: &Packet, packet: &mut Ipv4Packet) -> Result<bool> {
    let payload = &packet.payload;
    packet.icmp = pkt.load(payload.offset)?;
    let is_error = icmp::is_icmpv4_error(packet.icmp.ty);
    let mut quoted_total_len = 0;
    if is_error {
        packet.quoted = pkt.load(payload.offset + ICMP_HLEN)?;
        quoted_total_len = packet.quoted.total_len() as u16;
    }
    let header = &packet.icmp;
    packet.translation = icmp::icmpv4_to_icmpv6(header.ty, header.code, header.rest, quoted_total_len)
        .ok_or(Failure::Drop(Counter::DroppedUntranslatableIcmp))?;
    Ok(packet.translation.class == Class::Error)
}

#[inline(never)]
pub fn translate_informational(pkt: &Packet, packet: &Ipv4Packet) -> Result<()> {
    let len = packet.payload.len;
    let ipv6 = translate_ipv4_header(
        &packet.header,
        &ToIpv6 {
            src: &addresses::ipv6_source(packet.header.src, &packet.domain),
            dst: &packet.client,
            next_header: IPPROTO_ICMPV6,
            payload_len: len,
        },
    );
    let pseudo = checksum::ipv6_pseudo_header(&ipv6.src, &ipv6.dst, IPPROTO_ICMPV6, len as u32);
    let icmpv6 = icmp::translate_informational(&packet.icmp, &packet.translation, PseudoHeader::Added(pseudo));

    pkt.replace_headers(ETH_P_IPV6, packet.payload.header_len, IPV6_HLEN)?;
    pkt.store(pkt.l3, &ipv6)?;
    pkt.store(pkt.l3 + IPV6_HLEN, &icmpv6)?;
    stats::count(Counter::TranslatedToIpv6);
    Ok(())
}

/// Whether the error carries an RFC 4884 extension that the translated
/// error can carry as well (see `to_ipv4::icmp::has_movable_extension`).
#[inline(never)]
pub fn has_movable_extension(packet: &Ipv4Packet) -> bool {
    let quoted_len = packet.payload.len.saturating_sub(ICMP_HLEN);
    icmp::icmpv4_extended_datagram_len(packet.icmp.ty, packet.icmp.rest).is_some_and(|len| len < quoted_len)
        && icmp::icmpv6_carries_extensions(packet.translation.ty)
}

/// Gives an error with an extension to the slow path, with the translated
/// addresses of the error and of the packet it quotes.
#[inline(never)]
pub fn punt_error(pkt: &Packet, packet: &Ipv4Packet) -> Result<Action> {
    let quoted = &packet.quoted;
    if quoted.version() != 4 || quoted.fragment().is_some_and(|fragment| !fragment.is_first()) {
        return Err(Failure::MALFORMED);
    }
    let (quoted_src, quoted_dst) = addresses::ipv6_quoted(quoted, &packet.domain)?;
    let header = PuntHeader {
        direction: PUNT_TO_IPV6,
        len: 0,
        src: addresses::ipv6_source(packet.header.src, &packet.domain),
        dst: packet.client,
        quoted_src,
        quoted_dst,
        ifindex: 0,
    };
    slow_path::punt(pkt, &header)?;
    Ok(outcome::consumed_on_egress())
}

#[inline(never)]
pub fn translate_error(
    pkt: &Packet,
    packet: &Ipv4Packet,
    rewrite: &mut Slot<IcmpErrorRewrite<Ipv6Header>>,
) -> Result<()> {
    let rewrite = rewrite.get()?;
    plan_error(pkt, packet, rewrite)?;
    icmp_error::apply(pkt, rewrite)?;
    stats::count(Counter::IcmpErrorsToIpv6);
    Ok(())
}

/// Validates an error sent by an IPv4 node about a packet a client sent,
/// and plans its translation. Does not modify the packet.
#[inline(never)]
fn plan_error(pkt: &Packet, packet: &Ipv4Packet, rewrite: &mut IcmpErrorRewrite<Ipv6Header>) -> Result<()> {
    let payload = &packet.payload;
    let quoted = &packet.quoted;
    let quoted_header_len = quoted.header_len();
    if quoted.version() != 4
        || quoted_header_len < IPV4_HLEN
        || payload.len < ICMP_HLEN + quoted_header_len
        || quoted.fragment().is_some_and(|fragment| !fragment.is_first())
    {
        return Err(Failure::MALFORMED);
    }
    let icmp_len = translated_error_len(payload.len, &packet.icmp, quoted_header_len);
    if icmp_len > SUM_MAX_LEN {
        return Err(Failure::UNSUPPORTED);
    }

    // The quoted packet travelled the other way.
    let (quoted_src, quoted_dst) = addresses::ipv6_quoted(quoted, &packet.domain)?;
    rewrite.quoted = translate_ipv4_header(
        quoted,
        &ToIpv6 {
            src: &quoted_src,
            dst: &quoted_dst,
            next_header: ipv6_next_header_for(quoted.protocol),
            payload_len: quoted.total_len().saturating_sub(quoted_header_len),
        },
    );
    rewrite.patch = QuotedPatch::plan(
        pkt,
        &QuotedTransport {
            protocol: quoted.protocol,
            offset: payload.offset + ICMP_HLEN + quoted_header_len,
            available: icmp_len - ICMP_HLEN - IPV6_HLEN,
        },
        &HeaderChange {
            address_delta: checksum::address_delta(&quoted.src, &quoted.dst, &quoted_src, &quoted_dst),
            echo_pseudo_header: PseudoHeader::Added(checksum::ipv6_pseudo_header(
                &quoted_src,
                &quoted_dst,
                IPPROTO_ICMPV6,
                rewrite.quoted.payload_len() as u32,
            )),
            to_ipv4: false,
        },
    )?;

    rewrite.outer = translate_ipv4_header(
        &packet.header,
        &ToIpv6 {
            src: &addresses::ipv6_source(packet.header.src, &packet.domain),
            dst: &packet.client,
            next_header: IPPROTO_ICMPV6,
            payload_len: icmp_len,
        },
    );
    rewrite.icmp = error_header(packet);
    rewrite.ether_type = ETH_P_IPV6;
    rewrite.old_headers_len = payload.header_len + ICMP_HLEN + quoted_header_len;
    rewrite.icmp_len = icmp_len;
    rewrite.pseudo_header =
        checksum::ipv6_pseudo_header(&rewrite.outer.src, &rewrite.outer.dst, IPPROTO_ICMPV6, icmp_len as u32);
    Ok(())
}

/// The translated ICMPv6 header with a zero checksum.
#[inline(always)]
fn error_header(packet: &Ipv4Packet) -> IcmpHeader {
    let translation = &packet.translation;
    IcmpHeader { ty: translation.ty, code: translation.code, checksum: [0; 2], rest: translation.rest }
}

/// Length of the translated ICMPv6 message: the quoted datagram grows with
/// its header, an RFC 4884 extension is cut off, and the result is capped
/// at the IPv6 minimum MTU.
#[inline(always)]
fn translated_error_len(icmpv4_len: usize, icmpv4: &IcmpHeader, quoted_header_len: usize) -> usize {
    let quoted_len = icmpv4_len - ICMP_HLEN;
    let quoted_len = match icmp::icmpv4_extended_datagram_len(icmpv4.ty, icmpv4.rest) {
        Some(len) if len < quoted_len => len.max(quoted_header_len),
        _ => quoted_len,
    };
    let len = ICMP_HLEN + IPV6_HLEN + (quoted_len - quoted_header_len);
    if len > MAX_ICMPV6_ERROR_LEN { MAX_ICMPV6_ERROR_LEN } else { len }
}
