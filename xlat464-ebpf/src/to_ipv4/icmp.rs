//! ICMPv6 → ICMPv4 (RFC 7915 §5.2, §5.3).

use xlat464_common::{
    checksum::{self, Sum},
    header::{IcmpHeader, Ipv4Header, ToIpv4, ipv4_protocol_for, translate_ipv6_header},
    icmp::{self, Class, PseudoHeader},
    maps::{Counter, PUNT_TO_IPV4, PuntHeader},
    proto::{
        ETH_P_IP, ICMP_HLEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPV4_HLEN, IPV6_HLEN, is_skippable_extension_header,
        is_untranslatable_next_header,
    },
};

use super::{Ipv6Packet, random_id, replace_ipv6_headers};
use crate::{
    addresses, config,
    icmp_error::{self, IcmpErrorRewrite},
    maps::Slot,
    outcome::{Action, Failure, Result, SHOT},
    packet::{Packet, SUM_MAX_LEN},
    quoted::{HeaderChange, QuotedPatch, QuotedTransport},
    slow_path, stats,
};

/// Length by which a quoted packet shrinks when its header is translated.
const QUOTED_HEADER_SHRINK: usize = IPV6_HLEN - IPV4_HLEN;

/// Loads and translates the ICMPv6 header of an unfragmented message (the
/// pseudo-header covers the reassembled length, which a single fragment
/// does not reveal). Returns whether it is an error.
#[inline(always)]
pub fn classify(pkt: &Packet, packet: &mut Ipv6Packet) -> Result<bool> {
    packet.icmp = pkt.load(packet.payload.offset)?;
    let header = &packet.icmp;
    packet.translation = icmp::icmpv6_to_icmpv4(header.ty, header.code, header.rest).ok_or(untranslatable_message())?;
    let is_error = packet.translation.class == Class::Error;
    if is_error {
        if packet.payload.len < ICMP_HLEN + IPV6_HLEN {
            return Err(Failure::MALFORMED);
        }
        packet.quoted = pkt.load(packet.payload.offset + ICMP_HLEN)?;
    }
    Ok(is_error)
}

/// An ICMPv6 message without an ICMPv4 counterpart. A NAT64 prefix is
/// nobody's address, so there the message is dropped. A CLAT address is
/// this host's: neighbour discovery for it is the IPv6 stack's to answer.
#[inline(always)]
fn untranslatable_message() -> Failure {
    if config::is_clat() {
        Failure::Reject(Counter::LeftToHost)
    } else {
        Failure::Drop(Counter::DroppedUntranslatableIcmp)
    }
}

#[inline(never)]
pub fn translate_informational(pkt: &Packet, packet: &Ipv6Packet) -> Result<()> {
    let ipv6 = &packet.header;
    let payload = &packet.payload;
    let src = addresses::ipv4_source(&ipv6.src, &packet.domain)?;
    let ipv4 = translate_ipv6_header(
        ipv6,
        &ToIpv4 {
            src,
            dst: packet.dst,
            protocol: IPPROTO_ICMP,
            payload_len: payload.len,
            fragment: payload.fragment,
            random_id: random_id(payload.fragment, payload.len),
        },
    );
    let pseudo = checksum::ipv6_pseudo_header(&ipv6.src, &ipv6.dst, IPPROTO_ICMPV6, payload.len as u32);
    let icmpv4 = icmp::translate_informational(&packet.icmp, &packet.translation, PseudoHeader::Removed(pseudo));

    replace_ipv6_headers(pkt, &ipv4, payload.extension_len)?;
    pkt.store(pkt.l3 + IPV4_HLEN, &icmpv4)?;
    stats::count(Counter::TranslatedToIpv4);
    Ok(())
}

/// Whether the error carries an RFC 4884 extension that the translated
/// error can carry as well. Moving it behind the resized quoted packet is
/// the slow path's work; other extensions are cut off here.
#[inline(never)]
pub fn has_movable_extension(packet: &Ipv6Packet) -> bool {
    let quoted_len = packet.payload.len.saturating_sub(ICMP_HLEN);
    icmp::icmpv6_extended_datagram_len(packet.icmp.ty, packet.icmp.rest).is_some_and(|len| len < quoted_len)
        && icmp::icmpv4_carries_extensions(packet.translation.ty)
}

/// Gives an error with an extension to the slow path, with the translated
/// addresses of the error and of the packet it quotes.
#[inline(never)]
pub fn punt_error(pkt: &Packet, packet: &Ipv6Packet) -> Result<Action> {
    let quoted = &packet.quoted;
    if quoted.version() != 6 {
        return Err(Failure::MALFORMED);
    }
    let (quoted_src, quoted_dst) = addresses::ipv4_quoted(quoted, &packet.domain)?;
    let mut header = PuntHeader { direction: PUNT_TO_IPV4, ..PuntHeader::default() };
    header.src[..4].copy_from_slice(&addresses::ipv4_error_source(&packet.header.src, &packet.domain));
    header.dst[..4].copy_from_slice(&packet.dst);
    header.quoted_src[..4].copy_from_slice(&quoted_src);
    header.quoted_dst[..4].copy_from_slice(&quoted_dst);
    slow_path::punt(pkt, &header)?;
    Ok(SHOT)
}

#[inline(never)]
pub fn translate_error(
    pkt: &Packet,
    packet: &Ipv6Packet,
    rewrite: &mut Slot<IcmpErrorRewrite<Ipv4Header>>,
) -> Result<()> {
    let rewrite = rewrite.get()?;
    plan_error(pkt, packet, rewrite)?;
    icmp_error::apply(pkt, rewrite)?;
    stats::count(Counter::IcmpErrorsToIpv4);
    Ok(())
}

/// Validates an error sent by an IPv6 node about a packet that came from
/// the IPv4 side, and plans its translation. Does not modify the packet, so
/// it may still reject it.
#[inline(never)]
fn plan_error(pkt: &Packet, packet: &Ipv6Packet, rewrite: &mut IcmpErrorRewrite<Ipv4Header>) -> Result<()> {
    let payload = &packet.payload;
    let quoted = &packet.quoted;
    let quoted_offset = payload.offset + ICMP_HLEN;
    if quoted.version() != 6 {
        return Err(Failure::MALFORMED);
    }
    if is_skippable_extension_header(quoted.next_header) || is_untranslatable_next_header(quoted.next_header) {
        return Err(Failure::UNSUPPORTED);
    }
    let icmp_len = translated_error_len(payload.len, &packet.icmp);
    if icmp_len > SUM_MAX_LEN {
        return Err(Failure::UNSUPPORTED);
    }

    // The quoted packet travelled the other way.
    let (quoted_src, quoted_dst) = addresses::ipv4_quoted(quoted, &packet.domain)?;
    rewrite.quoted = translate_ipv6_header(
        quoted,
        &ToIpv4 {
            src: quoted_src,
            dst: quoted_dst,
            protocol: ipv4_protocol_for(quoted.next_header),
            payload_len: quoted.payload_len(),
            fragment: None,
            random_id: 0,
        },
    );
    rewrite.patch = QuotedPatch::plan(
        pkt,
        &QuotedTransport {
            protocol: quoted.next_header,
            offset: quoted_offset + IPV6_HLEN,
            available: icmp_len - ICMP_HLEN - IPV4_HLEN,
        },
        &HeaderChange {
            address_delta: checksum::address_delta(&quoted.src, &quoted.dst, &quoted_src, &quoted_dst),
            echo_pseudo_header: PseudoHeader::Removed(checksum::ipv6_pseudo_header(
                &quoted.src,
                &quoted.dst,
                IPPROTO_ICMPV6,
                quoted.payload_len() as u32,
            )),
            to_ipv4: true,
        },
    )?;

    rewrite.outer = translate_ipv6_header(
        &packet.header,
        &ToIpv4 {
            src: addresses::ipv4_error_source(&packet.header.src, &packet.domain),
            dst: packet.dst,
            protocol: IPPROTO_ICMP,
            payload_len: icmp_len,
            fragment: payload.fragment,
            random_id: random_id(payload.fragment, icmp_len),
        },
    );
    rewrite.icmp = error_header(packet);
    rewrite.ether_type = ETH_P_IP;
    rewrite.old_headers_len = IPV6_HLEN + payload.extension_len + ICMP_HLEN + IPV6_HLEN;
    rewrite.icmp_len = icmp_len;
    rewrite.pseudo_header = Sum::ZERO;
    Ok(())
}

/// The translated ICMPv4 header with a zero checksum.
#[inline(always)]
fn error_header(packet: &Ipv6Packet) -> IcmpHeader {
    let translation = &packet.translation;
    IcmpHeader { ty: translation.ty, code: translation.code, checksum: [0; 2], rest: translation.rest }
}

/// Length of the translated ICMPv4 message. An RFC 4884 extension is cut
/// off: its length field would no longer describe the translated datagram.
#[inline(always)]
fn translated_error_len(icmpv6_len: usize, icmpv6: &IcmpHeader) -> usize {
    let quoted_len = icmpv6_len - ICMP_HLEN;
    let quoted_len = match icmp::icmpv6_extended_datagram_len(icmpv6.ty, icmpv6.rest) {
        Some(len) if len < quoted_len => len.max(IPV6_HLEN),
        _ => quoted_len,
    };
    ICMP_HLEN + quoted_len - QUOTED_HEADER_SHRINK
}
