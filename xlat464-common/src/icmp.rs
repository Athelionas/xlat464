//! ICMPv4 ⇄ ICMPv6 type, code, pointer and MTU translation (RFC 7915 §4.2, §5.2).
//!
//! Messages without a mapping are silently dropped by the caller, as the RFC
//! requires.

use crate::checksum::{self, Sum};
use crate::header::IcmpHeader;
use crate::proto::{IPV4_HLEN, IPV6_HLEN, IPV6_MIN_MTU};

pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV4_DEST_UNREACHABLE: u8 = 3;
pub const ICMPV4_ECHO_REQUEST: u8 = 8;
pub const ICMPV4_TIME_EXCEEDED: u8 = 11;
pub const ICMPV4_PARAMETER_PROBLEM: u8 = 12;

pub const ICMPV6_DEST_UNREACHABLE: u8 = 1;
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_TIME_EXCEEDED: u8 = 3;
pub const ICMPV6_PARAMETER_PROBLEM: u8 = 4;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;

/// Header growth when an IPv4 header becomes an IPv6 header.
const HEADER_GROWTH: u32 = (IPV6_HLEN - IPV4_HLEN) as u32;

/// RFC 1191 §7 MTU plateaus, used when a router reports a next-hop MTU of 0.
const MTU_PLATEAUS: [u16; 11] = [65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Echo request or reply; the checksum is updated incrementally.
    Informational,
    /// An error carrying (part of) the offending packet, which must be
    /// translated as well.
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    pub ty: u8,
    pub code: u8,
    /// Bytes 4..8 of the translated header.
    pub rest: [u8; 4],
    pub class: Class,
}

impl Translation {
    const fn info(ty: u8, rest: [u8; 4]) -> Option<Self> {
        Some(Self { ty, code: 0, rest, class: Class::Informational })
    }

    const fn error(ty: u8, code: u8, rest: [u8; 4]) -> Option<Self> {
        Some(Self { ty, code, rest, class: Class::Error })
    }
}

/// Translates an ICMPv4 header. `inner_total_len` is the Total Length of the
/// IPv4 packet quoted in an error, needed for MTU plateau estimation.
#[inline(always)]
pub fn icmpv4_to_icmpv6(ty: u8, code: u8, rest: [u8; 4], inner_total_len: u16) -> Option<Translation> {
    const NONE: [u8; 4] = [0; 4];
    match ty {
        ICMPV4_ECHO_REQUEST => Translation::info(ICMPV6_ECHO_REQUEST, rest),
        ICMPV4_ECHO_REPLY => Translation::info(ICMPV6_ECHO_REPLY, rest),
        ICMPV4_DEST_UNREACHABLE => match code {
            0 | 1 | 5..=8 | 11 | 12 => Translation::error(ICMPV6_DEST_UNREACHABLE, 0, NONE),
            9 | 10 | 13 | 15 => Translation::error(ICMPV6_DEST_UNREACHABLE, 1, NONE),
            2 => Translation::error(ICMPV6_PARAMETER_PROBLEM, 1, 6u32.to_be_bytes()),
            3 => Translation::error(ICMPV6_DEST_UNREACHABLE, 4, NONE),
            4 => {
                let next_hop_mtu = u16::from_be_bytes([rest[2], rest[3]]);
                let mtu = ipv6_mtu_from_ipv4(next_hop_mtu, inner_total_len);
                Translation::error(ICMPV6_PACKET_TOO_BIG, 0, mtu.to_be_bytes())
            }
            _ => None,
        },
        ICMPV4_TIME_EXCEEDED => Translation::error(ICMPV6_TIME_EXCEEDED, code, NONE),
        ICMPV4_PARAMETER_PROBLEM => match code {
            0 | 2 => {
                let pointer = ipv6_pointer_from_ipv4(rest[0])?;
                Translation::error(ICMPV6_PARAMETER_PROBLEM, 0, (pointer as u32).to_be_bytes())
            }
            _ => None,
        },
        _ => None,
    }
}

/// Translates an ICMPv6 header.
#[inline(always)]
pub fn icmpv6_to_icmpv4(ty: u8, code: u8, rest: [u8; 4]) -> Option<Translation> {
    const NONE: [u8; 4] = [0; 4];
    match ty {
        ICMPV6_ECHO_REQUEST => Translation::info(ICMPV4_ECHO_REQUEST, rest),
        ICMPV6_ECHO_REPLY => Translation::info(ICMPV4_ECHO_REPLY, rest),
        ICMPV6_DEST_UNREACHABLE => match code {
            0 | 2 | 3 => Translation::error(ICMPV4_DEST_UNREACHABLE, 1, NONE),
            1 => Translation::error(ICMPV4_DEST_UNREACHABLE, 10, NONE),
            4 => Translation::error(ICMPV4_DEST_UNREACHABLE, 3, NONE),
            _ => None,
        },
        ICMPV6_PACKET_TOO_BIG => {
            let mtu = ipv4_mtu_from_ipv6(u32::from_be_bytes(rest));
            let [hi, lo] = mtu.to_be_bytes();
            Translation::error(ICMPV4_DEST_UNREACHABLE, 4, [0, 0, hi, lo])
        }
        ICMPV6_TIME_EXCEEDED => Translation::error(ICMPV4_TIME_EXCEEDED, code, NONE),
        ICMPV6_PARAMETER_PROBLEM => match code {
            0 => {
                let pointer = ipv4_pointer_from_ipv6(u32::from_be_bytes(rest))?;
                Translation::error(ICMPV4_PARAMETER_PROBLEM, 0, [pointer, 0, 0, 0])
            }
            1 => Translation::error(ICMPV4_DEST_UNREACHABLE, 2, NONE),
            _ => None,
        },
        _ => None,
    }
}

/// Length in bytes of the quoted datagram when an RFC 4884 extension
/// structure follows it, or `None` when the message has no extension.
#[inline(always)]
pub const fn icmpv4_extended_datagram_len(ty: u8, rest: [u8; 4]) -> Option<usize> {
    match ty {
        ICMPV4_DEST_UNREACHABLE | ICMPV4_TIME_EXCEEDED | ICMPV4_PARAMETER_PROBLEM if rest[1] != 0 => {
            Some(rest[1] as usize * 4)
        }
        _ => None,
    }
}

/// ICMPv6 counterpart of [`icmpv4_extended_datagram_len`].
#[inline(always)]
pub const fn icmpv6_extended_datagram_len(ty: u8, rest: [u8; 4]) -> Option<usize> {
    match ty {
        ICMPV6_DEST_UNREACHABLE | ICMPV6_TIME_EXCEEDED if rest[0] != 0 => Some(rest[0] as usize * 8),
        _ => None,
    }
}

/// Whether an ICMPv4 error type has an RFC 4884 length field, and so can
/// carry an extension.
#[inline(always)]
pub const fn icmpv4_carries_extensions(ty: u8) -> bool {
    matches!(ty, ICMPV4_DEST_UNREACHABLE | ICMPV4_TIME_EXCEEDED | ICMPV4_PARAMETER_PROBLEM)
}

/// ICMPv6 counterpart of [`icmpv4_carries_extensions`].
#[inline(always)]
pub const fn icmpv6_carries_extensions(ty: u8) -> bool {
    matches!(ty, ICMPV6_DEST_UNREACHABLE | ICMPV6_TIME_EXCEEDED)
}

#[inline(always)]
fn ipv6_mtu_from_ipv4(next_hop_mtu: u16, inner_total_len: u16) -> u32 {
    let ipv4_mtu = match next_hop_mtu {
        0 => plateau_below(inner_total_len),
        mtu => mtu,
    };
    let mtu = ipv4_mtu as u32 + HEADER_GROWTH;
    if mtu < IPV6_MIN_MTU as u32 { IPV6_MIN_MTU as u32 } else { mtu }
}

#[inline(always)]
fn ipv4_mtu_from_ipv6(mtu: u32) -> u16 {
    let mtu = mtu.saturating_sub(HEADER_GROWTH);
    if mtu > u16::MAX as u32 { u16::MAX } else { mtu as u16 }
}

#[inline(always)]
fn plateau_below(total_len: u16) -> u16 {
    let mut i = 0;
    while i < MTU_PLATEAUS.len() {
        if MTU_PLATEAUS[i] < total_len {
            return MTU_PLATEAUS[i];
        }
        i += 1;
    }
    MTU_PLATEAUS[MTU_PLATEAUS.len() - 1]
}

/// Whether an ICMPv4 type is an error that quotes the offending packet.
#[inline(always)]
pub const fn is_icmpv4_error(ty: u8) -> bool {
    matches!(ty, ICMPV4_DEST_UNREACHABLE | ICMPV4_TIME_EXCEEDED | ICMPV4_PARAMETER_PROBLEM)
}

/// How the IPv6 pseudo-header changes when an ICMP message is translated:
/// ICMPv6 checksums cover it, ICMPv4 checksums do not.
#[derive(Clone, Copy, Debug)]
pub enum PseudoHeader {
    /// ICMPv6 → ICMPv4: the pseudo-header summing to this value goes away.
    Removed(Sum),
    /// ICMPv4 → ICMPv6: the pseudo-header summing to this value is added.
    Added(Sum),
}

/// Rewrites an informational ICMP header for the other IP version, updating
/// its checksum incrementally. The message body is unchanged.
#[inline(always)]
pub fn translate_informational(old: &IcmpHeader, translation: &Translation, pseudo: PseudoHeader) -> IcmpHeader {
    let mut new = IcmpHeader { ty: translation.ty, code: translation.code, checksum: [0; 2], rest: translation.rest };
    let (mut removed, mut added) = (old.sum_without_checksum(), new.sum_without_checksum());
    match pseudo {
        PseudoHeader::Removed(sum) => removed = removed.add(sum),
        PseudoHeader::Added(sum) => added = added.add(sum),
    }
    new.checksum = checksum::update(old.checksum(), removed, added).to_be_bytes();
    new
}

/// Translates the type, code and checksum of an echo message quoted inside
/// an ICMP error (only the first four bytes of the quoted header are
/// rewritten). Returns `None` for anything but echo request/reply.
#[inline(always)]
pub fn translate_quoted_echo(head: [u8; 4], to_ipv4: bool, pseudo: PseudoHeader) -> Option<[u8; 4]> {
    let old = IcmpHeader { ty: head[0], code: head[1], checksum: [head[2], head[3]], rest: [0; 4] };
    let translation = if to_ipv4 {
        icmpv6_to_icmpv4(old.ty, old.code, old.rest)
    } else {
        icmpv4_to_icmpv6(old.ty, old.code, old.rest, 0)
    }?;
    if translation.class != Class::Informational {
        return None;
    }
    let new = translate_informational(&old, &translation, pseudo);
    Some([new.ty, new.code, new.checksum[0], new.checksum[1]])
}

/// RFC 7915 Figure 3.
#[inline(always)]
const fn ipv6_pointer_from_ipv4(pointer: u8) -> Option<u8> {
    match pointer {
        0 => Some(0),
        1 => Some(1),
        2 | 3 => Some(4),
        8 => Some(7),
        9 => Some(6),
        12..=15 => Some(8),
        16..=19 => Some(24),
        _ => None,
    }
}

/// RFC 7915 Figure 6.
#[inline(always)]
const fn ipv4_pointer_from_ipv6(pointer: u32) -> Option<u8> {
    match pointer {
        0 => Some(0),
        1 => Some(1),
        4 | 5 => Some(2),
        6 => Some(9),
        7 => Some(8),
        8..=23 => Some(12),
        24..=39 => Some(16),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_round_trip_keeps_identifier() {
        let rest = [0x12, 0x34, 0x00, 0x07];
        let v6 = icmpv4_to_icmpv6(ICMPV4_ECHO_REQUEST, 0, rest, 0).unwrap();
        assert_eq!((v6.ty, v6.rest, v6.class), (ICMPV6_ECHO_REQUEST, rest, Class::Informational));
        let v4 = icmpv6_to_icmpv4(ICMPV6_ECHO_REPLY, 0, rest).unwrap();
        assert_eq!((v4.ty, v4.rest), (ICMPV4_ECHO_REPLY, rest));
    }

    #[test]
    fn port_unreachable_both_ways() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_DEST_UNREACHABLE, 3, [0; 4], 0).unwrap();
        assert_eq!((v6.ty, v6.code), (ICMPV6_DEST_UNREACHABLE, 4));
        let v4 = icmpv6_to_icmpv4(ICMPV6_DEST_UNREACHABLE, 4, [0; 4]).unwrap();
        assert_eq!((v4.ty, v4.code), (ICMPV4_DEST_UNREACHABLE, 3));
    }

    #[test]
    fn fragmentation_needed_becomes_packet_too_big() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_DEST_UNREACHABLE, 4, [0, 0, 0x05, 0xc0], 1500).unwrap();
        assert_eq!(v6.ty, ICMPV6_PACKET_TOO_BIG);
        assert_eq!(u32::from_be_bytes(v6.rest), 1472 + 20);
    }

    #[test]
    fn small_ipv4_mtu_is_raised_to_ipv6_minimum() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_DEST_UNREACHABLE, 4, [0, 0, 0x02, 0x40], 1500).unwrap();
        assert_eq!(u32::from_be_bytes(v6.rest), 1280);
    }

    #[test]
    fn zero_mtu_uses_plateau() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_DEST_UNREACHABLE, 4, [0; 4], 4000).unwrap();
        assert_eq!(u32::from_be_bytes(v6.rest), 2002 + 20);
    }

    #[test]
    fn packet_too_big_becomes_fragmentation_needed() {
        let v4 = icmpv6_to_icmpv4(ICMPV6_PACKET_TOO_BIG, 0, 1400u32.to_be_bytes()).unwrap();
        assert_eq!((v4.ty, v4.code), (ICMPV4_DEST_UNREACHABLE, 4));
        assert_eq!(u16::from_be_bytes([v4.rest[2], v4.rest[3]]), 1380);
    }

    #[test]
    fn parameter_problem_pointers() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_PARAMETER_PROBLEM, 0, [9, 0, 0, 0], 0).unwrap();
        assert_eq!(u32::from_be_bytes(v6.rest), 6);
        let v4 = icmpv6_to_icmpv4(ICMPV6_PARAMETER_PROBLEM, 0, 30u32.to_be_bytes()).unwrap();
        assert_eq!(v4.rest[0], 16);
        assert!(icmpv4_to_icmpv6(ICMPV4_PARAMETER_PROBLEM, 0, [4, 0, 0, 0], 0).is_none());
    }

    #[test]
    fn protocol_unreachable_round_trip() {
        let v6 = icmpv4_to_icmpv6(ICMPV4_DEST_UNREACHABLE, 2, [0; 4], 0).unwrap();
        assert_eq!((v6.ty, v6.code, u32::from_be_bytes(v6.rest)), (ICMPV6_PARAMETER_PROBLEM, 1, 6));
        let v4 = icmpv6_to_icmpv4(ICMPV6_PARAMETER_PROBLEM, 1, [0; 4]).unwrap();
        assert_eq!((v4.ty, v4.code), (ICMPV4_DEST_UNREACHABLE, 2));
    }

    #[test]
    fn neighbour_discovery_is_not_translated() {
        assert!(icmpv6_to_icmpv4(135, 0, [0; 4]).is_none());
        assert!(icmpv4_to_icmpv6(5, 0, [0; 4], 0).is_none());
    }

    #[test]
    fn extension_lengths() {
        assert_eq!(icmpv4_extended_datagram_len(ICMPV4_TIME_EXCEEDED, [0, 32, 0, 0]), Some(128));
        assert_eq!(icmpv4_extended_datagram_len(ICMPV4_ECHO_REPLY, [0, 32, 0, 0]), None);
        assert_eq!(icmpv6_extended_datagram_len(ICMPV6_TIME_EXCEEDED, [16, 0, 0, 0]), Some(128));
        assert_eq!(icmpv6_extended_datagram_len(ICMPV6_PACKET_TOO_BIG, [16, 0, 0, 0]), None);
    }
}
