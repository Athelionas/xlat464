//! Parsing punted packets, and translating datagrams whose checksums cover
//! the whole message: ICMP echo, UDP over IPv4 without a checksum (RFC 7915
//! §4.2, §4.5, §5.2), and ICMP errors with extensions ([`icmp_error`]).

use xlat464_common::{
    checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header},
    header::{FragmentHeader, Ipv4Header, Ipv6Header},
    icmp::{self, Class},
    maps::{PUNT_TO_IPV4, PUNT_TO_IPV6, PuntHeader},
    proto::{
        FRAGMENT_HLEN, ICMP_HLEN, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6,
        IPPROTO_ROUTING, IPPROTO_UDP, IPV4_HLEN, IPV6_HLEN, is_skippable_extension_header,
    },
};

use super::{
    fragment::Carried,
    icmp_error,
    reassembly::{Key, Piece},
};

const UDP_HLEN: usize = 8;

/// Why a punted packet was not translated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Malformed,
    BadChecksum,
    /// Only echo messages, and UDP, are expected here: errors are never
    /// large enough to be fragmented by a well-behaved sender.
    Untranslatable,
}

/// What every fragment says about its datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub direction: u32,
    /// Upper-layer protocol, as in the original packet.
    pub protocol: u8,
    pub carried: Carried,
    pub original_src: [u8; 16],
    pub original_dst: [u8; 16],
    /// Addresses of the translation, from the data path.
    pub src: [u8; 16],
    pub dst: [u8; 16],
    /// For ICMP errors: translated addresses of the quoted packet.
    pub quoted_src: [u8; 16],
    pub quoted_dst: [u8; 16],
    /// The interface the data path received the packet on.
    pub ifindex: u32,
}

impl Datagram {
    pub fn src_ipv4(&self) -> [u8; 4] {
        first_four(&self.src)
    }

    pub fn dst_ipv4(&self) -> [u8; 4] {
        first_four(&self.dst)
    }

    pub fn quoted_src_ipv4(&self) -> [u8; 4] {
        first_four(&self.quoted_src)
    }

    pub fn quoted_dst_ipv4(&self) -> [u8; 4] {
        first_four(&self.quoted_dst)
    }

    /// What identifies the datagram among those being reassembled.
    fn key(&self, id: u32) -> Key {
        Key { direction: self.direction, src: self.original_src, dst: self.original_dst, id, protocol: self.protocol }
    }
}

fn first_four(address: &[u8; 16]) -> [u8; 4] {
    [address[0], address[1], address[2], address[3]]
}

/// An IPv4 address in the first four bytes of an address field.
fn padded(ipv4: [u8; 4]) -> [u8; 16] {
    let mut address = [0; 16];
    address[..4].copy_from_slice(&ipv4);
    address
}

/// The fragment a punted packet carries.
pub fn parse<'a>(header: &PuntHeader, packet: &'a [u8]) -> Result<(Key, Piece<'a, Datagram>), Rejection> {
    match header.direction {
        PUNT_TO_IPV4 => parse_ipv6(header, packet),
        PUNT_TO_IPV6 => parse_ipv4(header, packet),
        _ => Err(Rejection::Malformed),
    }
}

fn parse_ipv6<'a>(header: &PuntHeader, packet: &'a [u8]) -> Result<(Key, Piece<'a, Datagram>), Rejection> {
    let ipv6 = packet
        .first_chunk()
        .map(Ipv6Header::from_bytes)
        .filter(|ipv6| ipv6.version() == 6)
        .ok_or(Rejection::Malformed)?;
    let packet = packet.get(..IPV6_HLEN + ipv6.payload_len()).ok_or(Rejection::Malformed)?;
    let mut next_header = ipv6.next_header;
    let mut offset = IPV6_HLEN;
    while matches!(next_header, IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS) {
        let extension = packet.get(offset..offset + 2).ok_or(Rejection::Malformed)?;
        next_header = extension[0];
        offset += (usize::from(extension[1]) + 1) * 8;
    }
    let datagram = |protocol| Datagram {
        direction: PUNT_TO_IPV4,
        protocol,
        carried: Carried { class: ipv6.traffic_class(), hop_limit: ipv6.hop_limit },
        original_src: ipv6.src,
        original_dst: ipv6.dst,
        src: header.src,
        dst: header.dst,
        quoted_src: header.quoted_src,
        quoted_dst: header.quoted_dst,
        ifindex: header.ifindex,
    };
    if next_header != IPPROTO_FRAGMENT {
        // Not fragmented: the whole datagram is here.
        let datagram = datagram(next_header);
        let data = packet.get(offset..).unwrap_or_default();
        return Ok((datagram.key(0), Piece { offset: 0, more: false, data, meta: datagram }));
    }
    let (fragment_header, data) =
        packet.get(offset..).and_then(<[u8]>::split_first_chunk::<FRAGMENT_HLEN>).ok_or(Rejection::Malformed)?;
    let fragment_header = FragmentHeader::from_bytes(fragment_header);
    if is_skippable_extension_header(fragment_header.next_header) {
        return Err(Rejection::Untranslatable);
    }
    let fragment = fragment_header.fragment();
    let datagram = datagram(fragment_header.next_header);
    let piece = Piece { offset: usize::from(fragment.offset) * 8, more: fragment.more(), data, meta: datagram };
    Ok((datagram.key(fragment.id), piece))
}

fn parse_ipv4<'a>(header: &PuntHeader, packet: &'a [u8]) -> Result<(Key, Piece<'a, Datagram>), Rejection> {
    let ipv4 = packet
        .first_chunk()
        .map(Ipv4Header::from_bytes)
        .filter(|ipv4| ipv4.version() == 4)
        .ok_or(Rejection::Malformed)?;
    let header_len = ipv4.header_len();
    if header_len < IPV4_HLEN || ipv4.total_len() < header_len {
        return Err(Rejection::Malformed);
    }
    let data = packet.get(header_len..ipv4.total_len()).ok_or(Rejection::Malformed)?;
    let datagram = Datagram {
        direction: PUNT_TO_IPV6,
        protocol: ipv4.protocol,
        carried: Carried { class: ipv4.tos, hop_limit: ipv4.ttl },
        original_src: padded(ipv4.src),
        original_dst: padded(ipv4.dst),
        src: header.src,
        dst: header.dst,
        quoted_src: header.quoted_src,
        quoted_dst: header.quoted_dst,
        ifindex: header.ifindex,
    };
    let (offset, more) = ipv4.fragment().map_or((0, false), |fragment| (fragment.offset, fragment.more()));
    let piece = Piece { offset: usize::from(offset) * 8, more, data, meta: datagram };
    Ok((datagram.key(u32::from(u16::from_be_bytes(ipv4.id))), piece))
}

/// Translates a reassembled upper-layer payload. Returns the translated
/// protocol and payload.
pub fn translate(datagram: &Datagram, payload: &[u8]) -> Result<(u8, Vec<u8>), Rejection> {
    match (datagram.direction, datagram.protocol) {
        (PUNT_TO_IPV4, IPPROTO_ICMPV6) if is_icmpv6_error(payload) => {
            Ok((IPPROTO_ICMP, icmp_error::to_ipv4(datagram, payload)?))
        }
        (PUNT_TO_IPV4, IPPROTO_ICMPV6) => Ok((IPPROTO_ICMP, icmpv6_to_icmpv4(datagram, payload)?)),
        (PUNT_TO_IPV6, IPPROTO_ICMP) if payload.first().is_some_and(|&ty| icmp::is_icmpv4_error(ty)) => {
            Ok((IPPROTO_ICMPV6, icmp_error::to_ipv6(datagram, payload)?))
        }
        (PUNT_TO_IPV6, IPPROTO_ICMP) => Ok((IPPROTO_ICMPV6, icmpv4_to_icmpv6(datagram, payload)?)),
        (PUNT_TO_IPV6, IPPROTO_UDP) => Ok((IPPROTO_UDP, udp_to_ipv6(datagram, payload)?)),
        _ => Err(Rejection::Untranslatable),
    }
}

/// ICMPv6 error types are below 128 (RFC 4443 §2.1).
fn is_icmpv6_error(message: &[u8]) -> bool {
    message.first().is_some_and(|&ty| ty < 128)
}

fn icmpv6_to_icmpv4(datagram: &Datagram, message: &[u8]) -> Result<Vec<u8>, Rejection> {
    if message.len() < ICMP_HLEN {
        return Err(Rejection::Malformed);
    }
    let length = u32::try_from(message.len()).map_err(|_| Rejection::Malformed)?;
    let pseudo = ipv6_pseudo_header(&datagram.original_src, &datagram.original_dst, IPPROTO_ICMPV6, length);
    if Sum::of(message).add(pseudo).value() != 0xffff {
        return Err(Rejection::BadChecksum);
    }
    let translation = icmp::icmpv6_to_icmpv4(message[0], message[1], rest(message))
        .filter(|translation| translation.class == Class::Informational)
        .ok_or(Rejection::Untranslatable)?;
    let mut translated = message.to_vec();
    write_icmp_header(&mut translated, translation.ty, translation.code, translation.rest);
    let checksum = Sum::of(&translated).checksum();
    translated[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(translated)
}

fn icmpv4_to_icmpv6(datagram: &Datagram, message: &[u8]) -> Result<Vec<u8>, Rejection> {
    if message.len() < ICMP_HLEN {
        return Err(Rejection::Malformed);
    }
    if Sum::of(message).value() != 0xffff {
        return Err(Rejection::BadChecksum);
    }
    let translation = icmp::icmpv4_to_icmpv6(message[0], message[1], rest(message), 0)
        .filter(|translation| translation.class == Class::Informational)
        .ok_or(Rejection::Untranslatable)?;
    let mut translated = message.to_vec();
    write_icmp_header(&mut translated, translation.ty, translation.code, translation.rest);
    let length = u32::try_from(translated.len()).map_err(|_| Rejection::Malformed)?;
    let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_ICMPV6, length);
    let checksum = Sum::of(&translated).add(pseudo).checksum();
    translated[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(translated)
}

/// IPv6 requires the UDP checksum that IPv4 senders may omit: it is
/// computed here (RFC 7915 §4.5). A datagram that has one is verified first,
/// so that a corrupted datagram does not gain a valid checksum.
fn udp_to_ipv6(datagram: &Datagram, segment: &[u8]) -> Result<Vec<u8>, Rejection> {
    if segment.len() < UDP_HLEN || usize::from(u16::from_be_bytes([segment[4], segment[5]])) != segment.len() {
        return Err(Rejection::Malformed);
    }
    let length = u16::try_from(segment.len()).map_err(|_| Rejection::Malformed)?;
    if segment[6..8] != [0, 0] {
        let pseudo = ipv4_pseudo_header(
            &first_four(&datagram.original_src),
            &first_four(&datagram.original_dst),
            IPPROTO_UDP,
            length,
        );
        if Sum::of(segment).add(pseudo).value() != 0xffff {
            return Err(Rejection::BadChecksum);
        }
    }
    let mut translated = segment.to_vec();
    translated[6..8].fill(0);
    let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_UDP, u32::from(length));
    let checksum = Sum::of(&translated).add(pseudo).udp_checksum();
    translated[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(translated)
}

fn rest(message: &[u8]) -> [u8; 4] {
    [message[4], message[5], message[6], message[7]]
}

fn write_icmp_header(message: &mut [u8], ty: u8, code: u8, rest: [u8; 4]) {
    message[0] = ty;
    message[1] = code;
    message[2..4].fill(0);
    message[4..8].copy_from_slice(&rest);
}

#[cfg(test)]
mod tests {
    use xlat464_common::addr::{WELL_KNOWN_PREFIX, embed};

    use super::*;

    const CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    const POOL_ADDRESS: [u8; 4] = [10, 64, 0, 5];
    const SERVER: [u8; 4] = [192, 0, 2, 2];

    fn to_ipv4() -> Datagram {
        Datagram {
            direction: PUNT_TO_IPV4,
            protocol: IPPROTO_ICMPV6,
            carried: Carried { class: 0, hop_limit: 64 },
            original_src: CLIENT,
            original_dst: embed(&WELL_KNOWN_PREFIX, 96, SERVER),
            src: padded(POOL_ADDRESS),
            dst: padded(SERVER),
            quoted_src: [0; 16],
            quoted_dst: [0; 16],
            ifindex: 0,
        }
    }

    fn to_ipv6(protocol: u8) -> Datagram {
        Datagram {
            direction: PUNT_TO_IPV6,
            protocol,
            carried: Carried { class: 0, hop_limit: 63 },
            original_src: padded(SERVER),
            original_dst: padded(POOL_ADDRESS),
            src: embed(&WELL_KNOWN_PREFIX, 96, SERVER),
            dst: CLIENT,
            quoted_src: [0; 16],
            quoted_dst: [0; 16],
            ifindex: 0,
        }
    }

    fn echo(ty: u8, len: usize, pseudo: Sum) -> Vec<u8> {
        let mut message: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
        write_icmp_header(&mut message, ty, 0, [0x12, 0x34, 0, 1]);
        let checksum = Sum::of(&message).add(pseudo).checksum();
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
        message
    }

    #[test]
    fn translates_a_large_echo_request_to_ipv4() {
        let datagram = to_ipv4();
        let pseudo = ipv6_pseudo_header(&datagram.original_src, &datagram.original_dst, IPPROTO_ICMPV6, 3008);
        let message = echo(icmp::ICMPV6_ECHO_REQUEST, 3008, pseudo);
        let (protocol, translated) = translate(&datagram, &message).unwrap();
        assert_eq!(protocol, IPPROTO_ICMP);
        assert_eq!(translated[0], icmp::ICMPV4_ECHO_REQUEST);
        assert_eq!(&translated[4..], &message[4..]);
        assert_eq!(Sum::of(&translated).value(), 0xffff);
    }

    #[test]
    fn translates_a_large_echo_reply_to_ipv6() {
        let datagram = to_ipv6(IPPROTO_ICMP);
        let message = echo(icmp::ICMPV4_ECHO_REPLY, 3008, Sum::ZERO);
        let (protocol, translated) = translate(&datagram, &message).unwrap();
        assert_eq!(protocol, IPPROTO_ICMPV6);
        assert_eq!(translated[0], icmp::ICMPV6_ECHO_REPLY);
        let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_ICMPV6, 3008);
        assert_eq!(Sum::of(&translated).add(pseudo).value(), 0xffff);
    }

    #[test]
    fn rejects_bad_checksums_and_malformed_errors() {
        let mut message = echo(icmp::ICMPV4_ECHO_REPLY, 100, Sum::ZERO);
        message[50] ^= 1;
        assert_eq!(translate(&to_ipv6(IPPROTO_ICMP), &message), Err(Rejection::BadChecksum));
        // An error whose quoted "packet" is no IPv4 header.
        let error = echo(icmp::ICMPV4_TIME_EXCEEDED, 100, Sum::ZERO);
        assert_eq!(translate(&to_ipv6(IPPROTO_ICMP), &error), Err(Rejection::Malformed));
        let unknown = echo(42, 100, Sum::ZERO);
        assert_eq!(translate(&to_ipv6(IPPROTO_ICMP), &unknown), Err(Rejection::Untranslatable));
    }

    #[test]
    fn computes_the_missing_udp_checksum() {
        let datagram = to_ipv6(IPPROTO_UDP);
        let mut segment: Vec<u8> = (0..4000).map(|i| (i * 7) as u8).collect();
        segment[4..6].copy_from_slice(&4000u16.to_be_bytes());
        segment[6..8].fill(0);
        let (_, translated) = translate(&datagram, &segment).unwrap();
        let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_UDP, 4000);
        assert_eq!(Sum::of(&translated).add(pseudo).value(), 0xffff);
        assert_ne!(&translated[6..8], &[0, 0]);
    }

    #[test]
    fn parses_ipv4_fragments() {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[4..6].copy_from_slice(&0x0102u16.to_be_bytes());
        packet[6..8].copy_from_slice(&(0x2000u16 | 185).to_be_bytes());
        packet[8] = 63;
        packet[9] = IPPROTO_UDP;
        packet[12..16].copy_from_slice(&SERVER);
        packet[16..20].copy_from_slice(&POOL_ADDRESS);
        let header =
            PuntHeader { direction: PUNT_TO_IPV6, len: 28, src: [3; 16], dst: CLIENT, ..PuntHeader::default() };
        let (key, piece) = parse(&header, &packet).unwrap();
        assert_eq!(key.id, 0x0102);
        assert_eq!((piece.offset, piece.more, piece.data.len()), (1480, true, 8));
        assert_eq!(piece.meta.dst, CLIENT);
    }

    #[test]
    fn parses_ipv6_fragments_behind_extension_headers() {
        let mut packet = vec![0u8; 40 + 8 + 8 + 16];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&32u16.to_be_bytes());
        packet[6] = IPPROTO_DSTOPTS;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&CLIENT);
        packet[40] = IPPROTO_FRAGMENT;
        packet[48] = IPPROTO_ICMPV6;
        packet[50..52].copy_from_slice(&(2u16 << 3).to_be_bytes());
        packet[52..56].copy_from_slice(&7u32.to_be_bytes());
        let header = PuntHeader { direction: PUNT_TO_IPV4, len: 72, ..PuntHeader::default() };
        let (key, piece) = parse(&header, &packet).unwrap();
        assert_eq!((key.id, key.protocol), (7, IPPROTO_ICMPV6));
        assert_eq!((piece.offset, piece.more, piece.data.len()), (16, false, 16));
        assert_eq!(piece.meta.carried.hop_limit, 64);
    }

    #[test]
    fn rejects_packets_that_are_not_what_their_record_says() {
        let to_ipv4 = PuntHeader { direction: PUNT_TO_IPV4, ..PuntHeader::default() };
        let to_ipv6 = PuntHeader { direction: PUNT_TO_IPV6, ..PuntHeader::default() };
        let mut ipv6 = vec![0u8; 48];
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&8u16.to_be_bytes());
        ipv6[6] = IPPROTO_ICMPV6;
        let mut ipv4 = vec![0u8; 28];
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&28u16.to_be_bytes());
        assert!(parse(&to_ipv4, &ipv6).is_ok() && parse(&to_ipv6, &ipv4).is_ok());

        let unknown = PuntHeader { direction: 5, ..PuntHeader::default() };
        assert_eq!(parse(&unknown, &ipv6).err(), Some(Rejection::Malformed));
        // The other version's packet, and less than a header.
        assert_eq!(parse(&to_ipv4, &ipv4).err(), Some(Rejection::Malformed));
        assert_eq!(parse(&to_ipv6, &ipv6).err(), Some(Rejection::Malformed));
        assert_eq!(parse(&to_ipv4, &ipv6[..39]).err(), Some(Rejection::Malformed));
        assert_eq!(parse(&to_ipv6, &ipv4[..19]).err(), Some(Rejection::Malformed));
        // A payload length the packet does not have.
        assert_eq!(parse(&to_ipv4, &ipv6[..47]).err(), Some(Rejection::Malformed));
        assert_eq!(parse(&to_ipv6, &ipv4[..27]).err(), Some(Rejection::Malformed));

        let mut short_header = ipv4.clone();
        short_header[0] = 0x44;
        assert_eq!(parse(&to_ipv6, &short_header).err(), Some(Rejection::Malformed));
        let mut shorter_than_its_header = ipv4.clone();
        shorter_than_its_header[0] = 0x46;
        shorter_than_its_header[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(parse(&to_ipv6, &shorter_than_its_header).err(), Some(Rejection::Malformed));

        // An extension header that ends outside the packet, a Fragment
        // header cut short, and extension headers behind one.
        let mut extension = ipv6.clone();
        extension[6] = IPPROTO_HOPOPTS;
        extension[41] = 1;
        assert_eq!(parse(&to_ipv4, &extension).err(), Some(Rejection::Malformed));
        let mut fragment = ipv6.clone();
        fragment[6] = IPPROTO_FRAGMENT;
        fragment[4..6].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(parse(&to_ipv4, &fragment[..44]).err(), Some(Rejection::Malformed));
        fragment[4..6].copy_from_slice(&8u16.to_be_bytes());
        fragment[40] = IPPROTO_ROUTING;
        assert_eq!(parse(&to_ipv4, &fragment).err(), Some(Rejection::Untranslatable));
    }

    #[test]
    fn ipv4_options_are_not_part_of_the_payload() {
        let mut packet = vec![0u8; 24 + 8 + 4];
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&32u16.to_be_bytes());
        packet[1] = 0xb8;
        packet[9] = IPPROTO_UDP;
        packet[24..32].fill(0xaa);
        let header = PuntHeader { direction: PUNT_TO_IPV6, ifindex: 3, ..PuntHeader::default() };
        let (key, piece) = parse(&header, &packet).unwrap();
        assert_eq!(piece.data, [0xaa; 8], "neither the option nor what follows the packet");
        assert_eq!((piece.offset, piece.more), (0, false));
        assert_eq!((piece.meta.carried.class, piece.meta.ifindex, key.protocol), (0xb8, 3, IPPROTO_UDP));
    }

    #[test]
    fn only_echo_and_udp_are_translated_here() {
        // Too short for an ICMP header, in both directions.
        assert_eq!(translate(&to_ipv4(), &[icmp::ICMPV6_ECHO_REQUEST; 7]), Err(Rejection::Malformed));
        assert_eq!(translate(&to_ipv6(IPPROTO_ICMP), &[icmp::ICMPV4_ECHO_REPLY; 7]), Err(Rejection::Malformed));
        // Neighbour discovery has no IPv4 counterpart.
        let datagram = to_ipv4();
        let pseudo = ipv6_pseudo_header(&datagram.original_src, &datagram.original_dst, IPPROTO_ICMPV6, 32);
        assert_eq!(translate(&datagram, &echo(135, 32, pseudo)), Err(Rejection::Untranslatable));
        let mut corrupted = echo(icmp::ICMPV6_ECHO_REQUEST, 32, pseudo);
        corrupted[20] ^= 1;
        assert_eq!(translate(&datagram, &corrupted), Err(Rejection::BadChecksum));
        // TCP is translated by the data path alone, and UDP towards IPv4
        // has its checksum already.
        assert_eq!(translate(&to_ipv6(6), &[0; 20]), Err(Rejection::Untranslatable));
        assert_eq!(
            translate(&Datagram { protocol: IPPROTO_UDP, ..to_ipv4() }, &[0; 8]),
            Err(Rejection::Untranslatable)
        );
        assert_eq!(translate(&Datagram { direction: 5, ..to_ipv4() }, &[0; 8]), Err(Rejection::Untranslatable));
    }

    /// A datagram that has a checksum is verified before it gets the new
    /// one: a corrupted datagram must not arrive with a valid checksum.
    #[test]
    fn verifies_a_udp_checksum_before_replacing_it() {
        let datagram = to_ipv6(IPPROTO_UDP);
        let mut segment: Vec<u8> = (0..64).map(|i| (i * 7) as u8).collect();
        segment[4..6].copy_from_slice(&64u16.to_be_bytes());
        segment[6..8].fill(0);
        let pseudo = ipv4_pseudo_header(&SERVER, &POOL_ADDRESS, IPPROTO_UDP, 64);
        let checksum = Sum::of(&segment).add(pseudo).udp_checksum();
        segment[6..8].copy_from_slice(&checksum.to_be_bytes());
        let (protocol, translated) = translate(&datagram, &segment).unwrap();
        assert_eq!(protocol, IPPROTO_UDP);
        let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_UDP, 64);
        assert_eq!(Sum::of(&translated).add(pseudo).value(), 0xffff);
        assert_eq!(translated[8..], segment[8..]);

        let mut corrupted = segment.clone();
        corrupted[40] ^= 1;
        assert_eq!(translate(&datagram, &corrupted), Err(Rejection::BadChecksum));
        // A length field that is not the datagram's, and less than a header.
        let mut other_length = segment.clone();
        other_length[4..6].copy_from_slice(&63u16.to_be_bytes());
        assert_eq!(translate(&datagram, &other_length), Err(Rejection::Malformed));
        assert_eq!(translate(&datagram, &segment[..7]), Err(Rejection::Malformed));
    }

    #[test]
    fn a_datagram_knows_its_ipv4_addresses() {
        let datagram = Datagram { quoted_src: padded([198, 51, 100, 1]), quoted_dst: padded(SERVER), ..to_ipv4() };
        assert_eq!((datagram.src_ipv4(), datagram.dst_ipv4()), (POOL_ADDRESS, SERVER));
        assert_eq!((datagram.quoted_src_ipv4(), datagram.quoted_dst_ipv4()), ([198, 51, 100, 1], SERVER));
        // Fragments of one datagram share a key; another identification,
        // or the other direction, is another datagram.
        assert_eq!(datagram.key(7), datagram.key(7));
        assert_ne!(datagram.key(7), datagram.key(8));
        assert_ne!(datagram.key(7), Datagram { direction: PUNT_TO_IPV6, ..datagram }.key(7));
    }
}
