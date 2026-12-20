//! ICMP errors carrying an RFC 4884 extension (RFC 7915 §4.2, §5.2).
//!
//! The quoted packet changes size when its header is translated, so the
//! extension that follows it must move. RFC 4884 §4 then requires the quoted
//! packet ("original datagram") to be padded to at least 128 octets and to a
//! multiple of the length field's unit, and that field to be set. The
//! extension itself is carried unchanged: its checksum covers only itself.
//!
//! The data path resolved the quoted packet's translated addresses before
//! handing the error over; they arrive in [`Datagram`].

use xlat464_common::{
    checksum::{self, Sum, ipv6_pseudo_header},
    header::{
        Ipv4Header, Ipv6Header, ToIpv4, ToIpv6, ipv4_protocol_for, ipv6_next_header_for, translate_ipv4_header,
        translate_ipv6_header,
    },
    icmp::{self, Class, PseudoHeader},
    proto::{
        ICMP_HLEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_UDP, IPV4_HLEN, IPV6_HLEN, IPV6_MIN_MTU,
        is_skippable_extension_header, is_untranslatable_next_header, pseudo_header_checksum_offset,
    },
};

use super::translate::{Datagram, Rejection};

/// Minimum length of an original datagram field followed by an extension.
const MIN_ORIGINAL_DATAGRAM: usize = 128;
/// Longest ICMPv4 error (RFC 1812 §4.3.2.3: 576-byte IP packets).
const MAX_ICMPV4_ERROR: usize = 576 - IPV4_HLEN;
/// Longest ICMPv6 error (RFC 4443 §2.4: within the minimum MTU).
const MAX_ICMPV6_ERROR: usize = IPV6_MIN_MTU - IPV6_HLEN;
/// RFC 4884 §7: extension structure version.
const EXTENSION_VERSION: u8 = 2;
/// Smallest extension structure: its 4-byte header.
const EXTENSION_HLEN: usize = 4;

/// Translates an ICMPv6 error (whole message, checksum included) to ICMPv4.
pub fn to_ipv4(datagram: &Datagram, message: &[u8]) -> Result<Vec<u8>, Rejection> {
    if message.len() < ICMP_HLEN + IPV6_HLEN {
        return Err(Rejection::Malformed);
    }
    let length = u32::try_from(message.len()).map_err(|_| Rejection::Malformed)?;
    let pseudo = ipv6_pseudo_header(&datagram.original_src, &datagram.original_dst, IPPROTO_ICMPV6, length);
    if Sum::of(message).add(pseudo).value() != 0xffff {
        return Err(Rejection::BadChecksum);
    }
    let (ty, code, rest) = header(message);
    let translation = icmp::icmpv6_to_icmpv4(ty, code, rest)
        .filter(|translation| translation.class == Class::Error)
        .ok_or(Rejection::Untranslatable)?;
    let (quoted, extension) = split(message, icmp::icmpv6_extended_datagram_len(ty, rest));
    let quoted = quoted_ipv6_to_ipv4(datagram, quoted)?;
    let extension = extension.filter(|_| icmp::icmpv4_carries_extensions(translation.ty));
    let mut rest = translation.rest;
    let body = assemble(quoted, extension, 4, MAX_ICMPV4_ERROR, |units| rest[1] = units);
    let mut translated = [&[translation.ty, translation.code, 0, 0], &rest[..], &body].concat();
    let checksum = Sum::of(&translated).checksum();
    translated[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(translated)
}

/// Translates an ICMPv4 error (whole message, checksum included) to ICMPv6.
pub fn to_ipv6(datagram: &Datagram, message: &[u8]) -> Result<Vec<u8>, Rejection> {
    if message.len() < ICMP_HLEN + IPV4_HLEN {
        return Err(Rejection::Malformed);
    }
    if Sum::of(message).value() != 0xffff {
        return Err(Rejection::BadChecksum);
    }
    let (ty, code, rest) = header(message);
    let quoted_total_len = u16::from_be_bytes([message[ICMP_HLEN + 2], message[ICMP_HLEN + 3]]);
    let translation = icmp::icmpv4_to_icmpv6(ty, code, rest, quoted_total_len)
        .filter(|translation| translation.class == Class::Error)
        .ok_or(Rejection::Untranslatable)?;
    let (quoted, extension) = split(message, icmp::icmpv4_extended_datagram_len(ty, rest));
    let quoted = quoted_ipv4_to_ipv6(datagram, quoted)?;
    let extension = extension.filter(|_| icmp::icmpv6_carries_extensions(translation.ty));
    let mut rest = translation.rest;
    let body = assemble(quoted, extension, 8, MAX_ICMPV6_ERROR, |units| rest[0] = units);
    let mut translated = [&[translation.ty, translation.code, 0, 0], &rest[..], &body].concat();
    let length = translated.len() as u32;
    let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_ICMPV6, length);
    let checksum = Sum::of(&translated).add(pseudo).checksum();
    translated[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(translated)
}

fn header(message: &[u8]) -> (u8, u8, [u8; 4]) {
    (message[0], message[1], [message[4], message[5], message[6], message[7]])
}

/// The quoted packet and, if present and valid, the extension structure.
fn split(message: &[u8], original_datagram_len: Option<usize>) -> (&[u8], Option<&[u8]>) {
    let body = &message[ICMP_HLEN..];
    match original_datagram_len {
        Some(len) if len < body.len() => {
            let (quoted, extension) = body.split_at(len);
            (quoted, is_valid_extension(extension).then_some(extension))
        }
        _ => (body, None),
    }
}

/// RFC 4884 §7: version 2 and a valid checksum (zero means "not computed").
fn is_valid_extension(extension: &[u8]) -> bool {
    extension.len() >= EXTENSION_HLEN
        && extension[0] >> 4 == EXTENSION_VERSION
        && (extension[2..4] == [0, 0] || Sum::of(extension).value() == 0xffff)
}

/// The message body after the ICMP header. With an extension, the quoted
/// packet is truncated so that everything fits `max_message`, then padded
/// to at least 128 bytes and a multiple of `unit`, and its length in units
/// is reported through `set_length`. An extension that leaves no room for
/// 128 bytes is dropped; without one, the quoted packet is only truncated.
fn assemble(
    mut quoted: Vec<u8>,
    extension: Option<&[u8]>,
    unit: usize,
    max_message: usize,
    set_length: impl FnOnce(u8),
) -> Vec<u8> {
    let room = max_message - ICMP_HLEN;
    let extension = extension.filter(|extension| extension.len() + MIN_ORIGINAL_DATAGRAM <= room);
    let Some(extension) = extension else {
        quoted.truncate(room);
        return quoted;
    };
    let max_quoted = (room - extension.len()) / unit * unit;
    quoted.truncate(max_quoted);
    let padded = quoted.len().max(MIN_ORIGINAL_DATAGRAM).next_multiple_of(unit);
    quoted.resize(padded, 0);
    set_length((padded / unit) as u8);
    quoted.extend_from_slice(extension);
    quoted
}

/// The quoted IPv6 packet (sent by the IPv4 side, translated by us) with an
/// IPv4 header and its transport checksum or echo header adjusted.
fn quoted_ipv6_to_ipv4(datagram: &Datagram, quoted: &[u8]) -> Result<Vec<u8>, Rejection> {
    let header = quoted
        .first_chunk()
        .map(Ipv6Header::from_bytes)
        .filter(|header| header.version() == 6)
        .ok_or(Rejection::Malformed)?;
    let next_header = header.next_header;
    if is_skippable_extension_header(next_header) || is_untranslatable_next_header(next_header) {
        return Err(Rejection::Untranslatable);
    }
    let src = datagram.quoted_src_ipv4();
    let dst = datagram.quoted_dst_ipv4();
    let ipv4 = translate_ipv6_header(
        &header,
        &ToIpv4 {
            src,
            dst,
            protocol: ipv4_protocol_for(next_header),
            payload_len: header.payload_len(),
            fragment: None,
            random_id: 0,
        },
    );
    let mut transport = quoted[IPV6_HLEN..].to_vec();
    let echo_pseudo = ipv6_pseudo_header(&header.src, &header.dst, IPPROTO_ICMPV6, header.payload_len() as u32);
    patch_transport(
        &mut transport,
        next_header,
        checksum::address_delta(&header.src, &header.dst, &src, &dst),
        true,
        PseudoHeader::Removed(echo_pseudo),
    )?;
    Ok([ipv4.to_bytes().as_slice(), &transport].concat())
}

/// The quoted IPv4 packet (sent by a client, translated by us) with an
/// IPv6 header and its transport checksum or echo header adjusted.
fn quoted_ipv4_to_ipv6(datagram: &Datagram, quoted: &[u8]) -> Result<Vec<u8>, Rejection> {
    let header = quoted.first_chunk().map(Ipv4Header::from_bytes).ok_or(Rejection::Malformed)?;
    let header_len = header.header_len();
    if header.version() != 4 || header_len < IPV4_HLEN || quoted.len() < header_len {
        return Err(Rejection::Malformed);
    }
    if header.fragment().is_some_and(|fragment| !fragment.is_first()) {
        return Err(Rejection::Malformed);
    }
    let payload_len = header.total_len().saturating_sub(header_len);
    let ipv6 = translate_ipv4_header(
        &header,
        &ToIpv6 {
            src: &datagram.quoted_src,
            dst: &datagram.quoted_dst,
            next_header: ipv6_next_header_for(header.protocol),
            payload_len,
        },
    );
    let mut transport = quoted[header_len..].to_vec();
    let echo_pseudo =
        ipv6_pseudo_header(&datagram.quoted_src, &datagram.quoted_dst, IPPROTO_ICMPV6, payload_len as u32);
    patch_transport(
        &mut transport,
        header.protocol,
        checksum::address_delta(&header.src, &header.dst, &datagram.quoted_src, &datagram.quoted_dst),
        false,
        PseudoHeader::Added(echo_pseudo),
    )?;
    Ok([ipv6.to_bytes().as_slice(), &transport].concat())
}

/// Adjusts the (possibly truncated) quoted transport header for its new
/// addresses: the checksum for TCP, UDP and the like, the type and checksum
/// for an echo message. Errors never quote errors.
fn patch_transport(
    transport: &mut [u8],
    protocol: u8,
    address_delta: Sum,
    to_ipv4: bool,
    echo_pseudo: PseudoHeader,
) -> Result<(), Rejection> {
    if matches!(protocol, IPPROTO_ICMP | IPPROTO_ICMPV6) {
        if transport.len() >= 4 {
            let head = [transport[0], transport[1], transport[2], transport[3]];
            let head = icmp::translate_quoted_echo(head, to_ipv4, echo_pseudo).ok_or(Rejection::Malformed)?;
            transport[..4].copy_from_slice(&head);
        }
        return Ok(());
    }
    if let Some(offset) = pseudo_header_checksum_offset(protocol)
        && transport.len() >= offset + 2
    {
        let old = u16::from_be_bytes([transport[offset], transport[offset + 1]]);
        if !(old == 0 && protocol == IPPROTO_UDP) {
            let new = checksum::update(old, Sum::ZERO, address_delta);
            transport[offset..offset + 2].copy_from_slice(&new.to_be_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use xlat464_common::{
        addr::{WELL_KNOWN_PREFIX, embed},
        checksum::ipv4_pseudo_header,
        maps::{PUNT_TO_IPV4, PUNT_TO_IPV6},
    };

    use super::*;
    use crate::slow_path::fragment::Carried;

    const CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    const POOL_ADDRESS: [u8; 4] = [10, 64, 0, 5];
    const SERVER: [u8; 4] = [192, 0, 2, 2];
    const ROUTER: [u8; 4] = [198, 51, 100, 1];

    fn padded(ipv4: [u8; 4]) -> [u8; 16] {
        let mut address = [0; 16];
        address[..4].copy_from_slice(&ipv4);
        address
    }

    fn nat64(ipv4: [u8; 4]) -> [u8; 16] {
        embed(&WELL_KNOWN_PREFIX, 96, ipv4)
    }

    /// An MPLS label stack object (RFC 4950) in a version-2 extension.
    fn extension() -> Vec<u8> {
        let mut extension = vec![0x20, 0, 0, 0, 0, 8, 1, 1, 0x00, 0x01, 0x41, 0xff];
        let checksum = Sum::of(&extension).checksum();
        extension[2..4].copy_from_slice(&checksum.to_be_bytes());
        extension
    }

    /// A UDP datagram from the client to the server, as an IPv4 router saw
    /// it after translation.
    fn quoted_ipv4_udp() -> Vec<u8> {
        let mut header = Ipv4Header {
            version_ihl: 0x45,
            total_len: 48u16.to_be_bytes(),
            ttl: 1,
            protocol: IPPROTO_UDP,
            src: POOL_ADDRESS,
            dst: SERVER,
            ..Ipv4Header::default()
        };
        header.fill_checksum();
        let mut udp = vec![0x9c, 0x40, 0x82, 0x9a, 0, 28, 0, 0];
        udp.extend_from_slice(&[0x55; 20]);
        let pseudo = ipv4_pseudo_header(&POOL_ADDRESS, &SERVER, IPPROTO_UDP, 28);
        let checksum = Sum::of(&udp).add(pseudo).udp_checksum();
        udp[6..8].copy_from_slice(&checksum.to_be_bytes());
        [header.to_bytes().as_slice(), &udp].concat()
    }

    fn time_exceeded_with_extension() -> Vec<u8> {
        let mut quoted = quoted_ipv4_udp();
        quoted.resize(128, 0);
        let mut message = vec![icmp::ICMPV4_TIME_EXCEEDED, 0, 0, 0, 0, 32, 0, 0];
        message.extend_from_slice(&quoted);
        message.extend_from_slice(&extension());
        let checksum = Sum::of(&message).checksum();
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
        message
    }

    fn to_ipv6_datagram() -> Datagram {
        Datagram {
            direction: PUNT_TO_IPV6,
            protocol: IPPROTO_ICMP,
            carried: Carried { class: 0, hop_limit: 63 },
            original_src: padded(ROUTER),
            original_dst: padded(POOL_ADDRESS),
            src: nat64(ROUTER),
            dst: CLIENT,
            quoted_src: CLIENT,
            quoted_dst: nat64(SERVER),
            ifindex: 0,
        }
    }

    #[test]
    fn moves_the_extension_behind_the_grown_quoted_packet() {
        let datagram = to_ipv6_datagram();
        let translated = to_ipv6(&datagram, &time_exceeded_with_extension()).unwrap();
        assert_eq!(translated[0], icmp::ICMPV6_TIME_EXCEEDED);
        let original_len = usize::from(translated[4]) * 8;
        assert_eq!(original_len, 152, "128 bytes quoted, grown by 20, padded to 8");
        assert_eq!(&translated[ICMP_HLEN + original_len..], extension().as_slice());
        let pseudo = ipv6_pseudo_header(&datagram.src, &datagram.dst, IPPROTO_ICMPV6, translated.len() as u32);
        assert_eq!(Sum::of(&translated).add(pseudo).value(), 0xffff);

        // The quoted UDP datagram is now IPv6, with a valid checksum.
        let quoted = &translated[ICMP_HLEN..];
        assert_eq!(quoted[0] >> 4, 6);
        assert_eq!(&quoted[8..24], &CLIENT);
        let udp = &quoted[IPV6_HLEN..IPV6_HLEN + 28];
        let pseudo = ipv6_pseudo_header(&CLIENT, &nat64(SERVER), IPPROTO_UDP, 28);
        assert_eq!(Sum::of(udp).add(pseudo).value(), 0xffff);
    }

    #[test]
    fn translates_back_to_ipv4_with_length_in_words() {
        let ipv6 = to_ipv6(&to_ipv6_datagram(), &time_exceeded_with_extension()).unwrap();
        let datagram = Datagram {
            direction: PUNT_TO_IPV4,
            protocol: IPPROTO_ICMPV6,
            carried: Carried { class: 0, hop_limit: 64 },
            original_src: nat64(ROUTER),
            original_dst: CLIENT,
            src: padded(ROUTER),
            dst: padded(POOL_ADDRESS),
            quoted_src: padded(POOL_ADDRESS),
            quoted_dst: padded(SERVER),
            ifindex: 0,
        };
        let ipv4 = to_ipv4(&datagram, &ipv6).unwrap();
        assert_eq!(ipv4[0], icmp::ICMPV4_TIME_EXCEEDED);
        let original_len = usize::from(ipv4[5]) * 4;
        assert_eq!(original_len, 132, "152 bytes quoted, shrunk by 20");
        assert_eq!(&ipv4[ICMP_HLEN + original_len..], extension().as_slice());
        assert_eq!(Sum::of(&ipv4).value(), 0xffff);
        assert_eq!(&ipv4[ICMP_HLEN..ICMP_HLEN + 48], &quoted_ipv4_udp()[..], "round trip");
    }

    #[test]
    fn drops_invalid_extensions() {
        let mut message = time_exceeded_with_extension();
        let last = message.len() - 1;
        message[last] ^= 0xff;
        message[2..4].fill(0);
        let checksum = Sum::of(&message).checksum();
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
        let translated = to_ipv6(&to_ipv6_datagram(), &message).unwrap();
        assert_eq!(translated[4], 0, "no length: no extension");
        assert_eq!(translated.len(), ICMP_HLEN + IPV6_HLEN + 108);
    }

    #[test]
    fn caps_errors_with_extensions_to_the_minimum_mtu() {
        let quoted = vec![1; 2000];
        let extension = extension();
        let body = assemble(quoted, Some(&extension), 8, MAX_ICMPV6_ERROR, |_| {});
        assert_eq!(ICMP_HLEN + body.len(), MAX_ICMPV6_ERROR - (MAX_ICMPV6_ERROR - ICMP_HLEN - 12) % 8);
        assert!(ICMP_HLEN + body.len() <= MAX_ICMPV6_ERROR);
        assert_eq!(&body[body.len() - 12..], extension.as_slice());
    }
}
