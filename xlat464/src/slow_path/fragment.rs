//! Building translated packets, fragmented to fit the LAN MTU.

use xlat464_common::{
    header::{Fragment, FragmentHeader, Ipv4Header, Ipv6Header},
    proto::{FRAGMENT_HLEN, IPPROTO_FRAGMENT, IPV4_HLEN, IPV6_HLEN},
};

/// Header fields copied from the original datagram (RFC 7915 §4.1, §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    /// Type of Service / Traffic Class.
    pub class: u8,
    /// TTL / Hop Limit.
    pub hop_limit: u8,
}

/// IPv4 packets carrying `payload`, each at most `mtu` bytes. DF is clear:
/// the original datagram was fragmented, so IPv4 routers may fragment it
/// again (RFC 7915 §5.1).
pub fn ipv4_packets(
    carried: Carried,
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    payload: &[u8],
    mtu: usize,
    id: u16,
) -> Vec<Vec<u8>> {
    let chunk_len = (mtu - IPV4_HLEN) & !7;
    chunks(payload, chunk_len, id.into())
        .map(|(fragment, chunk)| {
            let mut header = Ipv4Header {
                version_ihl: 0x45,
                tos: carried.class,
                total_len: ((IPV4_HLEN + chunk.len()) as u16).to_be_bytes(),
                id: id.to_be_bytes(),
                flags_offset: Ipv4Header::fragment_fields(fragment),
                ttl: carried.hop_limit,
                protocol,
                checksum: [0; 2],
                src,
                dst,
            };
            header.fill_checksum();
            [header.to_bytes().as_slice(), chunk].concat()
        })
        .collect()
}

/// IPv6 packets carrying `payload`, each at most `mtu` bytes, with a
/// Fragment header only when the payload does not fit one packet.
pub fn ipv6_packets(
    carried: Carried,
    src: &[u8; 16],
    dst: &[u8; 16],
    next_header: u8,
    payload: &[u8],
    mtu: usize,
    id: u32,
) -> Vec<Vec<u8>> {
    let header = |next_header, payload_len: usize| {
        let header = Ipv6Header {
            version_class_flow: [0x60 | (carried.class >> 4), carried.class << 4, 0, 0],
            payload_len: (payload_len as u16).to_be_bytes(),
            next_header,
            hop_limit: carried.hop_limit,
            src: *src,
            dst: *dst,
        };
        header.to_bytes()
    };
    if IPV6_HLEN + payload.len() <= mtu {
        return vec![[header(next_header, payload.len()).as_slice(), payload].concat()];
    }
    let chunk_len = (mtu - IPV6_HLEN - FRAGMENT_HLEN) & !7;
    chunks(payload, chunk_len, id)
        .map(|(fragment, chunk)| {
            let fragment = FragmentHeader::new(next_header, fragment);
            [header(IPPROTO_FRAGMENT, FRAGMENT_HLEN + chunk.len()).as_slice(), &fragment.to_bytes(), chunk].concat()
        })
        .collect()
}

/// Consecutive chunks of `chunk_len` bytes (a multiple of 8) with their
/// place in the datagram identified by `id`.
fn chunks(payload: &[u8], chunk_len: usize, id: u32) -> impl Iterator<Item = (Fragment, &[u8])> {
    let count = payload.len().div_ceil(chunk_len).max(1);
    (0..count).map(move |index| {
        let offset = index * chunk_len;
        let end = (offset + chunk_len).min(payload.len());
        (Fragment::new(id, (offset / 8) as u16, index + 1 < count), &payload[offset..end])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARRIED: Carried = Carried { class: 0xb8, hop_limit: 63 };

    #[test]
    fn ipv6_fits_without_fragment_header() {
        let packets = ipv6_packets(CARRIED, &[1; 16], &[2; 16], 58, &[7; 1460], 1500, 9);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 1500);
        assert_eq!(packets[0][6], 58);
        assert_eq!(&packets[0][..2], &[0x6b, 0x80]);
    }

    #[test]
    fn ipv6_fragments_are_multiples_of_eight() {
        let payload: Vec<u8> = (0..3008).map(|i| i as u8).collect();
        let packets = ipv6_packets(CARRIED, &[1; 16], &[2; 16], 58, &payload, 1500, 0x0102_0304);
        assert_eq!(packets.len(), 3);
        let mut reassembled = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            assert!(packet.len() <= 1500);
            assert_eq!(packet[6], IPPROTO_FRAGMENT);
            assert_eq!(u16::from_be_bytes([packet[4], packet[5]]) as usize, packet.len() - IPV6_HLEN);
            let offset_flags = u16::from_be_bytes([packet[42], packet[43]]);
            assert_eq!(packet[40], 58);
            assert_eq!(&packet[44..48], &[1, 2, 3, 4]);
            assert_eq!((offset_flags >> 3) as usize * 8, reassembled.len());
            assert_eq!(offset_flags & 1 == 1, index < 2);
            reassembled.extend_from_slice(&packet[48..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn ipv4_fragments_have_valid_headers() {
        let payload: Vec<u8> = (0..3008).map(|i| i as u8).collect();
        let packets = ipv4_packets(CARRIED, [10, 64, 0, 1], [192, 0, 2, 2], 1, &payload, 1500, 0xabcd);
        assert_eq!(packets.len(), 3);
        let mut reassembled = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            assert!(packet.len() <= 1500);
            assert_eq!(xlat464_common::checksum::Sum::of(&packet[..20]).value(), 0xffff);
            assert_eq!(u16::from_be_bytes([packet[2], packet[3]]) as usize, packet.len());
            let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
            assert_eq!((flags_offset & 0x1fff) as usize * 8, reassembled.len());
            assert_eq!(flags_offset & 0x2000 != 0, index < 2, "MF");
            assert_eq!(flags_offset & 0x4000, 0, "DF clear");
            assert_eq!(&packet[4..6], &[0xab, 0xcd]);
            reassembled.extend_from_slice(&packet[20..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn small_ipv4_payload_is_one_packet() {
        let packets = ipv4_packets(CARRIED, [10, 64, 0, 1], [192, 0, 2, 2], 17, &[0; 8], 1500, 1);
        assert_eq!(packets.len(), 1);
        assert_eq!(u16::from_be_bytes([packets[0][6], packets[0][7]]), 0);
    }
}
