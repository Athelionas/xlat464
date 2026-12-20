//! End-to-end checksum checks: a packet's checksum, incrementally updated
//! the way the data path does, must equal the checksum computed from
//! scratch over the translated packet. Addresses are documentation ranges.

use xlat464_common::{
    addr::{WELL_KNOWN_PREFIX, embed, extract},
    checksum::{self, Sum, update},
    header::IcmpHeader,
    icmp::{self, PseudoHeader},
    proto::{IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP},
};

const CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const POOL_ADDRESS: [u8; 4] = [10, 64, 0, 5];
const SERVER: [u8; 4] = [192, 0, 2, 1];

fn server_ipv6() -> [u8; 16] {
    embed(&WELL_KNOWN_PREFIX, 96, SERVER)
}

/// A transport segment with its checksum at `offset` filled in.
fn segment(payload_len: usize, offset: usize, pseudo: Sum) -> Vec<u8> {
    let mut segment: Vec<u8> = (0..payload_len).map(|i| (i * 7 + 3) as u8).collect();
    segment[offset..offset + 2].fill(0);
    let check = Sum::of(&segment).add(pseudo).checksum();
    segment[offset..offset + 2].copy_from_slice(&check.to_be_bytes());
    segment
}

fn is_valid(segment: &[u8], pseudo: Sum) -> bool {
    Sum::of(segment).add(pseudo).value() == 0xffff
}

fn patch(segment: &mut [u8], offset: usize, delta: Sum) {
    let check = u16::from_be_bytes([segment[offset], segment[offset + 1]]);
    segment[offset..offset + 2].copy_from_slice(&update(check, Sum::ZERO, delta).to_be_bytes());
}

#[test]
fn tcp_ipv6_to_ipv4() {
    const CHECKSUM_OFFSET: usize = 16;
    for len in [20, 21, 1000, 1441] {
        let server = server_ipv6();
        let mut tcp =
            segment(len, CHECKSUM_OFFSET, checksum::ipv6_pseudo_header(&CLIENT, &server, IPPROTO_TCP, len as u32));
        assert_eq!(extract(&server, 96), SERVER);
        patch(&mut tcp, CHECKSUM_OFFSET, checksum::address_delta(&CLIENT, &server, &POOL_ADDRESS, &SERVER));
        let pseudo = checksum::ipv4_pseudo_header(&POOL_ADDRESS, &SERVER, IPPROTO_TCP, len as u16);
        assert!(is_valid(&tcp, pseudo), "length {len}");
    }
}

#[test]
fn udp_ipv4_to_ipv6() {
    const CHECKSUM_OFFSET: usize = 6;
    for len in [8, 9, 512, 1473] {
        let server = server_ipv6();
        let mut udp = segment(
            len,
            CHECKSUM_OFFSET,
            checksum::ipv4_pseudo_header(&SERVER, &POOL_ADDRESS, IPPROTO_UDP, len as u16),
        );
        patch(&mut udp, CHECKSUM_OFFSET, checksum::address_delta(&SERVER, &POOL_ADDRESS, &server, &CLIENT));
        let pseudo = checksum::ipv6_pseudo_header(&server, &CLIENT, IPPROTO_UDP, len as u32);
        assert!(is_valid(&udp, pseudo), "length {len}");
    }
}

#[test]
fn echo_request_ipv6_to_ipv4() {
    const ECHO_REQUEST_V6: u8 = 128;
    let server = server_ipv6();
    let len = 64;
    let pseudo = checksum::ipv6_pseudo_header(&CLIENT, &server, IPPROTO_ICMPV6, len as u32);
    let mut message = segment(len, 2, Sum::ZERO);
    message[0] = ECHO_REQUEST_V6;
    message[1] = 0;
    message[2..4].fill(0);
    let check = Sum::of(&message).add(pseudo).checksum();
    message[2..4].copy_from_slice(&check.to_be_bytes());
    assert!(is_valid(&message, pseudo));

    let old = IcmpHeader {
        ty: message[0],
        code: message[1],
        checksum: [message[2], message[3]],
        rest: [message[4], message[5], message[6], message[7]],
    };
    let translation = icmp::icmpv6_to_icmpv4(old.ty, old.code, old.rest).unwrap();
    let new = icmp::translate_informational(&old, &translation, PseudoHeader::Removed(pseudo));
    message[0] = new.ty;
    message[1] = new.code;
    message[2..4].copy_from_slice(&new.checksum);
    message[4..8].copy_from_slice(&new.rest);
    assert_eq!(new.ty, 8, "echo request");
    assert!(is_valid(&message, Sum::ZERO), "ICMPv4 has no pseudo-header");
}
