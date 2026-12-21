//! Wire-format headers and the RFC 7915 IP header translation rules.
//!
//! Headers are `#[repr(C)]` byte layouts with alignment 1, so they can be
//! read from and written to packet memory at any offset.

use crate::checksum::Sum;
use crate::proto::{FRAGMENT_HLEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPV4_HLEN, IPV6_HLEN};

/// Translated IPv4 packets up to this size are sent with DF clear so that
/// IPv4 routers may fragment them (RFC 7915 §5.1).
pub const DF_THRESHOLD: usize = 1260;

const IPV4_FLAG_DF: u16 = 0x4000;
const IPV4_FLAG_MF: u16 = 0x2000;
const IPV4_OFFSET_MASK: u16 = 0x1fff;
const IPV6_FRAG_MF: u16 = 0x0001;

/// Whether a translated IPv4 packet carrying `payload_len` bytes is sent
/// with DF clear, and therefore needs an identification of its own.
#[inline(always)]
pub const fn may_be_fragmented(payload_len: usize) -> bool {
    IPV4_HLEN + payload_len <= DF_THRESHOLD
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ether_type: [u8; 2],
}

impl EthHeader {
    #[inline(always)]
    pub const fn ether_type(&self) -> u16 {
        u16::from_be_bytes(self.ether_type)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version_ihl: u8,
    pub tos: u8,
    pub total_len: [u8; 2],
    pub id: [u8; 2],
    pub flags_offset: [u8; 2],
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: [u8; 2],
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

impl Ipv4Header {
    #[inline(always)]
    pub const fn version(&self) -> u8 {
        self.version_ihl >> 4
    }

    /// Header length in bytes, options included.
    #[inline(always)]
    pub const fn header_len(&self) -> usize {
        ((self.version_ihl & 0x0f) as usize) * 4
    }

    #[inline(always)]
    pub const fn total_len(&self) -> usize {
        u16::from_be_bytes(self.total_len) as usize
    }

    #[inline(always)]
    pub const fn src_u32(&self) -> u32 {
        u32::from_be_bytes(self.src)
    }

    #[inline(always)]
    pub const fn dst_u32(&self) -> u32 {
        u32::from_be_bytes(self.dst)
    }

    #[inline(always)]
    const fn flags_offset(&self) -> u16 {
        u16::from_be_bytes(self.flags_offset)
    }

    /// Fragmentation state, or `None` for an unfragmented packet.
    #[inline(always)]
    pub const fn fragment(&self) -> Option<Fragment> {
        let flags_offset = self.flags_offset();
        let offset = flags_offset & IPV4_OFFSET_MASK;
        let more = flags_offset & IPV4_FLAG_MF != 0;
        if offset == 0 && !more {
            return None;
        }
        Some(Fragment::new(u16::from_be_bytes(self.id) as u32, offset, more))
    }

    /// The fragmentation fields of a packet carrying `fragment`.
    #[inline(always)]
    pub const fn fragment_fields(fragment: Fragment) -> [u8; 2] {
        (fragment.offset | if fragment.more() { IPV4_FLAG_MF } else { 0 }).to_be_bytes()
    }

    /// Recomputes the header checksum. Only valid for option-less headers,
    /// which is all this translator ever emits.
    #[inline(always)]
    pub fn fill_checksum(&mut self) {
        let sum = Sum::from_word(u16::from_be_bytes([self.version_ihl, self.tos]))
            .add_bytes(&self.total_len)
            .add_bytes(&self.id)
            .add_bytes(&self.flags_offset)
            .add_word(u16::from_be_bytes([self.ttl, self.protocol]))
            .add_bytes(&self.src)
            .add_bytes(&self.dst);
        self.checksum = sum.checksum().to_be_bytes();
    }

    /// The fixed part of the header found at the start of `bytes`.
    #[inline(always)]
    pub const fn from_bytes(bytes: &[u8; IPV4_HLEN]) -> Self {
        let [version_ihl, tos, l0, l1, i0, i1, f0, f1, ttl, protocol, c0, c1, s0, s1, s2, s3, d0, d1, d2, d3] = *bytes;
        Self {
            version_ihl,
            tos,
            total_len: [l0, l1],
            id: [i0, i1],
            flags_offset: [f0, f1],
            ttl,
            protocol,
            checksum: [c0, c1],
            src: [s0, s1, s2, s3],
            dst: [d0, d1, d2, d3],
        }
    }

    /// The header as it appears on the wire.
    #[inline(always)]
    pub const fn to_bytes(&self) -> [u8; IPV4_HLEN] {
        let Self { version_ihl, tos, total_len, id, flags_offset, ttl, protocol, checksum, src, dst } = *self;
        [
            version_ihl,
            tos,
            total_len[0],
            total_len[1],
            id[0],
            id[1],
            flags_offset[0],
            flags_offset[1],
            ttl,
            protocol,
            checksum[0],
            checksum[1],
            src[0],
            src[1],
            src[2],
            src[3],
            dst[0],
            dst[1],
            dst[2],
            dst[3],
        ]
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv6Header {
    pub version_class_flow: [u8; 4],
    pub payload_len: [u8; 2],
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
}

impl Ipv6Header {
    #[inline(always)]
    pub const fn version(&self) -> u8 {
        self.version_class_flow[0] >> 4
    }

    #[inline(always)]
    pub const fn traffic_class(&self) -> u8 {
        (self.version_class_flow[0] << 4) | (self.version_class_flow[1] >> 4)
    }

    #[inline(always)]
    pub const fn payload_len(&self) -> usize {
        u16::from_be_bytes(self.payload_len) as usize
    }

    /// The header found at the start of `bytes`.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8; IPV6_HLEN]) -> Self {
        let mut header = Self {
            version_class_flow: [bytes[0], bytes[1], bytes[2], bytes[3]],
            payload_len: [bytes[4], bytes[5]],
            next_header: bytes[6],
            hop_limit: bytes[7],
            src: [0; 16],
            dst: [0; 16],
        };
        header.src.copy_from_slice(&bytes[8..24]);
        header.dst.copy_from_slice(&bytes[24..40]);
        header
    }

    /// The header as it appears on the wire.
    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; IPV6_HLEN] {
        let mut bytes = [0; IPV6_HLEN];
        bytes[0..4].copy_from_slice(&self.version_class_flow);
        bytes[4..6].copy_from_slice(&self.payload_len);
        bytes[6] = self.next_header;
        bytes[7] = self.hop_limit;
        bytes[8..24].copy_from_slice(&self.src);
        bytes[24..40].copy_from_slice(&self.dst);
        bytes
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FragmentHeader {
    pub next_header: u8,
    pub reserved: u8,
    pub offset_flags: [u8; 2],
    pub id: [u8; 4],
}

impl FragmentHeader {
    #[inline(always)]
    pub const fn fragment(&self) -> Fragment {
        let offset_flags = u16::from_be_bytes(self.offset_flags);
        Fragment::new(u32::from_be_bytes(self.id), offset_flags >> 3, offset_flags & IPV6_FRAG_MF != 0)
    }

    #[inline(always)]
    pub const fn new(next_header: u8, fragment: Fragment) -> Self {
        let offset_flags = (fragment.offset << 3) | if fragment.more() { IPV6_FRAG_MF } else { 0 };
        Self { next_header, reserved: 0, offset_flags: offset_flags.to_be_bytes(), id: fragment.id.to_be_bytes() }
    }

    /// The header found at the start of `bytes`.
    #[inline(always)]
    pub const fn from_bytes(bytes: &[u8; FRAGMENT_HLEN]) -> Self {
        let [next_header, reserved, o0, o1, i0, i1, i2, i3] = *bytes;
        Self { next_header, reserved, offset_flags: [o0, o1], id: [i0, i1, i2, i3] }
    }

    /// The header as it appears on the wire.
    #[inline(always)]
    pub const fn to_bytes(&self) -> [u8; FRAGMENT_HLEN] {
        let Self { next_header, reserved, offset_flags: [o0, o1], id: [i0, i1, i2, i3] } = *self;
        [next_header, reserved, o0, o1, i0, i1, i2, i3]
    }
}

/// Generic ICMPv4/ICMPv6 header: type, code, checksum and the four
/// type-specific bytes (identifier/sequence, pointer, MTU, ...).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcmpHeader {
    pub ty: u8,
    pub code: u8,
    pub checksum: [u8; 2],
    pub rest: [u8; 4],
}

impl IcmpHeader {
    #[inline(always)]
    pub const fn checksum(&self) -> u16 {
        u16::from_be_bytes(self.checksum)
    }

    /// Sum of every header word except the checksum field.
    #[inline(always)]
    pub fn sum_without_checksum(&self) -> Sum {
        Sum::from_word(u16::from_be_bytes([self.ty, self.code])).add_bytes(&self.rest)
    }
}

/// Fragmentation fields shared by IPv4 and the IPv6 Fragment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// Identification (16 significant bits when it comes from IPv4).
    pub id: u32,
    /// Fragment offset in 8-octet units.
    pub offset: u16,
    /// More-fragments flag. A `u8` rather than a `bool`: a `bool` would give
    /// `Option<Fragment>` a niche, whose BTF encoding the kernel rejects.
    more: u8,
}

impl Fragment {
    #[inline(always)]
    pub const fn new(id: u32, offset: u16, more: bool) -> Self {
        Self { id, offset, more: more as u8 }
    }

    /// More-fragments flag.
    #[inline(always)]
    pub const fn more(&self) -> bool {
        self.more != 0
    }

    /// Whether this fragment carries the transport header.
    #[inline(always)]
    pub const fn is_first(&self) -> bool {
        self.offset == 0
    }

    /// A Fragment header that describes a whole datagram (RFC 6946).
    #[inline(always)]
    pub const fn is_atomic(&self) -> bool {
        self.offset == 0 && !self.more()
    }
}

/// Maps the IPv6 next-header value of a translated payload to IPv4.
#[inline(always)]
pub const fn ipv4_protocol_for(next_header: u8) -> u8 {
    match next_header {
        IPPROTO_ICMPV6 => IPPROTO_ICMP,
        other => other,
    }
}

/// Maps the IPv4 protocol of a translated payload to an IPv6 next header.
#[inline(always)]
pub const fn ipv6_next_header_for(protocol: u8) -> u8 {
    match protocol {
        IPPROTO_ICMP => IPPROTO_ICMPV6,
        other => other,
    }
}

/// Inputs for an IPv6 → IPv4 header translation.
#[derive(Clone, Copy, Debug)]
pub struct ToIpv4 {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    /// IPv4 protocol of the payload.
    pub protocol: u8,
    /// Transport payload length (IPv6 payload minus extension headers).
    pub payload_len: usize,
    /// From the IPv6 Fragment header, if present.
    pub fragment: Option<Fragment>,
    /// Identification used when the packet may be fragmented by IPv4
    /// routers ([`may_be_fragmented`]); ignored otherwise.
    pub random_id: u16,
}

/// Builds the IPv4 header for a translated IPv6 packet (RFC 7915 §5.1).
/// IPv6 options are never translated, so the result has no options.
#[inline(always)]
pub fn translate_ipv6_header(ipv6: &Ipv6Header, to: &ToIpv4) -> Ipv4Header {
    let total_len = IPV4_HLEN + to.payload_len;
    let (id, flags_offset) = match to.fragment {
        Some(fragment) => (fragment.id as u16, Ipv4Header::fragment_fields(fragment)),
        None if may_be_fragmented(to.payload_len) => (to.random_id, [0; 2]),
        None => (0, IPV4_FLAG_DF.to_be_bytes()),
    };
    let mut header = Ipv4Header {
        version_ihl: 0x45,
        tos: ipv6.traffic_class(),
        total_len: (total_len as u16).to_be_bytes(),
        id: id.to_be_bytes(),
        flags_offset,
        ttl: ipv6.hop_limit,
        protocol: to.protocol,
        checksum: [0; 2],
        src: to.src,
        dst: to.dst,
    };
    header.fill_checksum();
    header
}

/// Inputs for an IPv4 → IPv6 header translation.
#[derive(Clone, Copy, Debug)]
pub struct ToIpv6<'a> {
    pub src: &'a [u8; 16],
    pub dst: &'a [u8; 16],
    /// IPv6 next header (the Fragment header's value when one follows).
    pub next_header: u8,
    /// IPv6 payload length, Fragment header included.
    pub payload_len: usize,
}

/// Builds the IPv6 header for a translated IPv4 packet (RFC 7915 §4.1).
/// The flow label is zero; IPv4 options are dropped.
#[inline(always)]
pub fn translate_ipv4_header(ipv4: &Ipv4Header, to: &ToIpv6) -> Ipv6Header {
    Ipv6Header {
        version_class_flow: [0x60 | (ipv4.tos >> 4), ipv4.tos << 4, 0, 0],
        payload_len: (to.payload_len as u16).to_be_bytes(),
        next_header: to.next_header,
        hop_limit: ipv4.ttl,
        src: *to.src,
        dst: *to.dst,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::IPPROTO_TCP;

    fn ipv6_header(traffic_class: u8, hop_limit: u8) -> Ipv6Header {
        Ipv6Header {
            version_class_flow: [0x60 | (traffic_class >> 4), (traffic_class << 4) | 0x0a, 0xbc, 0xde],
            payload_len: 100u16.to_be_bytes(),
            next_header: IPPROTO_TCP,
            hop_limit,
            src: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            dst: [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 7],
        }
    }

    fn to_ipv4(payload_len: usize, fragment: Option<Fragment>) -> ToIpv4 {
        ToIpv4 {
            src: [10, 64, 0, 1],
            dst: [198, 51, 100, 7],
            protocol: IPPROTO_TCP,
            payload_len,
            fragment,
            random_id: 0x1234,
        }
    }

    #[test]
    fn ipv6_to_ipv4_copies_fields() {
        let header = translate_ipv6_header(&ipv6_header(0xb8, 63), &to_ipv4(100, None));
        assert_eq!(header.version(), 4);
        assert_eq!(header.header_len(), 20);
        assert_eq!(header.tos, 0xb8);
        assert_eq!(header.ttl, 63);
        assert_eq!(header.total_len(), 120);
        assert_eq!(header.protocol, IPPROTO_TCP);
        assert_eq!(Sum::of(&header.to_bytes()).checksum(), 0, "header checksum must verify");
    }

    #[test]
    fn small_packets_may_be_fragmented() {
        let header = translate_ipv6_header(&ipv6_header(0, 64), &to_ipv4(DF_THRESHOLD - 20, None));
        assert_eq!(header.flags_offset, [0, 0]);
        assert_eq!(header.id, 0x1234u16.to_be_bytes());
    }

    #[test]
    fn large_packets_set_df() {
        let header = translate_ipv6_header(&ipv6_header(0, 64), &to_ipv4(DF_THRESHOLD - 19, None));
        assert_eq!(u16::from_be_bytes(header.flags_offset), IPV4_FLAG_DF);
        assert_eq!(header.id, [0, 0]);
    }

    #[test]
    fn fragments_carry_over() {
        let fragment = Fragment::new(0xdead_beef, 185, true);
        let header = translate_ipv6_header(&ipv6_header(0, 64), &to_ipv4(1480, Some(fragment)));
        assert_eq!(header.id, 0xbeefu16.to_be_bytes());
        assert_eq!(header.fragment(), Some(Fragment::new(0xbeef, 185, true)));
    }

    #[test]
    fn ipv4_to_ipv6_copies_fields() {
        let mut ipv4 = Ipv4Header { version_ihl: 0x45, tos: 0xb8, ttl: 57, ..Default::default() };
        ipv4.fill_checksum();
        let to = ToIpv6 { src: &[1; 16], dst: &[2; 16], next_header: IPPROTO_TCP, payload_len: 77 };
        let header = translate_ipv4_header(&ipv4, &to);
        assert_eq!(header.version(), 6);
        assert_eq!(header.traffic_class(), 0xb8);
        assert_eq!(header.hop_limit, 57);
        assert_eq!(header.payload_len(), 77);
        assert_eq!(header.version_class_flow[1] & 0x0f, 0, "flow label must be zero");
    }

    #[test]
    fn fragment_header_round_trip() {
        let fragment = Fragment::new(0xbeef, 1234, true);
        assert_eq!(FragmentHeader::new(IPPROTO_TCP, fragment).fragment(), fragment);
    }

    #[test]
    fn headers_round_trip_through_bytes() {
        let ipv4 = translate_ipv6_header(&ipv6_header(0xb8, 63), &to_ipv4(100, Some(Fragment::new(7, 185, true))));
        assert_eq!(Ipv4Header::from_bytes(&ipv4.to_bytes()), ipv4);
        assert_eq!(ipv4.to_bytes()[..2], [0x45, 0xb8]);
        assert_eq!(ipv4.to_bytes()[12..], [10, 64, 0, 1, 198, 51, 100, 7]);
        let ipv6 = ipv6_header(0xb8, 63);
        assert_eq!(Ipv6Header::from_bytes(&ipv6.to_bytes()), ipv6);
        assert_eq!(ipv6.to_bytes()[6..8], [IPPROTO_TCP, 63]);
        let fragment = FragmentHeader::new(IPPROTO_TCP, Fragment::new(0x0102_0304, 185, true));
        assert_eq!(FragmentHeader::from_bytes(&fragment.to_bytes()), fragment);
        assert_eq!(fragment.to_bytes(), [IPPROTO_TCP, 0, 0x05, 0xc9, 1, 2, 3, 4]);
    }

    #[test]
    fn unfragmented_ipv4_has_no_fragment() {
        let ipv4 = Ipv4Header { flags_offset: IPV4_FLAG_DF.to_be_bytes(), ..Default::default() };
        assert_eq!(ipv4.fragment(), None);
    }

    #[test]
    fn a_fragment_knows_its_place_in_the_datagram() {
        let first = Fragment::new(7, 0, true);
        assert!(first.is_first() && !first.is_atomic() && first.more());
        let middle = Fragment::new(7, 185, true);
        assert!(!middle.is_first() && !middle.is_atomic());
        let last = Fragment::new(7, 370, false);
        assert!(!last.is_first() && !last.is_atomic() && !last.more());
        // RFC 6946: a Fragment header on a datagram that is not fragmented.
        let atomic = Fragment::new(7, 0, false);
        assert!(atomic.is_first() && atomic.is_atomic());
    }

    #[test]
    fn ipv4_fragment_fields_round_trip() {
        for fragment in [Fragment::new(0x1234, 0, true), Fragment::new(0x1234, 0x1fff, false)] {
            let header = Ipv4Header {
                id: (fragment.id as u16).to_be_bytes(),
                flags_offset: Ipv4Header::fragment_fields(fragment),
                ..Ipv4Header::default()
            };
            assert_eq!(header.fragment(), Some(fragment));
        }
        // DF alone is not fragmentation.
        let unfragmented = Ipv4Header { flags_offset: IPV4_FLAG_DF.to_be_bytes(), ..Ipv4Header::default() };
        assert_eq!(unfragmented.fragment(), None);
    }

    #[test]
    fn only_icmp_changes_its_protocol_number() {
        for protocol in 0..=255u8 {
            let to_ipv4 = if protocol == IPPROTO_ICMPV6 { IPPROTO_ICMP } else { protocol };
            let to_ipv6 = if protocol == IPPROTO_ICMP { IPPROTO_ICMPV6 } else { protocol };
            assert_eq!(ipv4_protocol_for(protocol), to_ipv4);
            assert_eq!(ipv6_next_header_for(protocol), to_ipv6);
        }
    }

    #[test]
    fn addresses_and_ether_type_read_in_network_order() {
        let header = Ipv4Header { src: [192, 0, 2, 1], dst: [198, 51, 100, 2], ..Ipv4Header::default() };
        assert_eq!((header.src_u32(), header.dst_u32()), (0xc000_0201, 0xc633_6402));
        let frame = EthHeader { ether_type: [0x86, 0xdd], ..EthHeader::default() };
        assert_eq!(frame.ether_type(), crate::proto::ETH_P_IPV6);
    }

    /// The checksum an option-less header gets verifies as the receiver
    /// checks it: the whole header sums to all ones.
    #[test]
    fn a_filled_header_checksum_verifies() {
        let mut header = Ipv4Header {
            version_ihl: 0x45,
            tos: 0x10,
            total_len: 1500u16.to_be_bytes(),
            id: [0xab, 0xcd],
            flags_offset: IPV4_FLAG_DF.to_be_bytes(),
            ttl: 63,
            protocol: 6,
            checksum: [0xff, 0xff],
            src: [10, 64, 0, 5],
            dst: [192, 0, 2, 2],
        };
        header.fill_checksum();
        assert_eq!(Sum::of(&header.to_bytes()).value(), 0xffff);
        assert_ne!(header.checksum, [0xff, 0xff], "the stale value is not part of the sum");
    }
}
