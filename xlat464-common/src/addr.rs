//! IPv4-embedded IPv6 addresses (RFC 6052) and IPv4 address classification.

/// The RFC 6052 well-known prefix `64:ff9b::/96`.
pub const WELL_KNOWN_PREFIX: [u8; 16] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
pub const WELL_KNOWN_PREFIX_LEN: u32 = 96;

/// Prefix lengths permitted by RFC 6052 §2.2.
pub const VALID_PREFIX_LENGTHS: [u32; 6] = [32, 40, 48, 56, 64, 96];

/// RFC 7600 dummy IPv4 address, used as the source of translated ICMPv6
/// errors whose IPv6 source has no IPv4 representation.
pub const DUMMY_IPV4_SOURCE: [u8; 4] = [192, 0, 0, 8];

/// Longest prefix that still leaves room for an embedded IPv4 address.
const MAX_PREFIX_BYTES: usize = 12;

pub const fn is_valid_prefix_len(prefix_len: u32) -> bool {
    matches!(prefix_len, 32 | 40 | 48 | 56 | 64 | 96)
}

/// Positions of the four IPv4 octets inside the IPv6 address. Octet 8 (the
/// RFC 6052 "u" octet) is always skipped and left zero.
#[inline(always)]
const fn ipv4_octet_positions(prefix_len: u32) -> [usize; 4] {
    match prefix_len {
        32 => [4, 5, 6, 7],
        40 => [5, 6, 7, 9],
        48 => [6, 7, 9, 10],
        56 => [7, 9, 10, 11],
        64 => [9, 10, 11, 12],
        _ => [12, 13, 14, 15],
    }
}

/// Whether `addr` falls inside `prefix/prefix_len`.
#[inline(always)]
pub fn has_prefix(addr: &[u8; 16], prefix: &[u8; 16], prefix_len: u32) -> bool {
    let prefix_bytes = (prefix_len / 8) as usize;
    let mut i = 0;
    while i < MAX_PREFIX_BYTES {
        if i < prefix_bytes && addr[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Builds the IPv4-embedded IPv6 address for `ipv4`. All bits of `prefix`
/// beyond `prefix_len` must be zero (validated when the prefix is configured).
#[inline(always)]
pub fn embed(prefix: &[u8; 16], prefix_len: u32, ipv4: [u8; 4]) -> [u8; 16] {
    let mut addr = *prefix;
    let positions = ipv4_octet_positions(prefix_len);
    let mut i = 0;
    while i < 4 {
        addr[positions[i]] = ipv4[i];
        i += 1;
    }
    addr
}

/// Recovers the IPv4 address embedded in `addr`.
#[inline(always)]
pub fn extract(addr: &[u8; 16], prefix_len: u32) -> [u8; 4] {
    let positions = ipv4_octet_positions(prefix_len);
    [addr[positions[0]], addr[positions[1]], addr[positions[2]], addr[positions[3]]]
}

/// Destinations that must never be reached through the translator: "this
/// network", loopback, link-local, multicast, reserved and broadcast.
#[inline(always)]
pub const fn is_unroutable_ipv4(addr: u32) -> bool {
    in_net(addr, 0x0000_0000, 8) || in_net(addr, 0x7f00_0000, 8) || in_net(addr, 0xa9fe_0000, 16) || addr >= 0xe000_0000
}

/// RFC 6890 special-purpose ranges that are not globally reachable. RFC 6052
/// §3.1 forbids representing them with the well-known prefix.
#[inline(always)]
pub const fn is_non_global_ipv4(addr: u32) -> bool {
    in_net(addr, 0x0a00_0000, 8)
        || in_net(addr, 0x6440_0000, 10)
        || in_net(addr, 0xac10_0000, 12)
        || in_net(addr, 0xc000_0000, 24)
        || in_net(addr, 0xc000_0200, 24)
        || in_net(addr, 0xc0a8_0000, 16)
        || in_net(addr, 0xc612_0000, 15)
        || in_net(addr, 0xc633_6400, 24)
        || in_net(addr, 0xcb00_7100, 24)
}

#[inline(always)]
const fn in_net(addr: u32, net: u32, len: u32) -> bool {
    (addr ^ net) >> (32 - len) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(s: &str) -> [u8; 16] {
        s.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    const EXAMPLE_V4: [u8; 4] = [192, 0, 2, 33];

    /// RFC 6052 §2.4 table of examples.
    const RFC6052_EXAMPLES: [(&str, u32, &str); 6] = [
        ("2001:db8::", 32, "2001:db8:c000:221::"),
        ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
        ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
        ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
        ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100:0"),
        ("2001:db8:122:344::", 96, "2001:db8:122:344::c000:221"),
    ];

    #[test]
    fn embeds_rfc6052_examples() {
        for (prefix, len, expected) in RFC6052_EXAMPLES {
            assert_eq!(embed(&v6(prefix), len, EXAMPLE_V4), v6(expected), "/{len}");
        }
    }

    #[test]
    fn extracts_rfc6052_examples() {
        for (_, len, embedded) in RFC6052_EXAMPLES {
            assert_eq!(extract(&v6(embedded), len), EXAMPLE_V4, "/{len}");
        }
    }

    #[test]
    fn prefix_match() {
        let addr = v6("64:ff9b::c000:221");
        assert!(has_prefix(&addr, &WELL_KNOWN_PREFIX, 96));
        assert!(!has_prefix(&v6("2001:db8::1"), &WELL_KNOWN_PREFIX, 96));
        assert!(has_prefix(&v6("2001:db8:122:344::1"), &v6("2001:db8:122::"), 48));
    }

    #[test]
    fn classifies_ipv4() {
        let ip = |s: &str| u32::from(s.parse::<std::net::Ipv4Addr>().unwrap());
        assert!(is_unroutable_ipv4(ip("127.0.0.1")));
        assert!(is_unroutable_ipv4(ip("224.0.0.1")));
        assert!(is_unroutable_ipv4(ip("255.255.255.255")));
        assert!(is_unroutable_ipv4(ip("169.254.1.1")));
        assert!(!is_unroutable_ipv4(ip("198.51.100.7")));
        assert!(is_non_global_ipv4(ip("10.1.2.3")));
        assert!(is_non_global_ipv4(ip("172.31.255.255")));
        assert!(!is_non_global_ipv4(ip("172.32.0.0")));
        assert!(is_non_global_ipv4(ip("100.127.0.1")));
        assert!(!is_non_global_ipv4(ip("100.128.0.1")));
        assert!(is_non_global_ipv4(ip("192.168.0.1")));
        assert!(!is_non_global_ipv4(ip("8.8.8.8")));
    }
}
