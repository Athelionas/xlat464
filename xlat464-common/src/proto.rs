//! Protocol numbers and fixed sizes used throughout the translator.

pub const ETH_HLEN: usize = 14;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;

pub const AF_INET6: u8 = 10;

pub const IPV4_HLEN: usize = 20;
pub const IPV6_HLEN: usize = 40;
pub const FRAGMENT_HLEN: usize = 8;
pub const ICMP_HLEN: usize = 8;

/// IPv6 minimum link MTU (RFC 8200). Translated ICMPv6 errors never exceed it.
pub const IPV6_MIN_MTU: usize = 1280;

pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_DCCP: u8 = 33;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_ESP: u8 = 50;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_MOBILITY: u8 = 135;
pub const IPPROTO_UDPLITE: u8 = 136;
pub const IPPROTO_HIP: u8 = 139;
pub const IPPROTO_SHIM6: u8 = 140;

/// Whether an IPv6 next-header value is an extension header this translator
/// walks over (RFC 7915 §5.1).
#[inline(always)]
pub const fn is_skippable_extension_header(next_header: u8) -> bool {
    matches!(next_header, IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS)
}

/// Offset of the checksum field of a transport protocol whose checksum
/// covers the IP pseudo-header, i.e. one that must be updated when addresses
/// change. ICMP is handled separately (only ICMPv6 has a pseudo-header).
#[inline(always)]
pub const fn pseudo_header_checksum_offset(protocol: u8) -> Option<usize> {
    match protocol {
        IPPROTO_TCP => Some(16),
        IPPROTO_UDP | IPPROTO_DCCP | IPPROTO_UDPLITE => Some(6),
        _ => None,
    }
}

/// Whether an IPv6 next-header value is an extension header that cannot be
/// translated (RFC 7915 §5.1: AH, and headers carrying IPv6-only semantics).
#[inline(always)]
pub const fn is_untranslatable_next_header(next_header: u8) -> bool {
    matches!(next_header, IPPROTO_AH | IPPROTO_NONE | IPPROTO_MOBILITY | IPPROTO_HIP | IPPROTO_SHIM6)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7915 §5.1: what is skipped, what is refused, and what is carried
    /// as a payload are three different sets.
    #[test]
    fn extension_headers_are_skipped_or_refused_never_both() {
        for next_header in 0..=255u8 {
            let skipped = matches!(next_header, 0 | 43 | 44 | 60);
            let refused = matches!(next_header, 51 | 59 | 135 | 139 | 140);
            assert_eq!(is_skippable_extension_header(next_header), skipped, "{next_header}");
            assert_eq!(is_untranslatable_next_header(next_header), refused, "{next_header}");
        }
        // ESP is opaque but translates: its checksum covers no addresses.
        assert!(!is_skippable_extension_header(IPPROTO_ESP) && !is_untranslatable_next_header(IPPROTO_ESP));
    }

    #[test]
    fn checksums_over_a_pseudo_header_are_found_at_their_offsets() {
        for protocol in 0..=255u8 {
            let expected = match protocol {
                6 => Some(16),
                17 | 33 | 136 => Some(6),
                // ICMP is translated as a whole; the rest carries no addresses.
                _ => None,
            };
            assert_eq!(pseudo_header_checksum_offset(protocol), expected, "protocol {protocol}");
        }
    }
}
