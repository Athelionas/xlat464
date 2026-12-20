//! Locating the upper-layer payload behind IPv6 extension headers.

use xlat464_common::{
    header::{Fragment, FragmentHeader, Ipv6Header},
    proto::{
        FRAGMENT_HLEN, IPPROTO_FRAGMENT, IPPROTO_ROUTING, IPV4_HLEN, IPV6_HLEN, is_skippable_extension_header,
        is_untranslatable_next_header,
    },
};

use crate::{
    outcome::{Failure, Result},
    packet::Packet,
};

/// Extension headers walked before giving up.
const MAX_EXTENSION_HEADERS: usize = 8;

pub struct Payload {
    /// Upper-layer protocol (IPv6 numbering).
    pub protocol: u8,
    /// Offset of the upper-layer header.
    pub offset: usize,
    /// Upper-layer length: IPv6 payload length minus extension headers.
    pub len: usize,
    /// Total length of the extension headers, which are not translated.
    pub extension_len: usize,
    pub fragment: Option<Fragment>,
}

impl Payload {
    /// Kept out of line so its temporaries do not enlarge the caller's
    /// stack frame, which nests the translation subprograms.
    #[inline(never)]
    pub fn parse(pkt: &Packet, ipv6: &Ipv6Header) -> Result<Self> {
        let payload_len = ipv6.payload_len();
        if payload_len == 0 {
            // Jumbogram or BIG TCP super-packet.
            return Err(Failure::UNSUPPORTED);
        }
        let start = pkt.l3 + IPV6_HLEN;
        if start + payload_len > pkt.len() {
            return Err(Failure::MALFORMED);
        }

        let mut protocol = ipv6.next_header;
        let mut offset = start;
        let mut fragment = None;
        for _ in 0..MAX_EXTENSION_HEADERS {
            if !is_skippable_extension_header(protocol) {
                break;
            }
            (protocol, offset) = skip_extension_header(pkt, protocol, offset, &mut fragment)?;
        }
        if is_skippable_extension_header(protocol) || is_untranslatable_next_header(protocol) {
            return Err(Failure::UNSUPPORTED);
        }

        let extension_len = offset - start;
        if extension_len > payload_len {
            return Err(Failure::MALFORMED);
        }
        let len = payload_len - extension_len;
        if IPV4_HLEN + len > u16::MAX as usize {
            return Err(Failure::UNSUPPORTED);
        }
        Ok(Self { protocol, offset, len, extension_len, fragment })
    }

    /// Whether this packet starts with the transport header (it is not a
    /// non-initial fragment).
    #[inline(always)]
    pub fn has_transport_header(&self) -> bool {
        self.fragment.is_none_or(|fragment| fragment.is_first())
    }

    /// Whether the datagram is split across several packets.
    #[inline(always)]
    pub fn is_fragmented(&self) -> bool {
        self.fragment.is_some_and(|fragment| !fragment.is_atomic())
    }
}

/// Steps over one extension header, returning the next header value and
/// offset.
#[inline(always)]
fn skip_extension_header(
    pkt: &Packet,
    kind: u8,
    offset: usize,
    fragment: &mut Option<Fragment>,
) -> Result<(u8, usize)> {
    if kind == IPPROTO_FRAGMENT {
        if fragment.is_some() {
            return Err(Failure::MALFORMED);
        }
        let header: FragmentHeader = pkt.load(offset)?;
        if !header.fragment().is_atomic() && is_skippable_extension_header(header.next_header) {
            // Extension headers in the fragmentable part are only present
            // in the first fragment: removing them there would shift its
            // data against the offsets of the other fragments, in which
            // the same bytes are payload.
            return Err(Failure::UNSUPPORTED);
        }
        *fragment = Some(header.fragment());
        return Ok((header.next_header, offset + FRAGMENT_HLEN));
    }
    let [next_header, len_units, _routing_type, segments_left]: [u8; 4] = pkt.load(offset)?;
    if kind == IPPROTO_ROUTING && segments_left != 0 {
        // RFC 7915 §5.1: such packets must not be translated.
        return Err(Failure::UNSUPPORTED);
    }
    Ok((next_header, offset + (len_units as usize + 1) * 8))
}
