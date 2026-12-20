//! Validating an IPv4 packet and locating its payload.

use xlat464_common::{
    header::{Fragment, Ipv4Header},
    proto::{FRAGMENT_HLEN, IPV4_HLEN},
};

use crate::{
    outcome::{Failure, Result},
    packet::Packet,
};

const OPTION_END: u8 = 0;
const OPTION_NOP: u8 = 1;
const OPTION_LOOSE_SOURCE_ROUTE: u8 = 131;
const OPTION_STRICT_SOURCE_ROUTE: u8 = 137;
/// Upper bound on options in a 40-byte option area.
const MAX_OPTIONS: usize = 40;

pub struct Payload {
    pub protocol: u8,
    /// Offset of the upper-layer header.
    pub offset: usize,
    /// IPv4 header length, options included.
    pub header_len: usize,
    /// Upper-layer length.
    pub len: usize,
    pub fragment: Option<Fragment>,
}

impl Payload {
    /// Kept out of line so its temporaries do not enlarge the caller's
    /// stack frame, which nests the translation subprograms.
    #[inline(never)]
    pub fn parse(pkt: &Packet, ipv4: &Ipv4Header) -> Result<Self> {
        let header_len = ipv4.header_len();
        let total_len = ipv4.total_len();
        if ipv4.version() != 4 || header_len < IPV4_HLEN || total_len < header_len || pkt.l3 + total_len > pkt.len() {
            return Err(Failure::MALFORMED);
        }
        if header_len > IPV4_HLEN && has_unexpired_source_route(pkt, header_len)? {
            // RFC 7915 §4.1: such packets must be discarded.
            return Err(Failure::UNSUPPORTED);
        }
        Ok(Self {
            protocol: ipv4.protocol,
            offset: pkt.l3 + header_len,
            header_len,
            len: total_len - header_len,
            fragment: ipv4.fragment(),
        })
    }

    /// Whether this packet starts with the transport header.
    #[inline(always)]
    pub fn has_transport_header(&self) -> bool {
        self.fragment.is_none_or(|fragment| fragment.is_first())
    }

    /// Size of the IPv6 Fragment header the translation needs.
    #[inline(always)]
    pub fn fragment_header_len(&self) -> usize {
        if self.fragment.is_some() { FRAGMENT_HLEN } else { 0 }
    }
}

/// Scans the IPv4 options for a loose or strict source route that still has
/// hops to visit (pointer not past the end of the route).
#[inline(always)]
fn has_unexpired_source_route(pkt: &Packet, header_len: usize) -> Result<bool> {
    let end = pkt.l3 + header_len;
    let mut offset = pkt.l3 + IPV4_HLEN;
    for _ in 0..MAX_OPTIONS {
        if offset >= end {
            break;
        }
        let kind: u8 = pkt.load(offset)?;
        match kind {
            OPTION_END => break,
            OPTION_NOP => offset += 1,
            _ => {
                let [_, len, pointer]: [u8; 3] = pkt.load(offset)?;
                let is_source_route = matches!(kind, OPTION_LOOSE_SOURCE_ROUTE | OPTION_STRICT_SOURCE_ROUTE);
                if is_source_route && pointer <= len {
                    return Ok(true);
                }
                if len < 2 {
                    return Err(Failure::MALFORMED);
                }
                offset += len as usize;
            }
        }
    }
    Ok(false)
}
