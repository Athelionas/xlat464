//! The transport header quoted inside an ICMP error.
//!
//! After the quoted IP header is translated, the quoted transport checksum
//! is updated too (RFC 7915 §4.3, §5.3), but only when it was quoted: ICMP
//! errors may carry as little as 8 bytes of it.

use xlat464_common::{
    checksum::{self, Sum},
    icmp::{self, PseudoHeader},
    proto::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_UDP, pseudo_header_checksum_offset},
};

use crate::{
    outcome::{Failure, Result},
    packet::Packet,
};

/// Where the quoted transport header is, before translation.
pub struct QuotedTransport {
    /// Protocol as stated by the quoted header (before translation).
    pub protocol: u8,
    pub offset: usize,
    /// Quoted transport bytes that remain after translation.
    pub available: usize,
}

/// How the quoted IP header changed.
pub struct HeaderChange {
    /// Pseudo-header address difference, for TCP/UDP-like checksums.
    pub address_delta: Sum,
    /// Pseudo-header change for a quoted ICMP echo.
    pub echo_pseudo_header: PseudoHeader,
    pub to_ipv4: bool,
}

/// Bytes to write over the translated quoted transport header.
pub enum QuotedPatch {
    None,
    Checksum { offset: usize, value: [u8; 2] },
    EchoHead([u8; 4]),
}

impl QuotedPatch {
    /// Computes the patch from the packet before it is restructured.
    #[inline(always)]
    pub fn plan(pkt: &Packet, quoted: &QuotedTransport, change: &HeaderChange) -> Result<Self> {
        match quoted.protocol {
            IPPROTO_ICMP | IPPROTO_ICMPV6 => Self::plan_echo(pkt, quoted, change),
            protocol => match pseudo_header_checksum_offset(protocol) {
                Some(offset) => Self::plan_checksum(pkt, quoted, offset, change.address_delta),
                None => Ok(Self::None),
            },
        }
    }

    #[inline(always)]
    fn plan_echo(pkt: &Packet, quoted: &QuotedTransport, change: &HeaderChange) -> Result<Self> {
        if quoted.available < 4 {
            return Ok(Self::None);
        }
        let head: [u8; 4] = pkt.load(quoted.offset)?;
        // Errors never quote errors, so anything but echo is malformed.
        icmp::translate_quoted_echo(head, change.to_ipv4, change.echo_pseudo_header)
            .map(Self::EchoHead)
            .ok_or(Failure::MALFORMED)
    }

    #[inline(always)]
    fn plan_checksum(pkt: &Packet, quoted: &QuotedTransport, offset: usize, delta: Sum) -> Result<Self> {
        if quoted.available < offset + 2 {
            return Ok(Self::None);
        }
        let old = u16::from_be_bytes(pkt.load(quoted.offset + offset)?);
        if old == 0 && quoted.protocol == IPPROTO_UDP {
            return Ok(Self::None);
        }
        let value = checksum::update(old, Sum::ZERO, delta).to_be_bytes();
        Ok(Self::Checksum { offset, value })
    }

    /// Writes the patch at the translated transport header's `offset`.
    #[inline(always)]
    pub fn apply(&self, pkt: &Packet, offset: usize) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Checksum { offset: field, value } => pkt.store(offset + field, value),
            Self::EchoHead(head) => pkt.store(offset, head),
        }
    }
}
