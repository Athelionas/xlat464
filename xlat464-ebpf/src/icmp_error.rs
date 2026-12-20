//! Rewriting ICMP errors, shared by both directions.
//!
//! An error is translated in two steps that run as separate BPF
//! subprograms, so their stack frames are not stacked on top of each other:
//! a direction-specific *plan* validates the packet and fills in an
//! [`IcmpErrorRewrite`] without modifying anything, then [`apply`] rewrites
//! the packet. The rewrite record lives in a per-CPU map because two full
//! IP headers do not fit the 512-byte BPF stack next to the caller frames.

use core::mem::size_of;

use xlat464_common::{checksum::Sum, header::IcmpHeader, proto::ICMP_HLEN};

use crate::{outcome::Result, packet::Packet, quoted::QuotedPatch};

/// Everything needed to rewrite an ICMP error whose outer and quoted IP
/// headers are translated to `H` (`Ipv4Header` or `Ipv6Header`).
pub struct IcmpErrorRewrite<H> {
    pub outer: H,
    /// ICMP header with a zero checksum; the checksum is computed last.
    pub icmp: IcmpHeader,
    pub quoted: H,
    pub patch: QuotedPatch,
    pub ether_type: u16,
    /// Length of outer, ICMP and quoted headers before translation.
    pub old_headers_len: usize,
    /// Length of the translated ICMP message.
    pub icmp_len: usize,
    /// Pseudo-header sum covered by the ICMP checksum (zero for ICMPv4).
    pub pseudo_header: Sum,
}

/// Rewrites the packet as planned. Resulting layout:
/// `[outer H][ICMP][quoted H][quoted transport ...]`.
#[inline(never)]
pub fn apply<H>(pkt: &Packet, rewrite: &IcmpErrorRewrite<H>) -> Result<()> {
    let header_len = size_of::<H>();
    let icmp_offset = pkt.l3 + header_len;
    let quoted_offset = icmp_offset + ICMP_HLEN;

    pkt.replace_headers(rewrite.ether_type, rewrite.old_headers_len, header_len + ICMP_HLEN + header_len)?;
    pkt.resize(icmp_offset + rewrite.icmp_len)?;
    pkt.store(pkt.l3, &rewrite.outer)?;
    pkt.store(icmp_offset, &rewrite.icmp)?;
    pkt.store(quoted_offset, &rewrite.quoted)?;
    rewrite.patch.apply(pkt, quoted_offset + header_len)?;

    pkt.linearize()?;
    let checksum = pkt.sum(icmp_offset, rewrite.icmp_len)?.add(rewrite.pseudo_header).checksum();
    pkt.store(icmp_offset + 2, &checksum.to_be_bytes())
}
