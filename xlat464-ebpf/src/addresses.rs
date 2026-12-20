//! Which address a translated packet gets, in either role.
//!
//! As a NAT64 (the router's role), IPv6 clients are bound to pool addresses
//! and IPv4 hosts appear inside the NAT64 prefix. As a CLAT (a host's role,
//! [`config::is_clat`]) it is the other way round and stateless: the host's
//! one IPv4 address appears as its CLAT IPv6 address, and IPv4 destinations
//! are embedded in the prefix. Everything else about translation is the
//! same, so the two roles differ only here and in which packets the
//! programs pick up.

use xlat464_common::{
    addr::{self, DUMMY_IPV4_SOURCE},
    header::{Ipv4Header, Ipv6Header},
    maps::Counter,
};

use crate::{
    config::{self, DomainId},
    mapping,
    outcome::{Failure, Result},
};

/// IPv6 → IPv4: the source of a packet sent by `ipv6`. As a NAT64, the
/// client's pool address, bound on first contact.
#[inline(always)]
pub fn ipv4_source(ipv6: &[u8; 16], domain: DomainId) -> Result<[u8; 4]> {
    if config::is_clat() {
        // Only the NAT64 speaks for IPv4 hosts.
        if !domain.contains(ipv6) {
            return Err(Failure::Reject(Counter::RejectedSource));
        }
        return Ok(domain.extract(ipv6));
    }
    mapping::ipv4_for_client(ipv6, domain)
}

/// IPv6 → IPv4: the destination of a packet sent to `ipv6`, which the
/// caller has matched against the domain's prefix or the CLAT address.
#[inline(always)]
pub fn ipv4_destination(ipv6: &[u8; 16], domain: DomainId) -> Result<[u8; 4]> {
    if config::is_clat() {
        return Ok(config::clat_ipv4());
    }
    let ipv4 = domain.extract(ipv6);
    if domain.is_forbidden_destination(ipv4) {
        return Err(Failure::Reject(Counter::RejectedDestination));
    }
    Ok(ipv4)
}

/// IPv6 → IPv4: the source of a translated ICMPv6 error. Errors may come
/// from IPv6 routers that have no IPv4 representation; those use the
/// RFC 7600 dummy address.
#[inline(always)]
pub fn ipv4_error_source(ipv6: &[u8; 16], domain: DomainId) -> [u8; 4] {
    if config::is_clat() {
        return if domain.contains(ipv6) { domain.extract(ipv6) } else { DUMMY_IPV4_SOURCE };
    }
    mapping::ipv4_for_error_source(ipv6, domain)
}

/// IPv6 → IPv4: source and destination of the packet an ICMPv6 error
/// quotes, which travelled in the opposite direction.
#[inline(always)]
pub fn ipv4_quoted(quoted: &Ipv6Header, domain: DomainId) -> Result<([u8; 4], [u8; 4])> {
    if config::is_clat() {
        // This host sent it, to an IPv4 host.
        if quoted.src != config::clat_ipv6() || !domain.contains(&quoted.dst) {
            return Err(Failure::MALFORMED);
        }
        return Ok((config::clat_ipv4(), domain.extract(&quoted.dst)));
    }
    // An IPv4 host sent it, to a client.
    if !domain.contains(&quoted.src) {
        return Err(Failure::MALFORMED);
    }
    let dst = mapping::existing_ipv4_for_client(&quoted.dst, domain).ok_or(Failure::Drop(Counter::DroppedNoBinding))?;
    Ok((domain.extract(&quoted.src), dst))
}

/// IPv4 → IPv6: the source of a packet sent by `ipv4`.
#[inline(always)]
pub fn ipv6_source(ipv4: [u8; 4], domain: DomainId) -> [u8; 16] {
    if config::is_clat() { config::clat_ipv6() } else { domain.embed(ipv4) }
}

/// IPv4 → IPv6: the destination of a packet sent to `ipv4`. As a NAT64,
/// the client bound to that pool address, whose `slot` the caller found.
#[inline(always)]
pub fn ipv6_destination(ipv4: [u8; 4], domain: DomainId, slot: u32) -> Result<[u8; 16]> {
    if config::is_clat() {
        if addr::is_unroutable_ipv4(u32::from_be_bytes(ipv4)) {
            return Err(Failure::Reject(Counter::RejectedDestination));
        }
        return Ok(domain.embed(ipv4));
    }
    mapping::client_for_slot(slot, domain).ok_or(Failure::Drop(Counter::DroppedNoBinding))
}

/// IPv4 → IPv6: source and destination of the packet an ICMPv4 error
/// quotes, which travelled in the opposite direction.
#[inline(always)]
pub fn ipv6_quoted(quoted: &Ipv4Header, domain: DomainId) -> Result<([u8; 16], [u8; 16])> {
    if config::is_clat() {
        // An IPv4 host sent it, to this host.
        if quoted.dst != config::clat_ipv4() {
            return Err(Failure::MALFORMED);
        }
        return Ok((domain.embed(quoted.src), config::clat_ipv6()));
    }
    // A client sent it, from its pool address in this domain.
    let slot = domain.slot_of(quoted.src_u32()).ok_or(Failure::MALFORMED)?;
    let src = mapping::client_for_slot(slot, domain).ok_or(Failure::Drop(Counter::DroppedNoBinding))?;
    Ok((src, domain.embed(quoted.dst)))
}
