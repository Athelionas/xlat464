//! The translator's configuration. Whether the programs act as a CLAT is
//! frozen into `.rodata` by the loader before they are verified: the
//! verifier treats it as a constant and prunes the other role's branches.
//! Domains and LAN interfaces are in maps the loader fills before it
//! attaches the programs, so their number is not limited here.

use core::ptr::read_volatile;

use aya_ebpf::maps::lpm_trie::Key;
use xlat464_common::{
    maps::{ClatSettings, Domain, SOURCE_KEY_IFINDEX_BITS, source_key},
    proto::ETH_HLEN,
};

use crate::maps::{DOMAINS, INTERFACES, POOLS, PREFIXES};

#[unsafe(no_mangle)]
static CLAT: ClatSettings = ClatSettings { enabled: 0, ipv4: [0; 4], ipv6: [0; 16] };

/// Reads a load-time setting. The volatile read stops the compiler from
/// folding the defaults above; the real values are only known at load time.
#[inline(always)]
fn setting<T: Copy>(global: &'static T) -> T {
    // SAFETY: a reference is always valid for reads.
    unsafe { read_volatile(global) }
}

/// Whether the programs act as a CLAT (`xlat464_common::maps::ClatSettings`).
/// A load-time constant: the verifier prunes the other mode's branches.
#[inline(always)]
pub fn is_clat() -> bool {
    setting(&CLAT.enabled) != 0
}

/// The CLAT's IPv4 address.
#[inline(always)]
pub fn clat_ipv4() -> [u8; 4] {
    setting(&CLAT.ipv4)
}

/// The CLAT's IPv6 address.
#[inline(always)]
pub fn clat_ipv6() -> [u8; 16] {
    setting(&CLAT.ipv6)
}

/// Link-layer header length of a configured LAN interface: the offset of
/// the network header in its packets (14 on Ethernet, 0 on layer-3 devices
/// such as WireGuard or PPP). `None` for any other interface.
#[inline(always)]
pub fn link_header_len_of(ifindex: u32) -> Option<usize> {
    // SAFETY: the loader fills the map before it attaches the programs and
    // never changes it; the value is copied out at once.
    let link_header_len = *unsafe { INTERFACES.get(&ifindex) }?;
    // Two values only, whatever was loaded: the verifier follows one path
    // per distinct header length.
    Some(if link_header_len == 0 { 0 } else { ETH_HLEN })
}

/// The domain with the given index. The loader fills the map before it
/// attaches the programs and never changes it.
#[inline(always)]
fn domain(index: u32) -> Option<&'static Domain> {
    DOMAINS.get(index)
}

/// The only domain of a CLAT: the uplink and the NAT64 prefix.
#[inline(always)]
pub fn clat_domain() -> Option<&'static Domain> {
    domain(0)
}

/// The domain of interface `ifindex` whose prefix contains `ipv6`.
#[inline(always)]
pub fn domain_of_prefix(ifindex: u32, ipv6: &[u8; 16]) -> Option<&'static Domain> {
    let key = Key::new(SOURCE_KEY_IFINDEX_BITS + 128, source_key(ifindex, ipv6));
    domain(*PREFIXES.get(&key)?)
}

/// The domain whose pool contains `ipv4`, with the address's slot.
#[inline(always)]
pub fn domain_of_pool(ipv4: [u8; 4]) -> Option<(&'static Domain, u32)> {
    let domain = domain(*POOLS.get(&Key::new(32, ipv4))?)?;
    Some((domain, domain.slot_of(u32::from_be_bytes(ipv4))?))
}
