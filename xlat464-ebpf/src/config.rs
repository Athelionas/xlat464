//! Translator configuration, frozen into `.rodata` by the loader before the
//! programs are verified. The verifier treats these values as constants and
//! prunes branches that cannot be taken.

use core::ptr::read_volatile;

use xlat464_common::{
    addr,
    maps::{ClatSettings, Domain, LanInterface, MAX_DOMAINS, MAX_INTERFACES},
    proto::ETH_HLEN,
};

#[unsafe(no_mangle)]
static DOMAINS: [Domain; MAX_DOMAINS] = [Domain {
    prefix: [0; 16],
    prefix_len: 96,
    pool_base: 0,
    pool_size: 0,
    slot_base: 0,
    allow_non_global: 0,
    ifindex: 0,
}; MAX_DOMAINS];
#[unsafe(no_mangle)]
static DOMAIN_COUNT: u32 = 0;
#[unsafe(no_mangle)]
static INTERFACES: [LanInterface; MAX_INTERFACES] =
    [LanInterface { ifindex: 0, link_header_len: ETH_HLEN as u32 }; MAX_INTERFACES];
#[unsafe(no_mangle)]
static INTERFACE_COUNT: u32 = 0;
#[unsafe(no_mangle)]
static CLAT: ClatSettings = ClatSettings { enabled: 0, ipv4: [0; 4], ipv6: [0; 16] };

/// Reads a load-time setting. The volatile read stops the compiler from
/// folding the defaults above; the real values are only known at load time.
#[inline(always)]
fn setting<T: Copy>(global: &'static T) -> T {
    // SAFETY: a reference is always valid for reads.
    unsafe { read_volatile(global) }
}

/// Index of a configured translation domain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DomainId(u32);

impl DomainId {
    /// The only domain of a CLAT: the uplink and the NAT64 prefix.
    pub const CLAT: Self = Self(0);

    #[inline(always)]
    pub fn index(self) -> u32 {
        self.0
    }

    /// Masking keeps the index provably in bounds without a panic path.
    #[inline(always)]
    fn domain(self) -> &'static Domain {
        &DOMAINS[self.0 as usize & (MAX_DOMAINS - 1)]
    }

    #[inline(always)]
    pub fn prefix(self) -> [u8; 16] {
        setting(&self.domain().prefix)
    }

    #[inline(always)]
    pub fn prefix_len(self) -> u32 {
        setting(&self.domain().prefix_len)
    }

    #[inline(always)]
    fn pool_base(self) -> u32 {
        setting(&self.domain().pool_base)
    }

    #[inline(always)]
    fn pool_size(self) -> u32 {
        setting(&self.domain().pool_size)
    }

    #[inline(always)]
    fn slot_base(self) -> u32 {
        setting(&self.domain().slot_base)
    }

    #[inline(always)]
    fn allow_non_global(self) -> bool {
        setting(&self.domain().allow_non_global) != 0
    }

    /// The LAN interface this domain serves.
    #[inline(always)]
    pub fn ifindex(self) -> u32 {
        setting(&self.domain().ifindex)
    }

    /// The IPv6 representation of an IPv4 address in this domain.
    #[inline(always)]
    pub fn embed(self, ipv4: [u8; 4]) -> [u8; 16] {
        addr::embed(&self.prefix(), self.prefix_len(), ipv4)
    }

    /// The IPv4 address embedded in a translated IPv6 address.
    #[inline(always)]
    pub fn extract(self, ipv6: &[u8; 16]) -> [u8; 4] {
        addr::extract(ipv6, self.prefix_len())
    }

    /// Whether `ipv6` lies inside this domain's prefix.
    #[inline(always)]
    pub fn contains(self, ipv6: &[u8; 16]) -> bool {
        addr::has_prefix(ipv6, &self.prefix(), self.prefix_len())
    }

    /// Pool address of one of this domain's slots.
    #[inline(always)]
    pub fn pool_address(self, slot: u32) -> [u8; 4] {
        self.pool_base().wrapping_add(slot.wrapping_sub(self.slot_base())).to_be_bytes()
    }

    /// The slot of a pool address of this domain. Computed from this
    /// domain alone: finding the address's domain with [`domain_of_pool`]
    /// and comparing would let the compiler drop the index mask in
    /// [`DomainId::domain`], which the verifier needs.
    #[inline(always)]
    pub fn slot_of(self, ipv4: u32) -> Option<u32> {
        let offset = ipv4.wrapping_sub(self.pool_base());
        (offset < self.pool_size()).then(|| self.slot_base().wrapping_add(offset))
    }

    /// Whether `slot` belongs to this domain; guards map accesses.
    #[inline(always)]
    pub fn owns_slot(self, slot: u32) -> bool {
        slot.wrapping_sub(self.slot_base()) < self.pool_size()
    }

    /// IPv4 destinations IPv6 clients must not reach through this domain:
    /// unroutable ranges and, unless explicitly allowed, non-global
    /// addresses (RFC 6052 §3.1). The last rule also keeps clients away from
    /// the router's private IPv4 networks. Pool addresses are allowed under
    /// the same rules: clients reach each other through them (hairpinning).
    #[inline(always)]
    pub fn is_forbidden_destination(self, ipv4: [u8; 4]) -> bool {
        let ipv4 = u32::from_be_bytes(ipv4);
        addr::is_unroutable_ipv4(ipv4) || (!self.allow_non_global() && addr::is_non_global_ipv4(ipv4))
    }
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

#[inline(always)]
fn domain_count() -> u32 {
    setting(&DOMAIN_COUNT)
}

#[inline(always)]
fn interface_count() -> u32 {
    setting(&INTERFACE_COUNT)
}

/// Link-layer header length of a configured LAN interface: the offset of
/// the network header in its packets (14 on Ethernet, 0 on layer-3 devices
/// such as WireGuard or PPP). `None` for any other interface.
#[inline(always)]
pub fn link_header_len_of(ifindex: u32) -> Option<usize> {
    let count = interface_count();
    for index in 0..MAX_INTERFACES as u32 {
        if index >= count {
            break;
        }
        let interface = &INTERFACES[index as usize & (MAX_INTERFACES - 1)];
        if setting(&interface.ifindex) == ifindex {
            // Two values only, whatever was loaded: the verifier follows
            // one path per distinct header length, not per interface.
            return Some(if setting(&interface.link_header_len) == 0 { 0 } else { ETH_HLEN });
        }
    }
    None
}

/// The domain of interface `ifindex` whose prefix contains `ipv6`.
#[inline(always)]
pub fn domain_of_prefix(ifindex: u32, ipv6: &[u8; 16]) -> Option<DomainId> {
    let count = domain_count();
    for index in 0..MAX_DOMAINS as u32 {
        if index >= count {
            break;
        }
        let domain = DomainId(index);
        if domain.ifindex() == ifindex && domain.contains(ipv6) {
            return Some(domain);
        }
    }
    None
}

/// The domain whose pool contains `ipv4`, with the address's slot.
#[inline(always)]
pub fn domain_of_pool(ipv4: u32) -> Option<(DomainId, u32)> {
    let count = domain_count();
    for index in 0..MAX_DOMAINS as u32 {
        if index >= count {
            break;
        }
        let domain = DomainId(index);
        let offset = ipv4.wrapping_sub(domain.pool_base());
        if offset < domain.pool_size() {
            return Some((domain, domain.slot_base() + offset));
        }
    }
    None
}
