//! Data shared between the eBPF programs and the control plane: map and
//! global-variable names, map value layouts and statistics counters.
//!
//! # Translation domains
//!
//! A domain pairs a NAT64 prefix on one LAN interface with an IPv4 pool (and
//! a policy for non-global destinations). Any number of domains is served
//! at once, found through maps ([`map::PREFIXES`], [`map::POOLS`]) and not by
//! comparing one after another: the interface an IPv6 packet arrives on and the prefix of
//! its destination select the domain on the way out, the pool of an IPv4
//! destination on the way back. A pool belongs to one interface, so the
//! kernel routes it there and knows that interface's MTU for it.
//!
//! # Binding model
//!
//! Every IPv6 client gets a dedicated IPv4 address ("slot") from the pool of
//! each domain it uses. Slots are numbered across domains: domain `d` owns
//! slots `slot_base .. slot_base + pool_size`, slot `s` being pool address
//! `pool_base + (s - slot_base)`.
//!
//! * [`map::FORWARD`]: hash `(IPv6 address, domain) → slot`, for IPv6 → IPv4.
//! * [`map::BINDINGS`]: array `slot → Binding`, for IPv4 → IPv6.
//! * [`map::FREE_SLOTS`]: one FIFO queue of unused slots per domain, in an
//!   array of maps. The
//!   data path pops slots in O(1); the control plane expires idle bindings
//!   and pushes their slots back, so the least recently freed address is
//!   reused last.
//!
//! # Slow path
//!
//! Packets that need the whole datagram (fragmented ICMP, fragmented UDP
//! without checksum) are copied into the [`map::PUNT`] ring buffer as a
//! [`PuntRecord`] and translated by the daemon, which sends the result back
//! through a TAP device whose [`program::INJECT`] program delivers it.

/// Map names, as declared in the eBPF object.
pub mod map {
    pub const FORWARD: &str = "FORWARD";
    pub const BINDINGS: &str = "BINDINGS";
    /// Array of queues: the free slots of each domain, by domain index.
    /// The control plane creates the queues, one per domain.
    pub const FREE_SLOTS: &str = "FREE_SLOTS";
    /// Array of [`super::Domain`]s, by domain index.
    pub const DOMAINS: &str = "DOMAINS";
    /// Longest-prefix-match trie: [`super::SourceKey`] of a NAT64 prefix on
    /// a LAN interface → domain index.
    pub const PREFIXES: &str = "PREFIXES";
    /// Longest-prefix-match trie: pool ([`super::PoolKey`]) → domain index.
    pub const POOLS: &str = "POOLS";
    /// Hash: index of a LAN interface → length of its link-layer header,
    /// 14 (Ethernet) or 0 (layer-3 devices such as WireGuard or PPP).
    pub const INTERFACES: &str = "INTERFACES";
    pub const ALLOWED_SOURCES: &str = "ALLOWED_SOURCES";
    pub const STATS: &str = "STATS";
    /// Ring buffer of [`super::PuntRecord`]s for the slow path.
    pub const PUNT: &str = "PUNT";
    /// LRU hash: how the fragments of IPv4 UDP datagrams are translated.
    pub const PUNTED_DATAGRAMS: &str = "PUNTED_DATAGRAMS";
}

/// Read-only globals the loader sets before the programs are verified.
pub mod global {
    /// [`super::ClatSettings`].
    pub const CLAT: &str = "CLAT";
}

/// Program names, as declared in the eBPF object.
pub mod program {
    pub const INGRESS: &str = "xlat464_ingress";
    pub const EGRESS: &str = "xlat464_egress";
    /// Ingress of the slow path's TAP device.
    pub const INJECT: &str = "xlat464_inject";
}

/// Maximum number of configured allowed-source prefixes.
pub const MAX_ALLOWED_SOURCES: u32 = 64;

/// Maximum number of on-link prefixes followed per LAN interface.
pub const MAX_ON_LINK_PREFIXES: u32 = 16;

/// Capacity of [`map::ALLOWED_SOURCES`] for each LAN interface: its entries
/// are per interface, so a configured prefix takes one on every interface.
pub const ALLOWED_SOURCES_PER_INTERFACE: u32 = MAX_ALLOWED_SOURCES + MAX_ON_LINK_PREFIXES;

/// Key data of [`map::ALLOWED_SOURCES`] and [`map::PREFIXES`],
/// longest-prefix-match tries: the interface index, then the IPv6 address.
/// A prefix of length `n` on an interface has the key length
/// [`SOURCE_KEY_IFINDEX_BITS`]` + n`.
pub type SourceKey = [u8; 20];

/// Key data of [`map::POOLS`]: an IPv4 address in network byte order.
pub type PoolKey = [u8; 4];

/// Bits of a [`SourceKey`] taken by the interface index.
pub const SOURCE_KEY_IFINDEX_BITS: u32 = 32;

/// The [`SourceKey`] of an address on an interface.
#[inline(always)]
pub fn source_key(ifindex: u32, ipv6: &[u8; 16]) -> SourceKey {
    let mut key = [0; 20];
    // Big endian: the trie matches from the first byte.
    key[..4].copy_from_slice(&ifindex.to_be_bytes());
    key[4..].copy_from_slice(ipv6);
    key
}

/// A binding's `last_seen` is rewritten at most this often, so busy flows do
/// not bounce the cache line between CPUs on every packet.
pub const REFRESH_INTERVAL_NS: u64 = 1_000_000_000;

pub const BINDING_ACTIVE: u32 = 1 << 0;
/// Configured statically; never expired.
pub const BINDING_STATIC: u32 = 1 << 1;

/// A translation domain, as the data path sees it: the value of
/// [`map::DOMAINS`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Domain {
    /// The NAT64 prefix, zero beyond its length.
    pub prefix: [u8; 16],
    /// One of [`crate::addr::VALID_PREFIX_LENGTHS`].
    pub prefix_len: u32,
    /// First pool address, host byte order.
    pub pool_base: u32,
    /// Number of pool addresses.
    pub pool_size: u32,
    /// Slot of the first pool address.
    pub slot_base: u32,
    /// Non-zero to allow non-global IPv4 destinations (network-specific
    /// prefixes only, RFC 6052 §3.1).
    pub allow_non_global: u32,
    /// The LAN interface whose clients the domain serves, and to which its
    /// pool is routed.
    pub ifindex: u32,
    /// The domain's own index in [`map::DOMAINS`].
    pub index: u32,
}

impl Domain {
    /// The IPv6 representation of an IPv4 address in this domain.
    #[inline(always)]
    pub fn embed(&self, ipv4: [u8; 4]) -> [u8; 16] {
        crate::addr::embed(&self.prefix, self.prefix_len, ipv4)
    }

    /// The IPv4 address embedded in a translated IPv6 address.
    #[inline(always)]
    pub fn extract(&self, ipv6: &[u8; 16]) -> [u8; 4] {
        crate::addr::extract(ipv6, self.prefix_len)
    }

    /// Whether `ipv6` lies inside this domain's prefix.
    #[inline(always)]
    pub fn contains(&self, ipv6: &[u8; 16]) -> bool {
        crate::addr::has_prefix(ipv6, &self.prefix, self.prefix_len)
    }

    /// Pool address of one of this domain's slots.
    #[inline(always)]
    pub const fn pool_address(&self, slot: u32) -> [u8; 4] {
        self.pool_base.wrapping_add(slot.wrapping_sub(self.slot_base)).to_be_bytes()
    }

    /// The slot of a pool address of this domain.
    #[inline(always)]
    pub const fn slot_of(&self, ipv4: u32) -> Option<u32> {
        let offset = ipv4.wrapping_sub(self.pool_base);
        if offset < self.pool_size { Some(self.slot_base.wrapping_add(offset)) } else { None }
    }

    /// Whether `slot` belongs to this domain; guards map accesses.
    #[inline(always)]
    pub const fn owns_slot(&self, slot: u32) -> bool {
        slot.wrapping_sub(self.slot_base) < self.pool_size
    }

    /// IPv4 destinations IPv6 clients must not reach through this domain:
    /// unroutable ranges and, unless explicitly allowed, non-global
    /// addresses (RFC 6052 §3.1). The last rule also keeps clients away from
    /// the router's private IPv4 networks. Pool addresses are allowed under
    /// the same rules: clients reach each other through them (hairpinning).
    #[inline(always)]
    pub const fn is_forbidden_destination(&self, ipv4: [u8; 4]) -> bool {
        let ipv4 = u32::from_be_bytes(ipv4);
        crate::addr::is_unroutable_ipv4(ipv4) || (self.allow_non_global == 0 && crate::addr::is_non_global_ipv4(ipv4))
    }
}

/// The customer-side translator (CLAT, RFC 6877) the programs act as when
/// `enabled` is non-zero: a host's own IPv4 traffic, sent from `ipv4`, is
/// translated to come from `ipv6`, and its destinations are embedded in the
/// NAT64 prefix of domain 0, whose interface is the uplink. There are no
/// pools and no bindings in this mode.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClatSettings {
    pub enabled: u32,
    /// The host's IPv4 address for translated traffic.
    pub ipv4: [u8; 4],
    /// The IPv6 address that represents it on the uplink.
    pub ipv6: [u8; 16],
}

/// Source address of the Ethernet frames the slow path writes to its TAP
/// device. It tells the injecting program which LAN interface the packet
/// belongs to: an IPv4 packet re-enters the stack on the interface its
/// original was received on, so that firewall rules matching the input
/// interface keep applying, and an IPv6 packet leaves through the interface
/// its pool is routed to. The address is locally administered and never
/// leaves the router.
#[inline(always)]
pub const fn inject_source_mac(ifindex: u32) -> [u8; 6] {
    let index = ifindex.to_be_bytes();
    [0x02, 0x64, index[0], index[1], index[2], index[3]]
}

/// Link-layer address of the next hop of a CLAT's IPv4 default route on
/// Ethernet. No such host exists: the egress program translates what takes
/// the route, and discards what it does not translate, so that no frame for
/// this address reaches the wire. Locally administered.
pub const CLAT_GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x64, 0x64];

/// The interface index carried by [`inject_source_mac`].
#[inline(always)]
pub const fn inject_ifindex(source_mac: [u8; 6]) -> u32 {
    u32::from_be_bytes([source_mac[2], source_mac[3], source_mac[4], source_mac[5]])
}

/// Key of the `FORWARD` map.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClientKey {
    pub ipv6: [u8; 16],
    pub domain: u32,
}

/// Value of the `BINDINGS` array: who owns a pool address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    pub ipv6: [u8; 16],
    /// `CLOCK_MONOTONIC_COARSE` nanoseconds of the last translated packet.
    pub last_seen_ns: u64,
    pub flags: u32,
    /// Domain of the slot.
    pub domain: u32,
}

impl Binding {
    pub const EMPTY: Self = Self { ipv6: [0; 16], last_seen_ns: 0, flags: 0, domain: 0 };

    #[inline(always)]
    pub const fn new(ipv6: [u8; 16], domain: u32, now_ns: u64, flags: u32) -> Self {
        Self { ipv6, last_seen_ns: now_ns, flags: flags | BINDING_ACTIVE, domain }
    }

    #[inline(always)]
    pub const fn is_active(&self) -> bool {
        self.flags & BINDING_ACTIVE != 0
    }

    #[inline(always)]
    pub const fn is_static(&self) -> bool {
        self.flags & BINDING_STATIC != 0
    }

    #[inline(always)]
    pub const fn key(&self) -> ClientKey {
        ClientKey { ipv6: self.ipv6, domain: self.domain }
    }
}

/// Packets up to this size are punted in a [`PuntRecord`]: a 9000-byte jumbo
/// frame and then some.
pub const PUNT_MAX_PACKET: usize = 9216;
/// Larger packets, up to the IP maximum, are punted in a [`LargePuntRecord`].
pub const PUNT_MAX_LARGE_PACKET: usize = 65_535;

/// Size of the [`map::PUNT`] ring buffer: room for a burst of about 450
/// maximum-size records.
pub const PUNT_RING_SIZE: u32 = 4 << 20;

/// [`PuntHeader::direction`] of an IPv6 packet to translate to IPv4.
pub const PUNT_TO_IPV4: u32 = 4;
/// [`PuntHeader::direction`] of an IPv4 packet to translate to IPv6.
pub const PUNT_TO_IPV6: u32 = 6;

/// What the data path established about a punted packet. Addresses are
/// those of the translated packet: for [`PUNT_TO_IPV4`] the IPv4 addresses
/// occupy the first four bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PuntHeader {
    pub direction: u32,
    /// Length of the network-layer packet in [`PuntRecord::packet`].
    pub len: u32,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    /// For ICMP errors only: translated addresses of the quoted packet.
    pub quoted_src: [u8; 16],
    pub quoted_dst: [u8; 16],
    /// Interface the packet was punted on (filled in by the data path): its
    /// translation is injected into, or sent out of, the same interface.
    pub ifindex: u32,
}

impl PuntHeader {
    /// Size of the header at the start of a ring-buffer record.
    pub const LEN: usize = size_of::<Self>();

    /// The header at the start of a ring-buffer record, as the data path
    /// wrote it (native byte order).
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let mut header = Self {
            direction: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            len: u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ..Self::default()
        };
        header.src.copy_from_slice(&bytes[8..24]);
        header.dst.copy_from_slice(&bytes[24..40]);
        header.quoted_src.copy_from_slice(&bytes[40..56]);
        header.quoted_dst.copy_from_slice(&bytes[56..72]);
        header.ifindex = u32::from_ne_bytes([bytes[72], bytes[73], bytes[74], bytes[75]]);
        header
    }
}

const _: () = assert!(PuntHeader::LEN == 76, "PuntHeader::from_bytes follows the layout");

/// A ring-buffer record: the header and the packet from its network header,
/// in a buffer of `N` bytes. Ring-buffer space is reserved per record type,
/// so there is a small one for ordinary packets and a [`LargePuntRecord`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PuntRecord<const N: usize = PUNT_MAX_PACKET> {
    pub header: PuntHeader,
    pub packet: [u8; N],
}

/// A record for packets above [`PUNT_MAX_PACKET`].
pub type LargePuntRecord = PuntRecord<PUNT_MAX_LARGE_PACKET>;

/// How long fragments of one datagram may take to arrive: the slow path's
/// reassembly timeout (RFC 791 suggests at least 15 seconds). Older
/// [`DatagramState`]s are treated as absent, since identifications repeat.
pub const DATAGRAM_TIMEOUT_NS: u64 = 15_000_000_000;

/// Value of [`map::PUNTED_DATAGRAMS`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramState {
    /// `CLOCK_MONOTONIC_COARSE` nanoseconds when the state was set.
    pub set_ns: u64,
    /// One of [`datagram_state`].
    pub state: u32,
    pub padding: u32,
}

impl DatagramState {
    #[inline(always)]
    pub const fn new(state: u32, now_ns: u64) -> Self {
        Self { set_ns: now_ns, state, padding: 0 }
    }

    /// The state, or `None` if it was set too long ago to concern a
    /// datagram still in flight.
    #[inline(always)]
    pub const fn current(&self, now_ns: u64) -> Option<u32> {
        if now_ns.wrapping_sub(self.set_ns) < DATAGRAM_TIMEOUT_NS { Some(self.state) } else { None }
    }
}

/// [`DatagramState::state`] values: how the fragments of a datagram are
/// translated. Fragments may arrive in any order.
pub mod datagram_state {
    /// The first fragment had a checksum: translate in the data path.
    pub const FAST: u32 = 1;
    /// The first fragment had none: the slow path reassembles.
    pub const SLOW: u32 = 2;
    /// A later fragment arrived before the first and went to the slow path,
    /// which holds it; the first fragment must follow it there.
    pub const HELD: u32 = 3;
}

/// Key of [`map::PUNTED_DATAGRAMS`]: an IPv4 datagram as RFC 791 defines it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DatagramKey {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub id: [u8; 2],
    pub protocol: u8,
    pub padding: u8,
}

macro_rules! counters {
    ($($variant:ident => $name:literal, $help:literal;)+) => {
        /// Indices of the per-CPU `STATS` array.
        #[repr(u32)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Counter { $($variant,)+ }

        impl Counter {
            pub const ALL: &[Counter] = &[$(Counter::$variant,)+];
            pub const COUNT: u32 = Self::ALL.len() as u32;

            pub const fn name(self) -> &'static str {
                match self { $(Counter::$variant => $name,)+ }
            }

            pub const fn help(self) -> &'static str {
                match self { $(Counter::$variant => $help,)+ }
            }
        }
    };
}

counters! {
    TranslatedToIpv4 => "translated_6to4", "IPv6 packets translated to IPv4";
    TranslatedToIpv6 => "translated_4to6", "IPv4 packets translated to IPv6";
    IcmpErrorsToIpv4 => "icmp_errors_6to4", "ICMPv6 errors translated to ICMPv4";
    IcmpErrorsToIpv6 => "icmp_errors_4to6", "ICMPv4 errors translated to ICMPv6";
    BindingsCreated => "bindings_created", "IPv6 clients given a pool address";
    RejectedSource => "rejected_source", "IPv6 sources outside the allowed prefixes";
    RejectedDestination => "rejected_destination", "IPv4 destinations that must not be reached";
    RejectedPoolExhausted => "rejected_pool_exhausted", "new clients refused because the pool is empty";
    RejectedUnsupported => "rejected_unsupported", "valid packets this translator does not handle";
    DroppedUntranslatableIcmp => "dropped_untranslatable_icmp", "ICMP types without an RFC 7915 mapping";
    DroppedMalformed => "dropped_malformed", "truncated or inconsistent packets";
    DroppedNoBinding => "dropped_no_binding", "IPv4 packets for an unassigned pool address";
    DroppedNoRoute => "dropped_no_route", "translated IPv6 packets without a usable route";
    DroppedTooBig => "dropped_too_big", "translated IPv6 packets exceeding the egress MTU";
    DroppedInternal => "dropped_internal", "kernel helper failures";
    PuntedToSlowPath => "punted_to_slow_path", "fragments handed to the daemon for reassembly";
    DroppedSlowPathBusy => "dropped_slow_path_busy", "fragments dropped because the slow path queue was full";
    DroppedForeignSource => "dropped_foreign_source", "IPv4 packets on a CLAT's route from another address than the CLAT's (forwarded without masquerading)";
    LeftToHost => "left_to_host", "ICMPv6 for the CLAT address that is the host's to answer (neighbour discovery)";
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY: plain-old-data with explicit padding and no invalid bit patterns.
    unsafe impl aya::Pod for super::Binding {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::Domain {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::ClientKey {}
    // SAFETY: `repr(C)`, integers and byte arrays only, no padding.
    unsafe impl aya::Pod for super::ClatSettings {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_numbers_its_pool_addresses() {
        let domain = Domain {
            prefix: [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 96,
            pool_base: u32::from_be_bytes([10, 65, 0, 0]),
            pool_size: 512,
            slot_base: 256,
            allow_non_global: 0,
            ifindex: 2,
            index: 1,
        };
        assert_eq!(domain.slot_of(u32::from_be_bytes([10, 65, 0, 0])), Some(256));
        assert_eq!(domain.slot_of(u32::from_be_bytes([10, 65, 1, 255])), Some(767));
        assert_eq!(domain.slot_of(u32::from_be_bytes([10, 65, 2, 0])), None);
        assert_eq!(domain.slot_of(u32::from_be_bytes([10, 64, 255, 255])), None);
        assert_eq!(domain.pool_address(767), [10, 65, 1, 255]);
        assert!(domain.owns_slot(256) && domain.owns_slot(767));
        assert!(!domain.owns_slot(255) && !domain.owns_slot(768));

        let embedded = domain.embed([192, 0, 2, 33]);
        assert_eq!(embedded[12..], [192, 0, 2, 33]);
        assert!(domain.contains(&embedded));
        assert_eq!(domain.extract(&embedded), [192, 0, 2, 33]);
        let mut other = embedded;
        other[3] = 0x9c;
        assert!(!domain.contains(&other));

        // Non-global destinations need the domain's permission; unroutable
        // ones are never reached.
        assert!(domain.is_forbidden_destination([10, 0, 0, 1]));
        assert!(!domain.is_forbidden_destination([8, 8, 8, 8]));
        assert!(!Domain { allow_non_global: 1, ..domain }.is_forbidden_destination([10, 0, 0, 1]));
        assert!(Domain { allow_non_global: 1, ..domain }.is_forbidden_destination([127, 0, 0, 1]));
    }

    #[test]
    fn punt_header_parses_what_the_data_path_writes() {
        let header = PuntHeader {
            direction: PUNT_TO_IPV6,
            len: 1500,
            src: [1; 16],
            dst: [2; 16],
            quoted_src: [3; 16],
            quoted_dst: [4; 16],
            ifindex: 7,
        };
        let mut bytes = [0; PuntHeader::LEN];
        bytes[0..4].copy_from_slice(&header.direction.to_ne_bytes());
        bytes[4..8].copy_from_slice(&header.len.to_ne_bytes());
        for (index, address) in [header.src, header.dst, header.quoted_src, header.quoted_dst].iter().enumerate() {
            bytes[8 + 16 * index..24 + 16 * index].copy_from_slice(address);
        }
        bytes[72..76].copy_from_slice(&header.ifindex.to_ne_bytes());
        assert_eq!(PuntHeader::from_bytes(&bytes), header);
    }

    #[test]
    fn inject_source_mac_carries_the_interface_index() {
        for ifindex in [1, 2, 0x0102_0304, u32::MAX] {
            let mac = inject_source_mac(ifindex);
            assert_eq!(mac[0] & 0b11, 0b10, "locally administered, unicast");
            assert_eq!(inject_ifindex(mac), ifindex);
        }
    }

    #[test]
    fn a_binding_is_found_again_by_its_key() {
        let client = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let dynamic = Binding::new(client, 3, 1_000, 0);
        assert!(dynamic.is_active() && !dynamic.is_static());
        assert_eq!(dynamic.key(), ClientKey { ipv6: client, domain: 3 });
        assert_eq!(dynamic.last_seen_ns, 1_000);
        let fixed = Binding::new(client, 3, 0, BINDING_STATIC);
        assert!(fixed.is_active() && fixed.is_static());
        // One client has one address in each domain.
        assert_ne!(dynamic.key(), Binding::new(client, 4, 1_000, 0).key());
        assert!(!Binding::EMPTY.is_active() && !Binding::EMPTY.is_static());
        assert_eq!(Binding::EMPTY, Binding::default());
    }

    /// Identifications repeat: what was decided about a datagram holds only
    /// while its fragments can still arrive.
    #[test]
    fn a_datagram_state_lapses_with_the_reassembly_timeout() {
        let state = DatagramState::new(datagram_state::SLOW, 1_000);
        assert_eq!(state.current(1_000), Some(datagram_state::SLOW));
        assert_eq!(state.current(1_000 + DATAGRAM_TIMEOUT_NS - 1), Some(datagram_state::SLOW));
        assert_eq!(state.current(1_000 + DATAGRAM_TIMEOUT_NS), None);
        assert_eq!(state.current(u64::MAX), None);
        // Another CPU may have read the clock earlier than the one that set it.
        assert_eq!(state.current(999), None);
        // An entry that was never set concerns no datagram.
        assert_eq!(DatagramState::default().current(DATAGRAM_TIMEOUT_NS), None);
    }

    /// `status` prints every counter by name: names are unique, in the
    /// style of the others, and each has an explanation.
    #[test]
    fn every_counter_has_a_name_of_its_own() {
        assert_eq!(Counter::ALL.len() as u32, Counter::COUNT);
        for (index, &counter) in Counter::ALL.iter().enumerate() {
            assert_eq!(counter as usize, index, "the index into STATS is the position");
            let name = counter.name();
            assert!(!name.is_empty() && name.bytes().all(|byte| byte.is_ascii_lowercase() || b"_46".contains(&byte)));
            assert!(!counter.help().is_empty(), "{name}");
            assert!(Counter::ALL[..index].iter().all(|other| other.name() != name), "{name} is used twice");
        }
    }

    /// The layouts the eBPF programs and the daemon exchange through maps:
    /// a change of size is a change of both, and of the handover.
    #[test]
    fn map_values_have_the_sizes_both_sides_expect() {
        assert_eq!(size_of::<ClientKey>(), 20);
        assert_eq!(size_of::<Binding>(), 32);
        assert_eq!(size_of::<Domain>(), 44);
        assert_eq!(size_of::<ClatSettings>(), 24);
        assert_eq!(size_of::<DatagramState>(), 16);
        assert_eq!(size_of::<PuntRecord>(), PuntHeader::LEN + PUNT_MAX_PACKET);
        // Padded to the alignment of the header.
        assert_eq!(size_of::<LargePuntRecord>(), (PuntHeader::LEN + PUNT_MAX_LARGE_PACKET).next_multiple_of(4));
        assert!(PUNT_RING_SIZE.is_power_of_two(), "the kernel requires it of a ring buffer");
    }

    #[test]
    fn slots_of_a_domain_wrap_like_the_data_path_computes_them() {
        // A pool at the very end of the address space, with the last slots.
        let domain = Domain { pool_base: u32::MAX - 3, pool_size: 4, slot_base: u32::MAX - 3, ..Domain::default() };
        assert_eq!(domain.slot_of(u32::MAX), Some(u32::MAX));
        assert_eq!(domain.slot_of(0), None);
        assert_eq!(domain.pool_address(u32::MAX), [255, 255, 255, 255]);
        assert!(domain.owns_slot(u32::MAX) && !domain.owns_slot(0));
        // A domain without a pool (a CLAT's) owns no slot.
        assert!(!Domain::default().owns_slot(0));
        assert_eq!(Domain::default().slot_of(0), None);
    }

    /// The trie matches from the first byte: the interface index is
    /// written in network byte order, whatever the host's.
    #[test]
    fn a_source_key_starts_with_the_interface_index() {
        let address = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let key = source_key(0x0102_0304, &address);
        assert_eq!(key[..4], [1, 2, 3, 4]);
        assert_eq!(key[4..], address);
        assert_eq!(SOURCE_KEY_IFINDEX_BITS as usize, 4 * 8);
        assert_ne!(source_key(2, &address), source_key(3, &address));
    }
}
