//! Loading, configuring and attaching the eBPF programs.

use std::{
    collections::HashSet,
    fs::{self, DirBuilder},
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, ArrayOfMaps, HashMap, LpmTrie, Map, MapData, MapError, Queue, RingBuf, lpm_trie::Key},
    programs::{LinkOrder, SchedClassifier, TcAttachType, tc::TcAttach},
};
use log::{info, warn};
use xlat464_common::maps::{
    ALLOWED_SOURCES_PER_INTERFACE, BINDING_STATIC, Binding, ClatSettings, ClientKey, Domain, MAX_ON_LINK_PREFIXES,
    PoolKey, SOURCE_KEY_IFINDEX_BITS, SourceKey, global, map, program, source_key,
};

use crate::{
    clock,
    config::{CLAT_IPV4, Config, Ipv6Net, PoolSlot},
    network::{Interface, Lan},
};

/// Maps pinned for `xlat464 status`. They hold client addresses, so the pin
/// directory is accessible to root only.
const PINNED_MAPS: [&str; 2] = [map::BINDINGS, map::STATS];

static EBPF_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xlat464"));

/// The loaded and attached translator. Dropping it detaches the programs.
pub struct Datapath {
    /// Owns the programs and their TCX links.
    _ebpf: Ebpf,
    _pins: Pins,
}

/// Pinned maps, unpinned on drop so that client addresses do not outlive
/// the daemon (data minimisation).
struct Pins(PathBuf);

/// The maps the control plane manages bindings through.
pub struct BindingTable {
    pub forward: HashMap<MapData, ClientKey, u32>,
    pub bindings: Array<MapData, Binding>,
    /// One queue per configured domain.
    pub free_slots: Vec<Queue<MapData, u32>>,
}

/// A dynamic binding carried over a restart of the data path: the client
/// keeps its pool address, and with it its connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    pub client: Ipv6Addr,
    pub pool: Ipv4Addr,
    /// On the data path's clock, which a restart does not reset.
    pub last_seen_ns: u64,
}

/// `BPF_NOEXIST`: insert only if the key is absent.
pub const BPF_NOEXIST: u64 = 1;

/// The client prefixes that may be given a binding, per LAN interface: the
/// configured ones on every interface, and each interface's on-link
/// prefixes where the configuration asks for them.
pub struct AllowedSources {
    map: LpmTrie<MapData, SourceKey, u8>,
    configured: Vec<Ipv6Net>,
    on_link: HashSet<(u32, Ipv6Net)>,
}

impl AllowedSources {
    fn initialise(ebpf: &mut Ebpf, config: &Config, lan: &Lan) -> Result<Self> {
        let mut allowed = Self {
            map: take_map(ebpf, map::ALLOWED_SOURCES)?,
            configured: config.allowed_sources.clone(),
            on_link: HashSet::new(),
        };
        for interface in lan.interfaces() {
            for source in &config.allowed_sources {
                allowed.map.insert(&key(interface.index, source), &1, 0)?;
            }
        }
        Ok(allowed)
    }

    /// Makes `prefixes` the on-link prefixes of `interface`. Returns
    /// whether that changed anything.
    pub fn set_on_link(&mut self, interface: &Interface, prefixes: &[Ipv6Net]) -> Result<bool> {
        let limit = MAX_ON_LINK_PREFIXES as usize;
        if prefixes.len() > limit {
            warn!("{}: {} on-link prefixes, following the first {limit}", interface.name, prefixes.len());
        }
        let wanted: HashSet<_> = prefixes
            .iter()
            .take(limit)
            // A configured prefix is allowed already, and must stay so when
            // it is no longer on-link.
            .filter(|prefix| !self.configured.contains(prefix))
            .map(|prefix| (interface.index, *prefix))
            .collect();
        let current: HashSet<_> = self.on_link.iter().filter(|(index, _)| *index == interface.index).copied().collect();
        for (index, prefix) in current.difference(&wanted) {
            self.map.remove(&key(*index, prefix))?;
            self.on_link.remove(&(*index, *prefix));
        }
        for (index, prefix) in wanted.difference(&current) {
            self.map.insert(&key(*index, prefix), &1, 0)?;
            self.on_link.insert((*index, *prefix));
        }
        Ok(wanted != current)
    }

    /// Number of on-link prefixes followed on the interface `index`.
    pub fn on_link_count(&self, index: u32) -> usize {
        self.on_link.iter().filter(|(other, _)| *other == index).count()
    }
}

fn key(ifindex: u32, prefix: &Ipv6Net) -> Key<SourceKey> {
    Key::new(SOURCE_KEY_IFINDEX_BITS + u32::from(prefix.len), source_key(ifindex, &prefix.addr.octets()))
}

/// What [`Datapath::start`] hands to the control plane.
pub struct Started {
    pub datapath: Datapath,
    pub table: BindingTable,
    pub allowed: AllowedSources,
    /// The ring buffer the slow path reads.
    pub punted: RingBuf<MapData>,
}

impl Datapath {
    /// Loads the programs, initialises their maps and attaches them to the
    /// LAN interfaces and the slow path's TAP device. `clat_address` is the
    /// CLAT's IPv6 address, when the configuration asks for a CLAT. `kept`
    /// are the bindings of the previous run of the data path.
    pub fn start(
        config: &Config,
        lan: &Lan,
        tap_index: u32,
        clat_address: Option<Ipv6Addr>,
        kept: &[Kept],
    ) -> Result<Started> {
        let domains = domains(config, lan)?;
        let mut ebpf = load(config, lan, &domains, clat_address)?;
        // Before anything is attached: the programs find nothing otherwise.
        describe(&mut ebpf, &domains, lan)?;
        // Pinned first: the binding maps are taken out of `ebpf` below.
        let pins = Pins::create(&ebpf, config.pin_dir.clone())?;
        let table = BindingTable::initialise(&mut ebpf, config, kept)?;
        let punted = take_map(&mut ebpf, map::PUNT)?;
        let allowed = AllowedSources::initialise(&mut ebpf, config, lan)?;
        // The injector first: the others may hand it packets at once.
        attach(&mut ebpf, program::INJECT, tap_index, TcAttachType::Ingress)?;
        for interface in lan.interfaces() {
            attach(&mut ebpf, program::INGRESS, interface.index, TcAttachType::Ingress)?;
            attach(&mut ebpf, program::EGRESS, interface.index, TcAttachType::Egress)?;
            info!("attached to {} (ifindex {})", interface.name, interface.index);
        }
        Ok(Started { datapath: Self { _ebpf: ebpf, _pins: pins }, table, allowed, punted })
    }
}

/// The data path's view of the configured domains.
fn domains(config: &Config, lan: &Lan) -> Result<Vec<Domain>> {
    if let Some(clat) = &config.clat {
        // A CLAT's only domain: the NAT64 prefix on the uplink, no pool.
        let uplink = lan.interfaces().first().context("no uplink")?;
        let prefix = clat.nat64_prefix()?;
        return Ok(vec![Domain {
            prefix: prefix.addr.octets(),
            prefix_len: prefix.len.into(),
            ifindex: uplink.index,
            ..Domain::default()
        }]);
    }
    (0..)
        .zip(&config.translations)
        .zip(config.slot_bases())
        .map(|((index, translation), slot_base)| {
            Ok(Domain {
                prefix: translation.prefix.addr.octets(),
                prefix_len: translation.prefix.len.into(),
                pool_base: translation.pool.addr.into(),
                pool_size: translation.pool.size(),
                slot_base,
                allow_non_global: translation.allow_non_global.into(),
                ifindex: lan.of(translation)?.index,
                index,
            })
        })
        .collect()
}

fn load(config: &Config, lan: &Lan, domains: &[Domain], clat_address: Option<Ipv6Addr>) -> Result<Ebpf> {
    ensure!(config.clat.is_some() == clat_address.is_some(), "a CLAT needs its IPv6 address, and only a CLAT");
    let clat = clat_address.map_or_else(ClatSettings::default, |address| ClatSettings {
        enabled: 1,
        ipv4: CLAT_IPV4.octets(),
        ipv6: address.octets(),
    });
    // A map cannot be empty; a CLAT has no bindings.
    let total_slots = config.total_slots().max(1);
    let domain_count = u32::try_from(domains.len()).context("too many translations")?;
    let interface_count = u32::try_from(lan.interfaces().len()).context("too many interfaces")?;
    let allowed_sources = interface_count.checked_mul(ALLOWED_SOURCES_PER_INTERFACE).context("too many interfaces")?;
    EbpfLoader::new()
        .override_global(global::CLAT, &clat, true)
        .map_max_entries(map::FORWARD, total_slots)
        .map_max_entries(map::BINDINGS, total_slots)
        .map_max_entries(map::DOMAINS, domain_count)
        .map_max_entries(map::PREFIXES, domain_count)
        .map_max_entries(map::POOLS, domain_count)
        .map_max_entries(map::FREE_SLOTS, domain_count)
        .map_max_entries(map::INTERFACES, interface_count)
        .map_max_entries(map::ALLOWED_SOURCES, allowed_sources)
        .load(EBPF_OBJECT)
        .context("loading the eBPF object")
}

/// Tells the programs about the LAN interfaces and the domains: which
/// domain a NAT64 prefix on an interface, and a pool, belong to. A CLAT's
/// programs take its only domain by index.
fn describe(ebpf: &mut Ebpf, domains: &[Domain], lan: &Lan) -> Result<()> {
    let mut interfaces: HashMap<_, u32, u32> = map_of(ebpf, map::INTERFACES)?;
    for interface in lan.interfaces() {
        interfaces.insert(&interface.index, &interface.link_header_len, 0)?;
    }
    let mut by_index: Array<_, Domain> = map_of(ebpf, map::DOMAINS)?;
    for domain in domains {
        by_index.set(domain.index, domain, 0)?;
    }
    // A CLAT's domain has no pool, and is not looked up.
    let domains = domains.iter().filter(|domain| domain.pool_size != 0);
    let mut prefixes: LpmTrie<_, SourceKey, u32> = map_of(ebpf, map::PREFIXES)?;
    for domain in domains.clone() {
        let prefix = Key::new(SOURCE_KEY_IFINDEX_BITS + domain.prefix_len, source_key(domain.ifindex, &domain.prefix));
        prefixes.insert(&prefix, &domain.index, 0)?;
    }
    let mut pools: LpmTrie<_, PoolKey, u32> = map_of(ebpf, map::POOLS)?;
    for domain in domains {
        let pool = Key::new(32 - domain.pool_size.trailing_zeros(), domain.pool_base.to_be_bytes());
        pools.insert(&pool, &domain.index, 0)?;
    }
    Ok(())
}

/// Creates the free-slot queue of every domain, as long as its pool, and
/// hands them to the programs.
fn free_slot_queues(ebpf: &mut Ebpf, config: &Config) -> Result<Vec<Queue<MapData, u32>>> {
    if config.clat.is_some() {
        return Ok(Vec::new());
    }
    let mut by_domain: ArrayOfMaps<_, Queue<MapData, u32>> = map_of(ebpf, map::FREE_SLOTS)?;
    (0..)
        .zip(&config.translations)
        .map(|(index, translation)| {
            let queue = Queue::create(translation.pool.size(), 0).context("creating a queue of free addresses")?;
            by_domain.set(index, &queue, 0)?;
            Ok(queue)
        })
        .collect()
}

impl BindingTable {
    /// Installs the static bindings and those of `kept` that still fit the
    /// configuration, and queues every other slot as free.
    fn initialise(ebpf: &mut Ebpf, config: &Config, kept: &[Kept]) -> Result<Self> {
        let mut table = Self {
            forward: take_map(ebpf, map::FORWARD)?,
            bindings: take_map(ebpf, map::BINDINGS)?,
            free_slots: free_slot_queues(ebpf, config)?,
        };
        let now = clock::monotonic_coarse_ns();
        let mut is_taken = vec![false; config.total_slots() as usize];
        for binding in &config.static_bindings {
            let PoolSlot { domain, slot } = config.slot_of(binding.ipv4).context("static binding outside the pools")?;
            let ipv6 = binding.ipv6.octets();
            table.bindings.set(slot, &Binding::new(ipv6, domain, now, BINDING_STATIC), 0)?;
            table.forward.insert(&ClientKey { ipv6, domain }, &slot, 0)?;
            is_taken[slot as usize] = true;
        }
        let mut restored = 0;
        for binding in kept {
            let Some(PoolSlot { domain, slot }) = restorable(config, binding) else { continue };
            if is_taken[slot as usize] {
                continue;
            }
            let ipv6 = binding.client.octets();
            // A stamp from the future would never expire.
            table.bindings.set(slot, &Binding::new(ipv6, domain, binding.last_seen_ns.min(now), 0), 0)?;
            // The client may have a static binding in this domain now.
            if table.forward.insert(&ClientKey { ipv6, domain }, &slot, BPF_NOEXIST).is_err() {
                table.bindings.set(slot, &Binding::EMPTY, 0)?;
                continue;
            }
            is_taken[slot as usize] = true;
            restored += 1;
        }
        if !kept.is_empty() {
            info!("kept {restored} of {} binding(s)", kept.len());
        }
        for ((free_slots, translation), slot_base) in
            table.free_slots.iter_mut().zip(&config.translations).zip(config.slot_bases())
        {
            let slots = translation.pool.assignable().map(|offset| slot_base + offset);
            for slot in slots.filter(|&slot| !is_taken[slot as usize]) {
                free_slots.push(&slot, 0)?;
            }
        }
        Ok(table)
    }

    /// The dynamic bindings, to be carried over a restart of the data
    /// path. Read after the programs are detached, so that none is missed.
    pub fn snapshot(&self, config: &Config) -> Vec<Kept> {
        (0..self.bindings.len())
            .filter_map(|slot| {
                let binding = self.bindings.get(&slot, 0).ok()?;
                (binding.is_active() && !binding.is_static()).then_some(())?;
                Some(Kept {
                    client: Ipv6Addr::from(binding.ipv6),
                    pool: config.pool_address(slot)?,
                    last_seen_ns: binding.last_seen_ns,
                })
            })
            .collect()
    }

    /// Returns a slot to its domain's free queue.
    pub fn free(&mut self, domain: u32, slot: u32) -> Result<(), MapError> {
        let max_entries = self.free_slots.len() as u32;
        let queue =
            self.free_slots.get_mut(domain as usize).ok_or(MapError::OutOfBounds { index: domain, max_entries })?;
        queue.push(&slot, 0)
    }
}

/// Where a binding of an earlier run belongs in this configuration, if it
/// still does: its pool address is assignable, and its client is one the
/// configuration translates for. With on-link prefixes that is not known
/// here; such a binding expires like any other once the client is gone.
fn restorable(config: &Config, binding: &Kept) -> Option<PoolSlot> {
    let found = config.slot_of(binding.pool)?;
    let pool = &config.translations.get(found.domain as usize)?.pool;
    let is_assignable = pool.assignable().contains(&pool.offset_of(binding.pool)?);
    let is_allowed =
        config.allow_on_link || config.allowed_sources.iter().any(|prefix| prefix.contains(binding.client));
    (is_assignable && is_allowed).then_some(found)
}

/// A map the programs keep using: it stays in `ebpf`, because the programs
/// are loaded later and refer to it by its file descriptor.
fn map_of<'a, T: TryFrom<&'a mut Map, Error = MapError>>(ebpf: &'a mut Ebpf, name: &str) -> Result<T> {
    let map = ebpf.map_mut(name).with_context(|| format!("missing map {name}"))?;
    T::try_from(map).with_context(|| format!("map {name} has an unexpected type"))
}

fn take_map<T: TryFrom<Map, Error = aya::maps::MapError>>(ebpf: &mut Ebpf, name: &str) -> Result<T> {
    let map = ebpf.take_map(name).with_context(|| format!("missing map {name}"))?;
    T::try_from(map).with_context(|| format!("map {name} has an unexpected type"))
}

fn attach(ebpf: &mut Ebpf, name: &str, ifindex: u32, attach_type: TcAttachType) -> Result<()> {
    let program: &mut SchedClassifier =
        ebpf.program_mut(name).with_context(|| format!("missing program {name}"))?.try_into()?;
    // Already loaded when attached to an earlier interface.
    if program.fd().is_err() {
        program.load().with_context(|| format!("verifying {name}"))?;
    }
    // TCX links (Linux 6.6+) coexist with other programs and are detached
    // when the daemon exits, even if it crashes. Unlike a clsact qdisc,
    // nothing is left behind and nothing belonging to others is removed.
    program
        .attach(ifindex, TcAttach::Tcx { attach_type, order: LinkOrder::default() })
        .with_context(|| format!("attaching {name} (TCX requires Linux 6.6 or later)"))?;
    Ok(())
}

impl Pins {
    fn create(ebpf: &Ebpf, dir: PathBuf) -> Result<Self> {
        let parent = dir.parent().context("pin directory without parent")?;
        ensure!(
            is_bpffs(parent)?,
            "{} is not on a bpffs; mount one with `mount -t bpf bpf {}`",
            dir.display(),
            parent.display()
        );
        remove_pins(&dir);
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).with_context(|| format!("creating {}", dir.display())),
        }
        ensure!(fs::metadata(&dir)?.is_dir(), "{} is not a directory", dir.display());
        let pins = Self(dir);
        for name in PINNED_MAPS {
            let map = ebpf.map(name).with_context(|| format!("missing map {name}"))?;
            map.pin(pins.0.join(name)).with_context(|| format!("pinning {name} in {}", pins.0.display()))?;
        }
        Ok(pins)
    }
}

impl Drop for Pins {
    fn drop(&mut self) {
        remove_pins(&self.0);
    }
}

/// Removes our pins, including stale ones left by a crashed instance. Only
/// known names are removed, never the directory's other contents.
fn remove_pins(dir: &Path) {
    for name in PINNED_MAPS {
        let _ = fs::remove_file(dir.join(name));
    }
    let _ = fs::remove_dir(dir);
}

fn is_bpffs(path: &Path) -> Result<bool> {
    const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
    let stat = rustix::fs::statfs(path).with_context(|| format!("examining {}", path.display()))?;
    Ok(stat.f_type as i64 == BPF_FS_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_only_what_fits_the_configuration() {
        let config: Config = r#"
            interface = "lan0"
            allowed_sources = ["2001:db8:1::/64"]
            [[translation]]
            prefix = "64:ff9b::/96"
            pool = "10.64.0.0/24"
            [[translation]]
            prefix = "2001:db8:64::/96"
            pool = "10.65.0.0/24"
            allow_non_global = true
        "#
        .parse()
        .unwrap();
        let kept = |client: &str, pool: &str| Kept {
            client: client.parse().unwrap(),
            pool: pool.parse().unwrap(),
            last_seen_ns: 0,
        };
        assert_eq!(restorable(&config, &kept("2001:db8:1::10", "10.64.0.7")), Some(PoolSlot { domain: 0, slot: 7 }));
        assert_eq!(restorable(&config, &kept("2001:db8:1::10", "10.65.0.7")), Some(PoolSlot { domain: 1, slot: 263 }));
        // A pool that is no longer configured, and addresses never assigned.
        assert_eq!(restorable(&config, &kept("2001:db8:1::10", "10.66.0.7")), None);
        assert_eq!(restorable(&config, &kept("2001:db8:1::10", "10.64.0.0")), None);
        assert_eq!(restorable(&config, &kept("2001:db8:1::10", "10.64.0.255")), None);
        // A client the configuration no longer translates for.
        assert_eq!(restorable(&config, &kept("2001:db8:2::10", "10.64.0.7")), None);
        let on_link = Config { allow_on_link: true, ..config };
        assert!(restorable(&on_link, &kept("2001:db8:2::10", "10.64.0.7")).is_some());
    }

    fn interface(name: &str, index: u32, ethernet: bool) -> Interface {
        Interface {
            name: name.to_owned(),
            index,
            mtu: 1500,
            link_header_len: if ethernet { 14 } else { 0 },
            mac: ethernet.then_some([2, 0, 0, 0, 0, index as u8]),
        }
    }

    /// What the programs are told about the domains: each with the index
    /// of its own interface, and slots numbered across the pools.
    #[test]
    fn describes_the_domains_to_the_data_path() {
        let config: Config = r#"
            interface = "lan0"
            allowed_sources = ["2001:db8:1::/48"]
            [[translation]]
            interface = "lan0"
            prefix = "64:ff9b::/96"
            pool = "10.64.0.0/24"
            [[translation]]
            interface = "wg0"
            prefix = "2001:db8:64::/96"
            pool = "10.65.0.0/23"
            allow_non_global = true
        "#
        .parse()
        .unwrap();
        let lan = Lan::new(vec![interface("lan0", 2, true), interface("wg0", 5, false)]).unwrap();
        let domains = domains(&config, &lan).unwrap();
        assert_eq!(domains.len(), 2);
        let expected = Domain {
            prefix: "64:ff9b::".parse::<Ipv6Addr>().unwrap().octets(),
            prefix_len: 96,
            pool_base: u32::from_be_bytes([10, 64, 0, 0]),
            pool_size: 256,
            slot_base: 0,
            allow_non_global: 0,
            ifindex: 2,
            index: 0,
        };
        assert_eq!(domains[0], expected);
        let expected = Domain {
            prefix: "2001:db8:64::".parse::<Ipv6Addr>().unwrap().octets(),
            prefix_len: 96,
            pool_base: u32::from_be_bytes([10, 65, 0, 0]),
            pool_size: 512,
            slot_base: 256,
            allow_non_global: 1,
            ifindex: 5,
            index: 1,
        };
        assert_eq!(domains[1], expected);
        // Every slot belongs to exactly one domain.
        assert!(domains[0].owns_slot(255) && !domains[0].owns_slot(256));
        assert!(domains[1].owns_slot(256) && domains[1].owns_slot(767) && !domains[1].owns_slot(768));

        // An interface the configuration names is missing from the LAN.
        let alone = Lan::new(vec![interface("lan0", 2, true)]).unwrap();
        assert!(super::domains(&config, &alone).is_err());
    }

    /// A CLAT has one domain: the NAT64 prefix on the uplink, and no pool.
    #[test]
    fn a_clat_has_one_domain_without_a_pool() {
        let config: Config = r#"
            [clat]
            interface = "wlan0"
            prefix = "64:ff9b::/96"
        "#
        .parse()
        .unwrap();
        let uplink = Lan::new(vec![interface("wlan0", 3, true)]).unwrap();
        let domains = domains(&config, &uplink).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].prefix, "64:ff9b::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!((domains[0].prefix_len, domains[0].ifindex), (96, 3));
        assert_eq!((domains[0].pool_size, domains[0].slot_base, domains[0].index), (0, 0, 0));

        // Until the prefix is discovered there is nothing to load.
        let undiscovered: Config = "[clat]\ninterface = \"wlan0\"\n".parse().unwrap();
        assert!(super::domains(&undiscovered, &uplink).is_err());
    }

    /// An allowed prefix is matched per interface: the interface index
    /// comes first in the key, and counts as part of its length.
    #[test]
    fn an_allowed_source_is_keyed_by_interface_then_prefix() {
        let prefix = Ipv6Net::containing("2001:db8:1::".parse().unwrap(), 48);
        let key = key(0x0102_0304, &prefix);
        assert_eq!(key.prefix_len(), 32 + 48);
        let data = key.data();
        assert_eq!(data[..4], [1, 2, 3, 4]);
        assert_eq!(data[4..], prefix.addr.octets());
    }
}
