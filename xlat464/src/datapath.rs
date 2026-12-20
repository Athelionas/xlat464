//! Loading, configuring and attaching the eBPF programs.

use std::{
    collections::HashSet,
    fs::{self, DirBuilder},
    io,
    net::Ipv6Addr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, HashMap, LpmTrie, Map, MapData, MapError, Queue, RingBuf, lpm_trie::Key},
    programs::{LinkOrder, SchedClassifier, TcAttachType, tc::TcAttach},
};
use log::{info, warn};
use xlat464_common::maps::{
    BINDING_STATIC, Binding, ClatSettings, ClientKey, Domain, LanInterface, MAX_DOMAINS, MAX_INTERFACES,
    MAX_ON_LINK_PREFIXES, SOURCE_KEY_IFINDEX_BITS, SourceKey, global, map, program, source_key,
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
    /// CLAT's IPv6 address, when the configuration asks for a CLAT.
    pub fn start(config: &Config, lan: &Lan, tap_index: u32, clat_address: Option<Ipv6Addr>) -> Result<Started> {
        let mut ebpf = load(config, lan, clat_address)?;
        // Pinned first: the binding maps are taken out of `ebpf` below.
        let pins = Pins::create(&ebpf, config.pin_dir.clone())?;
        let table = BindingTable::initialise(&mut ebpf, config)?;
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
fn domains(config: &Config, lan: &Lan) -> Result<[Domain; MAX_DOMAINS]> {
    let mut domains = [Domain::default(); MAX_DOMAINS];
    if let Some(clat) = &config.clat {
        // A CLAT's only domain: the NAT64 prefix on the uplink, no pool.
        let uplink = lan.interfaces().first().context("no uplink")?;
        let prefix = clat.nat64_prefix()?;
        domains[0] = Domain {
            prefix: prefix.addr.octets(),
            prefix_len: prefix.len.into(),
            ifindex: uplink.index,
            ..Domain::default()
        };
    }
    for ((domain, translation), slot_base) in domains.iter_mut().zip(&config.translations).zip(config.slot_bases()) {
        *domain = Domain {
            prefix: translation.prefix.addr.octets(),
            prefix_len: translation.prefix.len.into(),
            pool_base: translation.pool.addr.into(),
            pool_size: translation.pool.size(),
            slot_base,
            allow_non_global: translation.allow_non_global.into(),
            ifindex: lan.of(translation)?.index,
        };
    }
    Ok(domains)
}

/// The data path's view of the LAN interfaces.
fn interfaces(lan: &Lan) -> Result<([LanInterface; MAX_INTERFACES], u32)> {
    let configured = lan.interfaces();
    ensure!(configured.len() <= MAX_INTERFACES, "at most {MAX_INTERFACES} LAN interfaces are supported");
    let mut interfaces = [LanInterface::default(); MAX_INTERFACES];
    for (entry, interface) in interfaces.iter_mut().zip(configured) {
        *entry = LanInterface { ifindex: interface.index, link_header_len: interface.link_header_len };
    }
    Ok((interfaces, configured.len() as u32))
}

fn load(config: &Config, lan: &Lan, clat_address: Option<Ipv6Addr>) -> Result<Ebpf> {
    let domains = domains(config, lan)?;
    let (interfaces, interface_count) = interfaces(lan)?;
    let domain_count = if config.clat.is_some() { 1 } else { config.translations.len() as u32 };
    ensure!(config.clat.is_some() == clat_address.is_some(), "a CLAT needs its IPv6 address, and only a CLAT");
    let clat = clat_address.map_or_else(ClatSettings::default, |address| ClatSettings {
        enabled: 1,
        ipv4: CLAT_IPV4.octets(),
        ipv6: address.octets(),
    });
    // A map cannot be empty; a CLAT has no bindings.
    let total_slots = config.total_slots().max(1);
    let mut loader = EbpfLoader::new();
    loader
        .override_global(global::DOMAINS, &domains, true)
        .override_global(global::DOMAIN_COUNT, &domain_count, true)
        .override_global(global::INTERFACES, &interfaces, true)
        .override_global(global::INTERFACE_COUNT, &interface_count, true)
        .override_global(global::CLAT, &clat, true)
        .map_max_entries(map::FORWARD, total_slots)
        .map_max_entries(map::BINDINGS, total_slots);
    for (name, translation) in map::FREE_SLOTS.iter().zip(&config.translations) {
        loader.map_max_entries(name, translation.pool.size());
    }
    loader.load(EBPF_OBJECT).context("loading the eBPF object")
}

impl BindingTable {
    /// Installs the static bindings and queues every other slot as free.
    fn initialise(ebpf: &mut Ebpf, config: &Config) -> Result<Self> {
        let mut table = Self {
            forward: take_map(ebpf, map::FORWARD)?,
            bindings: take_map(ebpf, map::BINDINGS)?,
            free_slots: map::FREE_SLOTS[..config.translations.len()]
                .iter()
                .map(|name| take_map(ebpf, name))
                .collect::<Result<_>>()?,
        };
        let now = clock::monotonic_coarse_ns();
        let mut is_static = vec![false; config.total_slots() as usize];
        for binding in &config.static_bindings {
            let PoolSlot { domain, slot } = config.slot_of(binding.ipv4).context("static binding outside the pools")?;
            let ipv6 = binding.ipv6.octets();
            table.bindings.set(slot, &Binding::new(ipv6, domain, now, BINDING_STATIC), 0)?;
            table.forward.insert(&ClientKey { ipv6, domain }, &slot, 0)?;
            is_static[slot as usize] = true;
        }
        for ((free_slots, translation), slot_base) in
            table.free_slots.iter_mut().zip(&config.translations).zip(config.slot_bases())
        {
            let slots = translation.pool.assignable().map(|offset| slot_base + offset);
            for slot in slots.filter(|&slot| !is_static[slot as usize]) {
                free_slots.push(&slot, 0)?;
            }
        }
        Ok(table)
    }

    /// Returns a slot to its domain's free queue.
    pub fn free(&mut self, domain: u32, slot: u32) -> Result<(), MapError> {
        let queue = self
            .free_slots
            .get_mut(domain as usize)
            .ok_or(MapError::OutOfBounds { index: domain, max_entries: MAX_DOMAINS as u32 })?;
        queue.push(&slot, 0)
    }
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
