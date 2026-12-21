//! Configuration file (TOML) and its validation.
//!
//! Every value is checked before anything touches the kernel, so a bad
//! configuration never leaves the router half set up.

use std::{
    collections::HashSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use xlat464_common::{
    addr::{self, WELL_KNOWN_PREFIX, WELL_KNOWN_PREFIX_LEN},
    maps,
};

/// Smallest pool: a /16 (65 536 addresses) bounds map sizes and the time an
/// expiry scan takes.
pub const MIN_POOL_PREFIX_LEN: u8 = 16;
pub const MAX_ALLOWED_SOURCES: usize = maps::MAX_ALLOWED_SOURCES as usize;
/// The `allowed_sources` entry that stands for the on-link prefixes of each
/// LAN interface.
pub const ON_LINK: &str = "on-link";
/// Shorter timeouts would recycle addresses of merely quiet clients.
const MIN_MAPPING_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAPPING_TIMEOUT_SECS: u64 = 2 * 60 * 60;
const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/xlat464";
const DEFAULT_TAP_NAME: &str = "xlat464-slow";
/// As a CLAT: the host's IPv4 address for translated traffic, and the next
/// hop its IPv4 default route names. Both are from 192.0.0.0/29, which is
/// reserved for this purpose (RFC 7335) and never appears on the wire.
pub const CLAT_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 1);
pub const CLAT_GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);
/// Longest Linux interface name (`IFNAMSIZ - 1`).
const MAX_INTERFACE_NAME_LEN: usize = 15;

/// A validated configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The LAN interfaces the translations serve, at least one,
    /// in order of first use.
    pub interfaces: Vec<String>,
    /// Name of the slow path's TAP device.
    pub tap_name: String,
    /// The translation domains, at least one, in configuration order.
    pub translations: Vec<Translation>,
    /// Client prefixes translated for, on every LAN interface.
    pub allowed_sources: Vec<Ipv6Net>,
    /// Whether the on-link prefixes of each LAN interface are allowed
    /// sources on that interface ([`ON_LINK`]).
    pub allow_on_link: bool,
    pub mapping_timeout: Duration,
    /// Directory on a bpffs where the maps `xlat464 status` reads are pinned.
    pub pin_dir: PathBuf,
    pub static_bindings: Vec<StaticBinding>,
    /// Set to run as a CLAT on a host instead of as a NAT64 on a router.
    /// There are then no translations, allowed sources or bindings, and
    /// [`Config::interfaces`] holds the uplink alone.
    pub clat: Option<Clat>,
}

/// The customer-side translator of 464XLAT (RFC 6877): this host's IPv4
/// traffic is translated to IPv6 towards the network's NAT64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clat {
    /// The NAT64 prefix of the network. `None` in the configuration means
    /// that it is discovered ([`crate::discovery`]); translation then runs
    /// with a copy that has it ([`Config::with_nat64_prefix`]).
    pub prefix: Option<Ipv6Net>,
    /// Whether discovery may ask DNS64 when no router advertises a prefix.
    pub dns64: bool,
    /// The IPv6 address translated traffic is sent from; chosen within an
    /// on-link prefix of the uplink when not configured.
    pub address: Option<Ipv6Addr>,
}

/// A NAT64 prefix on one LAN interface, with the IPv4 pool that interface's
/// clients are mapped into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    /// Index into [`Config::interfaces`].
    pub interface: usize,
    pub prefix: Ipv6Net,
    pub pool: Ipv4Net,
    /// Allow non-global IPv4 destinations (network-specific prefixes only).
    pub allow_non_global: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticBinding {
    pub ipv6: Ipv6Addr,
    pub ipv4: Ipv4Addr,
}

/// A pool address resolved to its domain and slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSlot {
    pub domain: u32,
    pub slot: u32,
}

impl Translation {
    pub fn is_well_known_prefix(&self) -> bool {
        self.prefix.addr.octets() == WELL_KNOWN_PREFIX && u32::from(self.prefix.len) == WELL_KNOWN_PREFIX_LEN
    }
}

impl Clat {
    /// The prefix to translate with.
    pub fn nat64_prefix(&self) -> Result<Ipv6Net> {
        self.prefix.context("the NAT64 prefix has not been discovered")
    }
}

impl Config {
    /// This CLAT configuration with a discovered NAT64 prefix.
    pub fn with_nat64_prefix(&self, prefix: Ipv6Net) -> Self {
        let mut config = self.clone();
        if let Some(clat) = &mut config.clat {
            clat.prefix = Some(prefix);
        }
        config
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        text.parse().with_context(|| format!("in {}", path.display()))
    }

    /// Slots of the domains, which are numbered across domains in order.
    pub fn slot_bases(&self) -> impl Iterator<Item = u32> + '_ {
        self.translations.iter().scan(0, |next, translation| {
            let base = *next;
            *next += translation.pool.size();
            Some(base)
        })
    }

    /// Number of slots of all domains together.
    pub fn total_slots(&self) -> u32 {
        self.translations.iter().map(|translation| translation.pool.size()).sum()
    }

    /// Domain and slot of a pool address.
    pub fn slot_of(&self, ipv4: Ipv4Addr) -> Option<PoolSlot> {
        self.translations.iter().zip(self.slot_bases()).enumerate().find_map(|(domain, (translation, base))| {
            let offset = translation.pool.offset_of(ipv4)?;
            Some(PoolSlot { domain: domain as u32, slot: base + offset })
        })
    }

    /// The part of a NAT64's configuration that concerns the interfaces
    /// `is_present` holds for, in the order of [`Config::interfaces`]:
    /// what the translator runs with while some of its LAN interfaces do
    /// not exist. `None` if nothing is left to translate.
    pub fn restricted_to(&self, is_present: &[bool]) -> Option<Self> {
        let mut config = self.clone();
        let mut position = 0;
        let positions: Vec<Option<usize>> = (0..self.interfaces.len())
            .map(|index| {
                is_present.get(index).copied().unwrap_or(false).then(|| {
                    position += 1;
                    position - 1
                })
            })
            .collect();
        config.interfaces = self
            .interfaces
            .iter()
            .zip(&positions)
            .filter(|(_, at)| at.is_some())
            .map(|(name, _)| name.clone())
            .collect();
        config.translations = self
            .translations
            .iter()
            .filter_map(|translation| {
                Some(Translation { interface: positions[translation.interface]?, ..*translation })
            })
            .collect();
        let pools: Vec<Ipv4Net> = config.translations.iter().map(|translation| translation.pool).collect();
        config.static_bindings.retain(|binding| pools.iter().any(|pool| pool.offset_of(binding.ipv4).is_some()));
        (!config.translations.is_empty()).then_some(config)
    }

    /// Number of pool addresses clients can be given.
    pub fn assignable_addresses(&self) -> u32 {
        self.translations.iter().map(|translation| translation.pool.assignable().count() as u32).sum()
    }

    /// Pool address of a slot.
    pub fn pool_address(&self, slot: u32) -> Option<Ipv4Addr> {
        self.translations.iter().zip(self.slot_bases()).find_map(|(translation, base)| {
            let offset = slot.checked_sub(base).filter(|&offset| offset < translation.pool.size())?;
            Some(Ipv4Addr::from(u32::from(translation.pool.addr) + offset))
        })
    }
}

impl FromStr for Config {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text)?;
        raw.validate()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    /// The LAN interface of every translation that names none.
    interface: Option<String>,
    #[serde(default = "default_tap_name")]
    tap_name: String,
    #[serde(default, rename = "translation")]
    translations: Vec<RawTranslation>,
    /// Prefixes, or [`ON_LINK`].
    #[serde(default)]
    allowed_sources: Vec<String>,
    clat: Option<RawClat>,
    #[serde(default = "default_mapping_timeout_secs")]
    mapping_timeout_secs: u64,
    #[serde(default = "default_pin_dir")]
    pin_dir: PathBuf,
    #[serde(default, rename = "static_binding")]
    static_bindings: Vec<RawStaticBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTranslation {
    interface: Option<String>,
    prefix: Ipv6Net,
    pool: Ipv4Net,
    #[serde(default)]
    allow_non_global: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClat {
    interface: String,
    prefix: Option<Ipv6Net>,
    dns64: Option<bool>,
    address: Option<Ipv6Addr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStaticBinding {
    ipv6: Ipv6Addr,
    ipv4: Ipv4Addr,
}

fn default_tap_name() -> String {
    DEFAULT_TAP_NAME.to_owned()
}

fn default_pin_dir() -> PathBuf {
    PathBuf::from(DEFAULT_PIN_DIR)
}

fn default_mapping_timeout_secs() -> u64 {
    DEFAULT_MAPPING_TIMEOUT_SECS
}

impl RawConfig {
    fn validate(mut self) -> Result<Config> {
        validate_interface(&self.tap_name).context("tap_name")?;
        if let Some(clat) = self.clat.take() {
            return self.validate_clat(clat);
        }
        let mut interfaces: Vec<String> = Vec::new();
        let mut translations = Vec::with_capacity(self.translations.len());
        for raw in self.translations {
            let name = raw.interface.as_ref().or(self.interface.as_ref()).context(
                "a [[translation]] names no `interface`, and there is no top-level `interface` to default to",
            )?;
            validate_interface(name)?;
            ensure!(*name != self.tap_name, "tap_name {:?} is also used as a LAN interface", self.tap_name);
            let interface = match interfaces.iter().position(|known| known == name) {
                Some(index) => index,
                None => {
                    interfaces.push(name.clone());
                    interfaces.len() - 1
                }
            };
            translations.push(Translation {
                interface,
                prefix: raw.prefix,
                pool: raw.pool,
                allow_non_global: raw.allow_non_global,
            });
        }
        if let Some(default) = &self.interface {
            ensure!(
                interfaces.contains(default),
                "the top-level interface {default} is not used: every [[translation]] names another"
            );
        }
        validate_translations(&translations)?;
        let allow_on_link = self.allowed_sources.iter().any(|source| source == ON_LINK);
        let allowed_sources = self
            .allowed_sources
            .iter()
            .filter(|source| *source != ON_LINK)
            .map(|source| source.parse().context("in allowed_sources"))
            .collect::<Result<Vec<Ipv6Net>>>()?;
        validate_allowed_sources(&allowed_sources, allow_on_link, &translations)?;
        let mapping_timeout = Duration::from_secs(self.mapping_timeout_secs);
        ensure!(
            mapping_timeout >= MIN_MAPPING_TIMEOUT,
            "mapping_timeout_secs must be at least {}",
            MIN_MAPPING_TIMEOUT.as_secs()
        );
        validate_pin_dir(&self.pin_dir)?;
        let config = Config {
            interfaces,
            tap_name: self.tap_name,
            translations,
            allowed_sources,
            allow_on_link,
            clat: None,
            mapping_timeout,
            pin_dir: self.pin_dir,
            static_bindings: self
                .static_bindings
                .into_iter()
                .map(|binding| StaticBinding { ipv6: binding.ipv6, ipv4: binding.ipv4 })
                .collect(),
        };
        validate_static_bindings(&config)?;
        Ok(config)
    }
}

fn validate_interface(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_INTERFACE_NAME_LEN
            && !name.contains(['/', ' ', '\0'])
            && name != "."
            && name != "..",
        "invalid interface name {name:?}"
    );
    Ok(())
}

impl RawConfig {
    /// A CLAT has an uplink and a NAT64 prefix, and nothing of a NAT64.
    fn validate_clat(self, clat: RawClat) -> Result<Config> {
        ensure!(
            self.translations.is_empty()
                && self.allowed_sources.is_empty()
                && self.static_bindings.is_empty()
                && self.interface.is_none(),
            "a [clat] section excludes `interface`, `allowed_sources`, [[translation]] and [[static_binding]]: \
             a CLAT and a NAT64 are separate instances"
        );
        validate_interface(&clat.interface).context("[clat] interface")?;
        ensure!(clat.interface != self.tap_name, "tap_name {:?} is also the CLAT's interface", self.tap_name);
        if let Some(prefix) = &clat.prefix {
            validate_prefix(prefix)?;
            ensure!(clat.dns64.is_none(), "`dns64` concerns discovery, which a configured prefix replaces");
        }
        if let Some(address) = clat.address {
            ensure!(
                !clat.prefix.is_some_and(|prefix| prefix.contains(address)),
                "the CLAT address {address} lies inside the NAT64 prefix"
            );
            ensure!(
                !address.is_unspecified() && !address.is_loopback() && !address.is_multicast(),
                "the CLAT address {address} is not a unicast address"
            );
        }
        validate_pin_dir(&self.pin_dir)?;
        Ok(Config {
            interfaces: vec![clat.interface],
            tap_name: self.tap_name,
            translations: Vec::new(),
            allowed_sources: Vec::new(),
            allow_on_link: false,
            clat: Some(Clat { prefix: clat.prefix, dns64: clat.dns64.unwrap_or(true), address: clat.address }),
            mapping_timeout: Duration::from_secs(self.mapping_timeout_secs),
            pin_dir: self.pin_dir,
            static_bindings: Vec::new(),
        })
    }
}

fn validate_pin_dir(pin_dir: &Path) -> Result<()> {
    ensure!(
        pin_dir.is_absolute() && pin_dir.parent().is_some(),
        "pin_dir must be an absolute path below a bpffs mount"
    );
    Ok(())
}

fn validate_translations(translations: &[Translation]) -> Result<()> {
    ensure!(!translations.is_empty(), "at least one [[translation]] section is required");
    for (index, translation) in translations.iter().enumerate() {
        validate_prefix(&translation.prefix)?;
        validate_pool(&translation.pool)?;
        ensure!(
            !(translation.allow_non_global && translation.is_well_known_prefix()),
            "allow_non_global requires a network-specific prefix (RFC 6052 §3.1)"
        );
        for other in &translations[..index] {
            // The interface and the prefix select the translation, so the
            // same prefix can be served on several interfaces.
            ensure!(
                translation.interface != other.interface || !translation.prefix.overlaps(&other.prefix),
                "prefixes {} and {} overlap on the same interface",
                translation.prefix,
                other.prefix
            );
            ensure!(!translation.pool.overlaps(&other.pool), "pools {} and {} overlap", translation.pool, other.pool);
        }
    }
    Ok(())
}

/// Whether `prefix` can be a NAT64 prefix (RFC 6052 §2.2).
pub fn is_nat64_prefix(prefix: &Ipv6Net) -> bool {
    validate_prefix(prefix).is_ok()
}

fn validate_prefix(prefix: &Ipv6Net) -> Result<()> {
    ensure!(
        addr::is_valid_prefix_len(prefix.len.into()),
        "prefix length must be one of {:?} (RFC 6052 §2.2)",
        addr::VALID_PREFIX_LENGTHS
    );
    // Bits 64..71 are the reserved "u" octet (RFC 6052 §2.2).
    ensure!(prefix.addr.octets()[8] == 0, "bits 64 to 71 of the prefix must be zero (RFC 6052 §2.2)");
    Ok(())
}

fn validate_pool(pool: &Ipv4Net) -> Result<()> {
    ensure!(pool.len >= MIN_POOL_PREFIX_LEN, "a pool must be a /{MIN_POOL_PREFIX_LEN} or smaller");
    let first = u32::from(pool.addr);
    let last = first + (pool.size() - 1);
    ensure!(
        !addr::is_unroutable_ipv4(first) && !addr::is_unroutable_ipv4(last),
        "pools must not overlap loopback, link-local, multicast or reserved ranges"
    );
    Ok(())
}

fn validate_allowed_sources(sources: &[Ipv6Net], allow_on_link: bool, translations: &[Translation]) -> Result<()> {
    ensure!(
        allow_on_link || !sources.is_empty(),
        "allowed_sources must list the client prefixes to translate for, or \"{ON_LINK}\""
    );
    ensure!(sources.len() <= MAX_ALLOWED_SOURCES, "at most {MAX_ALLOWED_SOURCES} allowed_sources are supported");
    for source in sources {
        for translation in translations {
            let prefix = &translation.prefix;
            ensure!(!source.overlaps(prefix), "allowed source {source} overlaps the NAT64 prefix {prefix}");
        }
    }
    Ok(())
}

fn validate_static_bindings(config: &Config) -> Result<()> {
    let mut clients_seen = HashSet::new();
    let mut addresses_seen = HashSet::new();
    for binding in &config.static_bindings {
        let StaticBinding { ipv6, ipv4 } = *binding;
        let slot = config.slot_of(ipv4).with_context(|| format!("static binding address {ipv4} is in no pool"))?;
        let pool = &config.translations[slot.domain as usize].pool;
        ensure!(
            pool.offset_of(ipv4).is_some_and(|offset| pool.assignable().contains(&offset)),
            "static binding address {ipv4} is the first or last address of its pool, which is never assigned"
        );
        // On-link prefixes are only known at run time.
        ensure!(
            config.allow_on_link || config.allowed_sources.iter().any(|source| source.contains(ipv6)),
            "static binding client {ipv6} is not within allowed_sources"
        );
        ensure!(
            clients_seen.insert((ipv6, slot.domain)),
            "client {ipv6} has more than one static binding in the same pool"
        );
        ensure!(addresses_seen.insert(ipv4), "address {ipv4} is bound statically more than once");
    }
    Ok(())
}

/// An IPv6 network: address and prefix length, host bits zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv6Net {
    pub addr: Ipv6Addr,
    pub len: u8,
}

impl Ipv6Net {
    /// The network of length `len` (at most 128) that contains `addr`.
    pub fn containing(addr: Ipv6Addr, len: u8) -> Self {
        Self { addr: mask_v6(u128::from(addr), len).into(), len }
    }

    pub fn contains(&self, ipv6: Ipv6Addr) -> bool {
        mask_v6(u128::from(ipv6), self.len) == u128::from(self.addr)
    }

    pub fn overlaps(&self, other: &Ipv6Net) -> bool {
        let len = self.len.min(other.len);
        mask_v6(u128::from(self.addr), len) == mask_v6(u128::from(other.addr), len)
    }
}

/// An IPv4 network: address and prefix length, host bits zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Ipv4Net {
    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        let len = self.len.min(other.len);
        mask_v4(u32::from(self.addr), len) == mask_v4(u32::from(other.addr), len)
    }

    /// Number of addresses.
    pub fn size(&self) -> u32 {
        // Pools are at most a /16 by validation, so this cannot overflow
        // for configured pools; a /0 would saturate.
        1u32.checked_shl(32 - u32::from(self.len)).unwrap_or(u32::MAX)
    }

    /// Offsets of the addresses clients can be given. As in a subnet, the
    /// first and the last address are left out: some hosts and firewalls
    /// refuse a peer whose address looks like a network or broadcast
    /// address. A /31 or /32 has no such addresses (RFC 3021).
    pub fn assignable(&self) -> std::ops::Range<u32> {
        if self.size() > 2 { 1..self.size() - 1 } else { 0..self.size() }
    }

    pub fn offset_of(&self, ipv4: Ipv4Addr) -> Option<u32> {
        let offset = u32::from(ipv4).wrapping_sub(u32::from(self.addr));
        (offset < self.size()).then_some(offset)
    }
}

fn mask_v6(addr: u128, len: u8) -> u128 {
    addr & u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

fn mask_v4(addr: u32, len: u8) -> u32 {
    addr & u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn split_net(text: &str) -> Result<(&str, u8)> {
    let (addr, len) = text.split_once('/').with_context(|| format!("{text:?} is not in address/length form"))?;
    let len = len.parse().with_context(|| format!("invalid prefix length in {text:?}"))?;
    Ok((addr, len))
}

impl FromStr for Ipv6Net {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (addr, len) = split_net(text)?;
        let addr: Ipv6Addr = addr.parse().with_context(|| format!("invalid IPv6 address in {text:?}"))?;
        ensure!(len <= 128, "prefix length of {text:?} exceeds 128");
        if mask_v6(u128::from(addr), len) != u128::from(addr) {
            bail!("{text:?} has host bits set");
        }
        Ok(Self { addr, len })
    }
}

impl FromStr for Ipv4Net {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (addr, len) = split_net(text)?;
        let addr: Ipv4Addr = addr.parse().with_context(|| format!("invalid IPv4 address in {text:?}"))?;
        ensure!(len <= 32, "prefix length of {text:?} exceeds 32");
        if mask_v4(u32::from(addr), len) != u32::from(addr) {
            bail!("{text:?} has host bits set");
        }
        Ok(Self { addr, len })
    }
}

impl fmt::Display for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

macro_rules! deserialize_from_str {
    ($($ty:ty),+) => {$(
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse().map_err(|error: anyhow::Error| serde::de::Error::custom(format!("{error:#}")))
            }
        }
    )+};
}

deserialize_from_str!(Ipv6Net, Ipv4Net);

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        interface = "lan0"
        allowed_sources = ["2001:db8:1::/48"]

        [[translation]]
        prefix = "64:ff9b::/96"
        pool = "10.64.0.0/24"

        [[static_binding]]
        ipv6 = "2001:db8:1::10"
        ipv4 = "10.64.0.10"
    "#;

    const SECOND: &str = r#"
        [[translation]]
        prefix = "2001:db8:64::/96"
        pool = "10.65.0.0/23"
        allow_non_global = true
    "#;

    fn with(replace: &str, by: &str) -> Result<Config> {
        assert!(VALID.contains(replace));
        VALID.replace(replace, by).parse()
    }

    fn two_domains() -> String {
        format!("{VALID}{SECOND}")
    }

    #[test]
    fn parses_a_valid_configuration() {
        let config: Config = VALID.parse().unwrap();
        assert_eq!(config.interfaces, ["lan0"]);
        assert_eq!(config.translations[0].interface, 0);
        assert_eq!(config.tap_name, DEFAULT_TAP_NAME);
        assert!(config.translations[0].is_well_known_prefix());
        assert_eq!(config.total_slots(), 256);
        assert_eq!(config.mapping_timeout, Duration::from_secs(DEFAULT_MAPPING_TIMEOUT_SECS));
        assert_eq!(config.slot_of("10.64.0.10".parse().unwrap()), Some(PoolSlot { domain: 0, slot: 10 }));
        assert_eq!(config.pool_address(10), Some("10.64.0.10".parse().unwrap()));
        assert_eq!(config.pool_address(256), None);
    }

    #[test]
    fn the_shipped_example_is_valid() {
        let config: Config = include_str!("../../dist/nat64.example.toml").parse().unwrap();
        assert_eq!(config.translations.len(), 1);
    }

    #[test]
    fn the_shipped_clat_example_is_valid() {
        let config: Config = include_str!("../../dist/clat.example.toml").parse().unwrap();
        let clat = config.clat.unwrap();
        assert_eq!((clat.prefix, clat.address, clat.dns64), (None, None, true));
        assert_eq!(config.tap_name, "clat");
    }

    /// A translation for a second interface, with the same prefix.
    const WIREGUARD: &str = r#"
        [[translation]]
        interface = "wg0"
        prefix = "64:ff9b::/96"
        pool = "10.66.0.0/24"
    "#;

    #[test]
    fn accepts_a_pool_per_interface() {
        let config: Config = format!("{VALID}{WIREGUARD}").parse().unwrap();
        assert_eq!(config.interfaces, ["lan0", "wg0"]);
        assert_eq!(config.translations.iter().map(|translation| translation.interface).collect::<Vec<_>>(), [0, 1]);
        assert_eq!(config.translations[0].prefix, config.translations[1].prefix);
        assert_eq!(config.slot_of("10.66.0.1".parse().unwrap()), Some(PoolSlot { domain: 1, slot: 257 }));
    }

    #[test]
    fn accepts_a_tap_name() {
        assert_eq!(
            with("interface = \"lan0\"", "interface = \"lan0\"\ntap_name = \"xlat464-b\"").unwrap().tap_name,
            "xlat464-b"
        );
        assert!(with("interface = \"lan0\"", "interface = \"lan0\"\ntap_name = \"a-name-that-is-too-long\"").is_err());
        assert!(with("interface = \"lan0\"", "interface = \"lan0\"\ntap_name = \"lan0\"").is_err(), "a LAN interface");
    }

    #[test]
    fn resolves_the_interface_of_every_translation() {
        // Without a default, every section must name its interface.
        assert!(with("interface = \"lan0\"", "").is_err());
        let named = VALID
            .replace("interface = \"lan0\"", "")
            .replace("[[translation]]", "[[translation]]\ninterface = \"lan1\"");
        assert_eq!(named.parse::<Config>().unwrap().interfaces, ["lan1"]);
        // A default no section uses is a mistake.
        let unused = VALID.replace("[[translation]]", "[[translation]]\ninterface = \"lan1\"");
        assert!(unused.parse::<Config>().is_err());
        assert!(format!("{VALID}{}", WIREGUARD.replace("wg0", "a/b")).parse::<Config>().is_err(), "invalid name");
        // The same prefix twice on one interface is ambiguous; pools never overlap.
        assert!(format!("{VALID}{}", WIREGUARD.replace("wg0", "lan0")).parse::<Config>().is_err());
        assert!(format!("{VALID}{}", WIREGUARD.replace("10.66.0.0/24", "10.64.0.0/25")).parse::<Config>().is_err());
        // Their number is not limited.
        let many: String = (0..100)
            .map(|index| {
                WIREGUARD.replace("wg0", &format!("wg{index}")).replace("10.66.0", &format!("10.{}.0", 70 + index))
            })
            .collect();
        let many: Config = format!("{VALID}{many}").parse().unwrap();
        assert_eq!((many.interfaces.len(), many.translations.len()), (101, 101));
    }

    #[test]
    fn numbers_slots_across_domains() {
        let config: Config = two_domains().parse().unwrap();
        assert_eq!(config.slot_bases().collect::<Vec<_>>(), [0, 256]);
        assert_eq!(config.total_slots(), 256 + 512);
        assert_eq!(config.slot_of("10.65.1.255".parse().unwrap()), Some(PoolSlot { domain: 1, slot: 767 }));
        assert_eq!(config.pool_address(767), Some("10.65.1.255".parse().unwrap()));
        assert_eq!(config.slot_of("10.65.2.0".parse().unwrap()), None);
    }

    #[test]
    fn rejects_overlapping_domains() {
        let overlap = format!("{VALID}{}", SECOND.replace("10.65.0.0/23", "10.64.0.128/25"));
        assert!(overlap.parse::<Config>().is_err(), "pools");
        let overlap = format!("{VALID}{}", SECOND.replace("2001:db8:64::/96", "64:ff9b::/96"));
        assert!(overlap.parse::<Config>().is_err(), "prefixes");
        let many: String = (0..100)
            .map(|index| {
                WIREGUARD
                    .replace("wg0", "lan0")
                    .replace("64:ff9b::/96", &format!("2001:db8:64:{index:x}::/96"))
                    .replace("10.66.0", &format!("10.{}.0", 70 + index))
            })
            .collect();
        assert_eq!(format!("{VALID}{many}").parse::<Config>().unwrap().translations.len(), 101);
    }

    #[test]
    fn rejects_invalid_prefixes() {
        assert!(with("64:ff9b::/96", "64:ff9b::/80").is_err());
        assert!(with("64:ff9b::/96", "2001:db8:0:0:100::/96").is_err(), "u octet set");
        assert!(with("64:ff9b::/96", "64:ff9b::1/96").is_err(), "host bits set");
    }

    #[test]
    fn rejects_invalid_pools() {
        assert!(with("10.64.0.0/24", "10.0.0.0/8").is_err(), "too large");
        assert!(with("10.64.0.0/24", "127.0.0.0/24").is_err(), "loopback");
        assert!(with("10.64.0.0/24", "10.64.0.1/24").is_err(), "host bits set");
    }

    #[test]
    fn rejects_sources_overlapping_a_prefix() {
        assert!(with("2001:db8:1::/48", "::/0").is_err());
        assert!(with("2001:db8:1::/48", "64:ff9b::/120").is_err());
    }

    #[test]
    fn rejects_non_global_with_the_well_known_prefix() {
        assert!(with("pool = \"10.64.0.0/24\"", "pool = \"10.64.0.0/24\"\nallow_non_global = true").is_err());
        let config: Config = two_domains().parse().unwrap();
        assert!(config.translations[1].allow_non_global);
    }

    #[test]
    fn rejects_inconsistent_static_bindings() {
        assert!(with("ipv4 = \"10.64.0.10\"", "ipv4 = \"10.66.0.10\"").is_err(), "outside pools");
        assert!(with("ipv6 = \"2001:db8:1::10\"", "ipv6 = \"2001:db8:2::10\"").is_err(), "not allowed");
        let duplicate = format!("{VALID}\n[[static_binding]]\nipv6 = \"2001:db8:1::11\"\nipv4 = \"10.64.0.10\"\n");
        assert!(duplicate.parse::<Config>().is_err());
        let one_per_domain =
            format!("{}\n[[static_binding]]\nipv6 = \"2001:db8:1::10\"\nipv4 = \"10.65.0.1\"\n", two_domains());
        assert!(one_per_domain.parse::<Config>().is_ok());
        assert!(with("ipv4 = \"10.64.0.10\"", "ipv4 = \"10.64.0.0\"").is_err(), "first address of the pool");
        assert!(with("ipv4 = \"10.64.0.10\"", "ipv4 = \"10.64.0.255\"").is_err(), "last address of the pool");
    }

    #[test]
    fn restricts_itself_to_the_interfaces_that_exist() {
        let config: Config = format!(
            "{VALID}
            [[translation]]
            interface = \"wg0\"
            prefix = \"64:ff9b::/96\"
            pool = \"10.66.0.0/24\"

            [[static_binding]]
            ipv6 = \"2001:db8:1::20\"
            ipv4 = \"10.66.0.20\"
            "
        )
        .parse()
        .unwrap();
        assert_eq!(config.interfaces, ["lan0", "wg0"]);
        assert_eq!(config.restricted_to(&[true, true]).unwrap(), config);

        // Without the first interface the second takes its place.
        let tunnel = config.restricted_to(&[false, true]).unwrap();
        assert_eq!(tunnel.interfaces, ["wg0"]);
        assert_eq!(tunnel.translations.len(), 1);
        assert_eq!(tunnel.translations[0].interface, 0);
        assert_eq!(tunnel.translations[0].pool, "10.66.0.0/24".parse().unwrap());
        assert_eq!(tunnel.static_bindings.len(), 1);
        // Slots are numbered within what is left.
        assert_eq!(tunnel.slot_of("10.66.0.20".parse().unwrap()), Some(PoolSlot { domain: 0, slot: 20 }));
        assert_eq!(tunnel.slot_of("10.64.0.10".parse().unwrap()), None);

        let ethernet = config.restricted_to(&[true, false]).unwrap();
        assert_eq!(ethernet.interfaces, ["lan0"]);
        assert_eq!(ethernet.static_bindings[0].ipv4, "10.64.0.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(config.restricted_to(&[false, false]), None);
        assert_eq!(config.restricted_to(&[]), None);
    }

    #[test]
    fn parses_a_clat() {
        const CLAT: &str = "[clat]\ninterface = \"wlan0\"\nprefix = \"64:ff9b::/96\"\n";
        let config: Config = CLAT.parse().unwrap();
        assert_eq!(config.interfaces, ["wlan0"]);
        assert!(config.translations.is_empty() && config.allowed_sources.is_empty());
        let clat = config.clat.unwrap();
        assert_eq!(clat.prefix, Some("64:ff9b::/96".parse().unwrap()));
        assert_eq!(clat.address, None);
        let with_address: Config = format!("{CLAT}address = \"2001:db8:1::c1a7\"\n").parse().unwrap();
        assert_eq!(with_address.clat.unwrap().address, Some("2001:db8:1::c1a7".parse().unwrap()));

        assert!(VALID.parse::<Config>().unwrap().clat.is_none());
        assert!(format!("{VALID}\n{CLAT}").parse::<Config>().is_err(), "a NAT64 and a CLAT in one instance");
        assert!(format!("{CLAT}address = \"64:ff9b::1\"\n").parse::<Config>().is_err(), "address in the prefix");
        assert!(CLAT.replace("/96", "/97").parse::<Config>().is_err(), "invalid prefix length");
        assert!(format!("tap_name = \"wlan0\"\n{CLAT}").parse::<Config>().is_err(), "TAP name is the uplink");
        assert!("".parse::<Config>().is_err(), "neither a NAT64 nor a CLAT");
    }

    #[test]
    fn a_clat_without_prefix_discovers_it() {
        const CLAT: &str = "[clat]\ninterface = \"wlan0\"\n";
        let config: Config = CLAT.parse().unwrap();
        let clat = config.clat.unwrap();
        assert_eq!(clat.prefix, None);
        assert!(clat.dns64, "DNS64 is asked unless switched off");
        assert!(clat.nat64_prefix().is_err());
        assert!(!format!("{CLAT}dns64 = false\n").parse::<Config>().unwrap().clat.unwrap().dns64);
        assert!(format!("{CLAT}prefix = \"64:ff9b::/96\"\ndns64 = true\n").parse::<Config>().is_err());

        let prefix = "2001:db8:64::/96".parse().unwrap();
        let session = config.with_nat64_prefix(prefix);
        assert_eq!(session.clat.unwrap().nat64_prefix().unwrap(), prefix);
        assert_eq!(session.interfaces, config.interfaces);
    }

    #[test]
    fn accepts_on_link_as_an_allowed_source() {
        let config: Config = VALID.parse().unwrap();
        assert!(!config.allow_on_link);
        let only: Config = with("[\"2001:db8:1::/48\"]", "[\"on-link\"]").unwrap();
        assert!(only.allow_on_link && only.allowed_sources.is_empty());
        let mixed: Config = with("[\"2001:db8:1::/48\"]", "[\"2001:db8:1::/48\", \"on-link\"]").unwrap();
        assert!(mixed.allow_on_link && mixed.allowed_sources.len() == 1);
        assert!(with("[\"2001:db8:1::/48\"]", "[]").is_err(), "nothing allowed");
        assert!(with("[\"2001:db8:1::/48\"]", "[\"onlink\"]").is_err(), "neither a prefix nor the keyword");
        assert_eq!(
            Ipv6Net::containing("2001:db8:1:2:3:4:5:6".parse().unwrap(), 64),
            "2001:db8:1:2::/64".parse().unwrap()
        );
    }

    #[test]
    fn leaves_out_the_first_and_last_pool_address() {
        let pool = |text: &str| text.parse::<Ipv4Net>().unwrap();
        assert_eq!(pool("10.64.0.0/24").assignable(), 1..255);
        assert_eq!(pool("10.64.0.0/30").assignable(), 1..3);
        assert_eq!(pool("10.64.0.0/31").assignable(), 0..2);
        assert_eq!(pool("10.64.0.7/32").assignable(), 0..1);
        let config: Config = two_domains().parse().unwrap();
        assert_eq!(config.assignable_addresses(), 254 + 510);
    }

    #[test]
    fn rejects_unknown_keys_and_short_timeouts() {
        assert!(with("interface =", "colour = 1\ninterface =").is_err());
        assert!(with("allowed_sources", "mapping_timeout_secs = 5\nallowed_sources").is_err());
    }

    #[test]
    fn a_file_is_named_in_what_is_wrong_with_it() {
        let dir = std::env::temp_dir().join(format!("xlat464-config-load-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("nat64.toml");
        let missing = format!("{:#}", Config::load(&file).unwrap_err());
        assert!(missing.contains("reading") && missing.contains("nat64.toml"), "{missing}");
        std::fs::write(&file, VALID).unwrap();
        assert_eq!(Config::load(&file).unwrap(), VALID.parse().unwrap());
        std::fs::write(&file, VALID.replace("10.64.0.0/24", "10.64.0.0/33")).unwrap();
        let invalid = format!("{:#}", Config::load(&file).unwrap_err());
        assert!(invalid.contains("in ") && invalid.contains("nat64.toml"), "{invalid}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
