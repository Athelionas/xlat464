//! `xlat464`: control plane of the eBPF translators of 464XLAT.
//!
//! `xlat464 run` is a NAT64 or a CLAT, as its configuration says. As a
//! NAT64 it loads and attaches the translator, installs its routes and
//! expires idle bindings. As a CLAT it does so whenever the network offers
//! a NAT64, and waits otherwise. On SIGINT or SIGTERM it removes
//! everything it installed. On SIGHUP it starts again in place, with the
//! configuration as it is then and the bindings it has ([`handover`]).

mod clock;
mod config;
mod conntrack;
mod datapath;
mod discovery;
mod expiry;
mod handover;
mod network;
mod slow_path;
mod status;
mod sysctl;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use log::{info, warn};
use rtnetlink::Handle;
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::{
    config::{Clat, Config, Ipv6Net},
    datapath::{AllowedSources, BindingTable, Datapath, Kept, Started},
    discovery::Discovery,
    network::{Change, Changes, ClatAddresses, ClatIdentifiers, Interface, Lan, LinkEvent, Routing, Uplink},
    slow_path::{Frames, SlowPath, Tap},
};

/// Where the configuration is looked for when none is named: the router's
/// file, then the CLAT's.
const CONFIG_DIR: &str = "/etc/xlat464";
const DEFAULT_CONFIGS: [&str; 2] = ["nat64.toml", "clat.toml"];
/// How often idle bindings are expired and the LAN interfaces are checked. Bounds
/// how much longer than the mapping timeout an idle binding may live.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);
/// How long to wait after a route or neighbour entry of ours was removed, or
/// an address changed, before following up: whoever did it is likely not
/// finished.
const RESTORE_DELAY: Duration = Duration::from_millis(300);

#[derive(Parser)]
#[command(version, about = "eBPF 464XLAT: a NAT64 for routers or a CLAT for hosts (RFC 6052, RFC 7915, RFC 6877)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the translator until SIGINT or SIGTERM; SIGHUP reloads it.
    Run {
        /// Default: /etc/xlat464/nat64.toml, or /etc/xlat464/clat.toml if only that exists.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Validate the configuration and the kernel settings, then exit.
    Check {
        /// Default: /etc/xlat464/nat64.toml, or /etc/xlat464/clat.toml if only that exists.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Ask the running translator to start again in place: with the
    /// configuration as it is now and, after an upgrade, the new version.
    /// A NAT64 keeps its bindings. Same as SIGHUP, after validating the
    /// configuration here.
    Reload {
        /// Default: /etc/xlat464/nat64.toml, or /etc/xlat464/clat.toml if only that exists.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Show counters and bindings of the running translator.
    Status {
        /// Default: /etc/xlat464/nat64.toml, or /etc/xlat464/clat.toml if only that exists.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

/// The configuration file to use: the one named, or the first default
/// that exists in `dir`. If none does, the first, so that the error names
/// it.
fn config_path(named: Option<PathBuf>, dir: &Path) -> PathBuf {
    named.unwrap_or_else(|| {
        let defaults = DEFAULT_CONFIGS.map(|name| dir.join(name));
        defaults.iter().find(|path| path.exists()).unwrap_or(&defaults[0]).clone()
    })
}

fn main() -> Result<()> {
    // netlink-packet-route warns about attributes newer kernels added, which
    // are irrelevant here.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info,netlink_packet_route=error"))
        .init();
    let cli = Cli::parse();
    let load = |named| Config::load(&config_path(named, Path::new(CONFIG_DIR)));
    match cli.command {
        Command::Run { config } => {
            let path = config_path(config, Path::new(CONFIG_DIR));
            let config = Config::load(&path)?;
            sysctl::check(&config)?;
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            let result = runtime.block_on(run(&config, &path));
            // A resolver lookup of the discovery may still be blocked.
            runtime.shutdown_timeout(Duration::from_secs(1));
            match result? {
                Some(kept) => handover::restart(&kept),
                None => Ok(()),
            }
        }
        Command::Check { config } => {
            let config = load(config)?;
            sysctl::check(&config)?;
            println!("configuration and kernel settings are valid");
            Ok(())
        }
        Command::Reload { config } => {
            // The translator checks the same before it gives anything up;
            // here the result is in front of whoever asked.
            let config = load(config)?;
            sysctl::check(&config)?;
            status::reload(&config)
        }
        Command::Status { config } => status::print(&load(config)?),
    }
}

/// The signals that stop the translator: for good, or to start it again
/// in place (SIGHUP).
struct StopSignals {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
    /// The configuration file, read again before a reload is accepted.
    config: PathBuf,
    /// Whether the signal received asks for a reload.
    reload: bool,
}

impl StopSignals {
    fn listen(config: &Path) -> Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            config: config.to_owned(),
            reload: false,
        })
    }

    /// Waits for a signal to stop. A reload is one only if the
    /// configuration is valid as it is now: nothing is torn down for a
    /// file the new start would refuse.
    async fn received(&mut self) {
        loop {
            tokio::select! {
                _ = self.interrupt.recv() => return,
                _ = self.terminate.recv() => return,
                _ = self.hangup.recv() => {}
            }
            match Config::load(&self.config).and_then(|config| sysctl::check(&config)) {
                Ok(()) => {
                    info!("reloading: starting again with the current configuration");
                    self.reload = true;
                    return;
                }
                Err(error) => warn!("not reloading, and translating on as before: {error:#}"),
            }
        }
    }
}

/// Why translation ended without an error.
enum Ended {
    /// SIGINT or SIGTERM.
    Stopped,
    /// As a CLAT with a discovered prefix: it is no longer the one to use.
    PrefixChanged,
    /// As a CLAT: the uplink has no prefix to choose the CLAT address in;
    /// nothing was translated.
    NoAddressPrefix,
    /// As a CLAT: the prefix of the CLAT address has left the uplink.
    AddressPrefixGone,
    /// As a CLAT: the uplink no longer takes the route to it.
    LinkDown,
    /// As a CLAT: there is no IPv6 route to the NAT64 prefix through the
    /// uplink.
    NoRoute,
    /// As a CLAT: the uplink was removed or replaced.
    UplinkGone,
    /// As a NAT64: a LAN interface was removed, replaced or created.
    InterfacesChanged,
}

/// How long a CLAT waits for its uplink to exist, or to get a global
/// address, before it looks again.
const INTERFACE_WAIT: Duration = Duration::from_secs(2);
const ADDRESS_WAIT: Duration = Duration::from_secs(3);

/// Runs the translator until it is stopped. Returns the bindings to hand
/// over if it is to start again in place.
async fn run(config: &Config, path: &Path) -> Result<Option<Vec<Kept>>> {
    // Before anything is installed: from here on a signal stops the
    // translator in an orderly way instead of killing it.
    let mut stop = StopSignals::listen(path).context("installing signal handlers")?;
    let mut kept = handover::receive();
    match &config.clat {
        Some(clat) => run_clat(config, clat, &mut stop).await?,
        None => run_nat64(config, &mut stop, &mut kept).await?,
    }
    Ok(stop.reload.then_some(kept))
}

/// The LAN interfaces of `config` that exist, with the configuration for
/// them, and why each of the others cannot be used.
async fn present_interfaces(config: &Config, handle: &Handle) -> (Option<Config>, Vec<String>) {
    let mut is_present = Vec::with_capacity(config.interfaces.len());
    let mut missing = Vec::new();
    for name in &config.interfaces {
        let usable = match Interface::get(handle, name).await {
            // One that appeared after the start has not been checked yet.
            Ok(_) => sysctl::check_interface(name),
            Err(error) => Err(error),
        };
        match usable {
            Ok(()) => is_present.push(true),
            Err(error) => {
                is_present.push(false);
                missing.push(format!("{name} ({error:#})"));
            }
        }
    }
    (config.restricted_to(&is_present), missing)
}

/// Runs a NAT64: translates on the LAN interfaces that exist, and starts
/// the data path again, with its bindings, when one of them is removed,
/// replaced or created. Tunnel and PPP interfaces come and go; none of
/// that is an error.
async fn run_nat64(config: &Config, stop: &mut StopSignals, kept: &mut Vec<Kept>) -> Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection().context("opening a netlink socket")?;
    tokio::spawn(connection);
    let _presence = status::Presence::announce(config);
    let mut reported = Vec::new();
    loop {
        let (active, missing) = present_interfaces(config, &handle).await;
        if missing != reported {
            match (&active, missing.is_empty()) {
                (_, true) => info!("every LAN interface exists"),
                (Some(_), false) => warn!("not translating on {}; translating on the others", missing.join(", ")),
                (None, false) => warn!("waiting for a LAN interface: {}", missing.join(", ")),
            }
            reported.clone_from(&missing);
        }
        let Some(active) = active else {
            tokio::select! {
                () = tokio::time::sleep(INTERFACE_WAIT) => continue,
                () = stop.received() => return Ok(()),
            }
        };
        let absent: Vec<&str> =
            config.interfaces.iter().filter(|name| !active.interfaces.contains(name)).map(String::as_str).collect();
        // Bindings in the pools of absent interfaces wait for them.
        let parked: Vec<Kept> = kept.iter().filter(|binding| active.slot_of(binding.pool).is_none()).copied().collect();
        let ended = translate(&active, stop, None, Carried { kept, absent: &absent }).await;
        kept.extend(parked);
        match ended? {
            Ended::InterfacesChanged => {
                info!("the LAN interfaces changed: starting again with them");
                // Whoever changes them is likely not finished.
                tokio::select! {
                    () = tokio::time::sleep(RESTORE_DELAY) => {}
                    () = stop.received() => return Ok(()),
                }
            }
            _ => return Ok(()),
        }
    }
}

/// What a run of the data path takes from the previous one and leaves to
/// the next.
struct Carried<'a> {
    /// The dynamic bindings: restored at the start, replaced at the end.
    kept: &'a mut Vec<Kept>,
    /// Configured LAN interfaces that did not exist at the start.
    absent: &'a [&'a str],
}

/// Says what a CLAT is doing or waiting for, once per change: in the log,
/// and in a file for `status`, which has no pinned maps to read while the
/// CLAT waits. The messages contain no addresses.
struct Progress {
    message: String,
    file: PathBuf,
}

impl Progress {
    fn new(config: &Config) -> Self {
        Self { message: String::new(), file: status::state_file(config) }
    }

    fn report(&mut self, message: String) {
        if self.message == message {
            return;
        }
        info!("CLAT: {message}");
        if let Err(error) = status::write_state(&self.file, &message) {
            log::debug!("writing {}: {error}", self.file.display());
        }
        self.message = message;
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

/// What [`translate`] needs of a CLAT's surroundings.
struct Session<'a> {
    /// The discovery and the prefix it found, unless the prefix is
    /// configured.
    discovered: Option<(&'a mut Discovery, Ipv6Net)>,
    uplink: &'a mut Uplink,
    identifiers: &'a mut ClatIdentifiers,
    progress: &'a mut Progress,
}

/// Runs a CLAT: translates while the uplink exists, is up, has an address
/// and a NAT64 prefix is known, and waits for whatever is missing. A host
/// changes networks; none of that is an error.
async fn run_clat(config: &Config, clat: &Clat, stop: &mut StopSignals) -> Result<()> {
    let name = config.interfaces.first().context("no uplink")?;
    let (connection, handle, _) = rtnetlink::new_connection().context("opening a netlink socket")?;
    tokio::spawn(connection);
    let mut identifiers = ClatIdentifiers::default();
    let mut progress = Progress::new(config);
    'uplink: loop {
        let Some(mut uplink) = Uplink::watch(&handle, name).await? else {
            progress.report(format!("waiting for interface {name}"));
            tokio::select! {
                () = tokio::time::sleep(INTERFACE_WAIT) => continue,
                () = stop.received() => return Ok(()),
            }
        };
        // Bound to this device: opened anew for the next one of its name.
        let mut discovery = match clat.prefix {
            Some(_) => None,
            None => Some(Discovery::open(name, clat.dns64)?),
        };
        loop {
            if !uplink.refresh().await? {
                continue 'uplink;
            }
            if !uplink.is_up() {
                progress.report(format!("waiting for {name} to come up"));
                tokio::select! {
                    event = uplink.next() => if event? == LinkEvent::Gone { continue 'uplink },
                    () = stop.received() => return Ok(()),
                }
                // Perhaps on another network.
                if let Some(discovery) = &mut discovery {
                    discovery.restart();
                }
                continue;
            }
            let prefix = match (clat.prefix, &mut discovery) {
                (Some(prefix), _) => prefix,
                (None, None) => bail!("no NAT64 prefix and no discovery"),
                (None, Some(discovery)) => {
                    if !discovery.knows_a_prefix() {
                        progress.report(format!("waiting for a NAT64 prefix on {name}"));
                    }
                    let found = tokio::select! {
                        found = discovery.changed(None) => found?,
                        event = uplink.next() => {
                            event?;
                            continue;
                        }
                        () = stop.received() => return Ok(()),
                    };
                    let (prefix, source) = found.context("discovery ended without a prefix")?;
                    // Not the prefix itself: a network-specific one is part
                    // of the subscriber's prefix.
                    progress.report(format!("{source} announces a NAT64 prefix (/{})", prefix.len));
                    prefix
                }
            };
            let session = Session {
                discovered: discovery.as_mut().map(|discovery| (discovery, prefix)),
                uplink: &mut uplink,
                identifiers: &mut identifiers,
                progress: &mut progress,
            };
            let carried = Carried { kept: &mut Vec::new(), absent: &[] };
            match translate(&config.with_nat64_prefix(prefix), stop, Some(session), carried).await? {
                Ended::Stopped => return Ok(()),
                Ended::InterfacesChanged => bail!("a CLAT has no LAN interfaces"),
                Ended::UplinkGone => continue 'uplink,
                Ended::PrefixChanged => {
                    progress.report("the NAT64 prefix is no longer announced; waiting for one".to_owned());
                }
                // The host may have moved to another network: ask again.
                Ended::AddressPrefixGone | Ended::LinkDown => {
                    progress.report("the uplink has left the network".to_owned());
                    if let Some(discovery) = &mut discovery {
                        discovery.restart();
                    }
                }
                // The addresses and routes may come after the link and the
                // prefix.
                ended @ (Ended::NoAddressPrefix | Ended::NoRoute) => {
                    progress.report(match ended {
                        Ended::NoRoute => format!("waiting for an IPv6 route to the NAT64 prefix through {name}"),
                        _ => format!("waiting for a global IPv6 address on {name}, with a prefix of at most 64 bits"),
                    });
                    tokio::select! {
                        () = tokio::time::sleep(ADDRESS_WAIT) => {}
                        () = stop.received() => return Ok(()),
                    }
                }
            }
        }
    }
}

/// Translates until stopped or, as a CLAT, until its `session` ends: the
/// reasons are those of [`Ended`]. Everything installed is removed again.
async fn translate(
    config: &Config,
    stop: &mut StopSignals,
    session: Option<Session<'_>>,
    carried: Carried<'_>,
) -> Result<Ended> {
    let (connection, handle, _) = rtnetlink::new_connection().context("opening a netlink socket")?;
    tokio::spawn(connection);
    network::check_gro_limits(&handle, &config.interfaces).await?;
    let lan = Lan::get(&handle, &config.interfaces).await?;

    let tap = Tap::create(&config.tap_name)?;
    let tap_interface = network::bring_up_tap(&handle, &config.tap_name, lan.max_mtu()).await?;
    let tap_mac = tap_interface.mac.context("the TAP device has no MAC address")?;

    // A CLAT's addresses first: the programs are loaded with them.
    let (clat, surroundings, mut progress) = match (&config.clat, lan.interfaces().first(), session) {
        (Some(clat), Some(uplink), Some(Session { discovered, uplink: watched, identifiers, progress })) => {
            match ClatAddresses::install(handle.clone(), clat, uplink, identifiers).await? {
                Some(addresses) => (Some(addresses), Some((discovered, watched)), Some(progress)),
                None => return Ok(Ended::NoAddressPrefix),
            }
        }
        (None, _, None) => (None, None, None),
        _ => bail!("a CLAT, and only a CLAT, has a session"),
    };
    // From here on the CLAT address exists: removed again however this ends.
    let result = async {
        if let (Some(addresses), Some(clat)) = (&clat, &config.clat)
            && !addresses.has_route(&clat.nat64_prefix()?).await?
        {
            return Ok(Ended::NoRoute);
        }
        let Started { datapath, mut table, mut allowed, punted } =
            Datapath::start(config, &lan, tap_interface.index, clat.as_ref().map(ClatAddresses::ipv6), carried.kept)?;
        if config.clat.is_none() {
            // Before the routes exist: nothing reaches a pool address that
            // has a new client until its predecessor's entries are gone.
            conntrack::forget_unbound(config, &table);
        }
        let mut slow_path = SlowPath::new(punted, tap, Frames::new(&lan, tap_mac))?;
        // Before the routes exist and the addresses are read, so that no
        // change goes unnoticed.
        let mut changes = Changes::listen()?;
        let mut routing = Routing::install(handle.clone(), config, &lan).await?;
        match &mut progress {
            // The CLAT address is not logged: it carries the host's prefix.
            Some(progress) => progress.report(status::TRANSLATING.to_owned()),
            None => info!(
                "translating for {} configured client prefix(es){}",
                config.allowed_sources.len(),
                if config.allow_on_link { " and the on-link prefixes of each interface" } else { "" }
            ),
        }
        follow_on_link(config, &handle, &lan, &mut allowed).await?;

        let mut state = State {
            table: &mut table,
            allowed: &mut allowed,
            routing: &mut routing,
            slow_path: &mut slow_path,
            clat: clat.as_ref(),
            nat64: config.clat.as_ref().and_then(|clat| clat.prefix),
            absent: carried.absent,
        };
        let result = tokio::select! {
            result = maintain(config, &handle, &lan, &mut changes, &mut state) => result,
            result = surroundings_changed(surroundings) => result,
            () = stop.received() => Ok(Ended::Stopped),
        };

        // Routes first, so that nothing is sent to the pools once the
        // programs are gone.
        routing.remove().await;
        drop(slow_path);
        // Detached first: no binding is created after the last look.
        drop(datapath);
        *carried.kept = table.snapshot(config);
        drop(table);
        result
    }
    .await;
    if let Some(clat) = clat {
        clat.remove().await;
    }
    info!("stopped");
    result
}

/// Follows a CLAT's discovery and uplink while it translates, and returns
/// when translation has to end. Never returns for a NAT64.
async fn surroundings_changed(surroundings: Option<(Option<(&mut Discovery, Ipv6Net)>, &mut Uplink)>) -> Result<Ended> {
    let Some((mut discovered, uplink)) = surroundings else { return std::future::pending().await };
    loop {
        let event = {
            let prefix_changed = async {
                match &mut discovered {
                    Some((discovery, prefix)) => discovery.changed(Some(*prefix)).await.map(|_| ()),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                changed = prefix_changed => {
                    changed?;
                    return Ok(Ended::PrefixChanged);
                }
                event = uplink.next() => event?,
            }
        };
        match event {
            LinkEvent::Gone => return Ok(Ended::UplinkGone),
            // A wireless link drops for a moment between access points of
            // one network; translation goes on if the network is still
            // the same.
            LinkEvent::Up => {
                if let Some((discovery, _)) = &mut discovered {
                    discovery.reconfirm();
                }
            }
            LinkEvent::Down => {}
        }
    }
}

/// Puts the CLAT address back if another program removed it. Returns
/// whether its prefix is still on the uplink: the programs were loaded with
/// that address, and only starting again chooses one in another prefix.
async fn keep_clat_address(clat: &ClatAddresses) -> Result<bool> {
    if !clat.is_on_link().await? {
        return Ok(false);
    }
    if clat.restore().await? {
        info!("restored the CLAT address another program had removed");
    }
    Ok(true)
}

/// A route could not be kept. For a CLAT that is the uplink having gone
/// down, which ends translation until it is up again.
fn route_lost(state: &State<'_>, error: anyhow::Error) -> Result<Ended> {
    if state.clat.is_none() {
        return Err(error);
    }
    info!("CLAT: the route through the uplink could not be kept ({error:#})");
    Ok(Ended::LinkDown)
}

/// What [`maintain`] keeps up to date.
struct State<'a> {
    table: &'a mut BindingTable,
    allowed: &'a mut AllowedSources,
    routing: &'a mut Routing,
    slow_path: &'a mut SlowPath,
    /// As a CLAT only.
    clat: Option<&'a ClatAddresses>,
    nat64: Option<Ipv6Net>,
    /// As a NAT64: configured LAN interfaces that do not exist.
    absent: &'a [&'a str],
}

/// Makes the on-link prefixes of each LAN interface allowed sources on it,
/// if the configuration asks for that. Prefixes are not logged: a delegated
/// prefix identifies the subscriber.
async fn follow_on_link(config: &Config, handle: &Handle, lan: &Lan, allowed: &mut AllowedSources) -> Result<()> {
    if !config.allow_on_link {
        return Ok(());
    }
    for interface in lan.interfaces() {
        let mut prefixes = network::on_link_prefixes(handle, interface).await?;
        prefixes.retain(|prefix| {
            let is_nat64 = config.translations.iter().any(|translation| translation.prefix.overlaps(prefix));
            if is_nat64 {
                warn!("{}: ignoring an on-link prefix that overlaps a NAT64 prefix", interface.name);
            }
            !is_nat64
        });
        if allowed.set_on_link(interface, &prefixes).context("updating the allowed sources")? {
            let count = allowed.on_link_count(interface.index);
            info!("{}: translating for {count} on-link prefix(es)", interface.name);
            if count == 0 {
                warn!("{}: no on-link prefix: the interface has no global IPv6 address", interface.name);
            }
        }
    }
    Ok(())
}

/// Runs the slow path, follows what other programs change (routes of ours
/// they remove, addresses of the LAN interfaces), and does the periodic
/// maintenance (expiring idle bindings, following LAN MTU changes) until
/// something fails or translation has to end. The programs are attached
/// to devices: when a LAN interface is removed or replaced, or one that was
/// missing appears, the data path has to be started again.
async fn maintain(
    config: &Config,
    handle: &Handle,
    loaded: &Lan,
    changes: &mut Changes,
    state: &mut State<'_>,
) -> Result<Ended> {
    let mut ticks = tokio::time::interval(MAINTENANCE_INTERVAL);
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                let expired = expiry::sweep(state.table, config.mapping_timeout).context("expiring bindings")?;
                if expired > 0 {
                    info!("expired {expired} idle binding(s)");
                }
                let lan = match Lan::get(handle, &config.interfaces).await {
                    Ok(lan) if lan.is_same_as(loaded) => lan,
                    _ if state.clat.is_some() => return Ok(Ended::UplinkGone),
                    _ => return Ok(Ended::InterfacesChanged),
                };
                if has_appeared(handle, state.absent).await {
                    return Ok(Ended::InterfacesChanged);
                }
                if let Err(error) = state.routing.update_mtu(config, &lan).await {
                    return route_lost(state, error);
                }
                state.slow_path.follow(&lan);
                follow_on_link(config, handle, loaded, state.allowed).await?;
                if let Some(clat) = state.clat {
                    if !keep_clat_address(clat).await? {
                        return Ok(Ended::AddressPrefixGone);
                    }
                    if let Err(error) = clat.renew().await {
                        return route_lost(state, error);
                    }
                    if let Some(nat64) = &state.nat64
                        && !clat.has_route(nat64).await?
                    {
                        return Ok(Ended::NoRoute);
                    }
                }
            },
            change = changes.next() => {
                let (ours_removed, addresses_changed) = match change? {
                    // Perhaps the CLAT's way to the NAT64.
                    Change::Removed(removed) if removed.is_ipv6_route() => {
                        if let (Some(clat), Some(nat64)) = (state.clat, &state.nat64)
                            && !clat.has_route(nat64).await?
                        {
                            return Ok(Ended::NoRoute);
                        }
                        continue;
                    }
                    Change::Removed(removed) => (state.routing.owns(&removed), false),
                    Change::Addresses => (false, config.allow_on_link || state.clat.is_some()),
                    // A CLAT follows its uplink itself (`surroundings_changed`).
                    Change::Links if state.clat.is_some() => continue,
                    Change::Links => {
                        let is_same = matches!(Lan::get(handle, &config.interfaces).await, Ok(lan) if lan.is_same_as(loaded));
                        if !is_same || has_appeared(handle, state.absent).await {
                            return Ok(Ended::InterfacesChanged);
                        }
                        continue;
                    }
                };
                // Anything else needs nothing.
                if !ours_removed && !addresses_changed {
                    continue;
                }
                // A network manager that reconfigures an interface changes
                // its addresses and removes our routes in one go, and the
                // notifications dropped here may be either: do both.
                tokio::time::sleep(RESTORE_DELAY).await;
                changes.drain();
                if let Err(error) = state.routing.restore(config).await.context("restoring routes") {
                    return route_lost(state, error);
                }
                if ours_removed {
                    info!("restored the routes and neighbour entries another program had removed");
                }
                follow_on_link(config, handle, loaded, state.allowed).await?;
                if let Some(clat) = state.clat
                    && !keep_clat_address(clat).await?
                {
                    return Ok(Ended::AddressPrefixGone);
                }
                // A withdrawn route may be among the notifications dropped.
                if let (Some(clat), Some(nat64)) = (state.clat, &state.nat64)
                    && !clat.has_route(nat64).await?
                {
                    return Ok(Ended::NoRoute);
                }
            },
            result = state.slow_path.process() => result?,
        }
    }
}

/// Whether one of the LAN interfaces that did not exist does now.
async fn has_appeared(handle: &Handle, absent: &[&str]) -> bool {
    for name in absent {
        if Interface::get(handle, name).await.is_ok() && sysctl::check_interface(name).is_ok() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_to_the_clat_configuration() {
        let dir = std::env::temp_dir().join(format!("xlat464-config-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (router, clat) = (dir.join("nat64.toml"), dir.join("clat.toml"));
        // Neither exists: the router's, for the error message.
        assert_eq!(config_path(None, &dir), router);
        std::fs::write(&clat, "").unwrap();
        assert_eq!(config_path(None, &dir), clat);
        std::fs::write(&router, "").unwrap();
        assert_eq!(config_path(None, &dir), router);
        // A named file is used as it is.
        assert_eq!(config_path(Some("other.toml".into()), &dir), PathBuf::from("other.toml"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
