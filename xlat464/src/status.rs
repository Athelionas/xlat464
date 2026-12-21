//! `xlat464 status`: counters and bindings of the running translator, read
//! from its pinned maps. Also where a running translator is found
//! ([`state_file`]), which `xlat464 reload` needs.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    net::Ipv6Addr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use aya::maps::{Array, Map, MapData, PerCpuArray};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use xlat464_common::maps::{Binding, Counter, map};

use crate::{clock, config::Config};

/// Where running translators say what they are doing ([`state_file`]). The
/// systemd units provide it (`RuntimeDirectory`).
const STATE_DIR: &str = "/run/xlat464";
/// The state of a NAT64, which waits for nothing `status` could not read
/// from its maps.
const RUNNING: &str = "running";
/// The state of a CLAT that translates; any other is something it waits for.
pub const TRANSLATING: &str = "translating this host's IPv4 traffic";

/// The file in which the translator of `config` records its process and
/// its state: one per instance, which its TAP device's name identifies.
pub fn state_file(config: &Config) -> PathBuf {
    Path::new(STATE_DIR).join(format!("{}.state", config.tap_name))
}

/// Records `state` as that of this process, readable by root only.
pub fn write_state(file: &Path, state: &str) -> io::Result<()> {
    if let Some(dir) = file.parent() {
        // Exists already under systemd.
        let _ = DirBuilder::new().mode(0o700).create(dir);
    }
    let mut out = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(file)?;
    writeln!(out, "{}\n{state}", std::process::id())
}

/// The state a running CLAT recorded; `None` if there is none, or the
/// process that wrote it is gone.
fn read_state(file: &Path) -> Option<String> {
    let (pid, state) = read_record(file)?;
    Path::new("/proc").join(pid.to_string()).exists().then_some(state)
}

/// Process and state as recorded in `file`.
fn read_record(file: &Path) -> Option<(u32, String)> {
    let text = fs::read_to_string(file).ok()?;
    let (pid, state) = text.split_once('\n')?;
    Some((pid.parse().ok()?, state.trim_end().to_owned()))
}

/// The record of a running NAT64, removed when dropped. Without it the
/// translator works all the same; only `xlat464 reload` does not find it.
pub struct Presence(PathBuf);

impl Presence {
    pub fn announce(config: &Config) -> Self {
        let file = state_file(config);
        if let Err(error) = write_state(&file, RUNNING) {
            log::warn!("writing {}: {error}; `xlat464 reload` will not find this translator", file.display());
        }
        Self(file)
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Asks the running translator of `config` to start again in place
/// (SIGHUP). The caller has validated the configuration.
pub fn reload(config: &Config) -> Result<()> {
    let file = state_file(config);
    let (pid, _) = read_record(&file)
        .with_context(|| format!("no running translator recorded in {} (root reads it)", file.display()))?;
    let process = i32::try_from(pid).ok().and_then(Pid::from_raw).context("invalid process id recorded")?;
    // Held from here on: the signal reaches this process or none, also if
    // its id is given to another in the meantime.
    let handle = pidfd_open(process, PidfdFlags::empty()).context("the recorded translator no longer runs")?;
    // A record left behind by a crash may name a process of another program.
    let name = |pid: &str| fs::read_to_string(Path::new("/proc").join(pid).join("comm"));
    let (theirs, ours) = (name(&pid.to_string()).context("the recorded translator no longer runs")?, name("self")?);
    ensure!(theirs == ours, "process {pid} is not a translator; {} is stale", file.display());
    // SIGHUP ends a process that does not handle it, as a version from
    // before reloading existed does not.
    let status = fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("status"))?;
    ensure!(catches_hangup(&status), "the running translator is of a version that cannot reload: restart it instead");
    pidfd_send_signal(&handle, Signal::HUP).context("signalling the translator")?;
    println!("reload requested from process {pid}; its log reports what was kept");
    Ok(())
}

/// Whether the process with this `/proc/<pid>/status` handles SIGHUP,
/// signal 1: the lowest bit of the mask of caught signals.
fn catches_hangup(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigCgt:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & 1 != 0)
}

/// Prints the status; a closed output (`xlat464 status | head`) is not an error.
pub fn print(config: &Config) -> Result<()> {
    match write(config, &mut io::stdout().lock()) {
        Err(error) if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) => {
            Ok(())
        }
        result => result,
    }
}

fn write(config: &Config, out: &mut impl Write) -> Result<()> {
    if config.clat.is_some()
        && let Some(state) = read_state(&state_file(config))
    {
        writeln!(out, "CLAT: {state}\n")?;
        if state != TRANSLATING {
            // Nothing is loaded while it waits.
            return Ok(());
        }
    }
    let pin_dir = config.pin_dir.as_path();
    let stats: PerCpuArray<_, u64> = open(pin_dir, map::STATS)?;
    writeln!(out, "Counters:")?;
    for &counter in Counter::ALL {
        let total: u64 = stats.get(&(counter as u32), 0)?.iter().sum();
        writeln!(out, "  {:<28} {total:>14}  {}", counter.name(), counter.help())?;
    }

    if config.clat.is_some() {
        // A CLAT has no bindings.
        return Ok(());
    }
    let bindings: Array<_, Binding> = open(pin_dir, map::BINDINGS)?;
    let now = clock::monotonic_coarse_ns();
    let mut active = 0;
    // The running translator's pools, should the file have changed since.
    let slots = bindings.len();
    // The first and last address of a pool are never assigned.
    let assignable = if slots == config.total_slots() { config.assignable_addresses() } else { slots };
    writeln!(out, "\nBindings ({assignable} pool addresses):")?;
    for slot in 0..slots {
        let binding = bindings.get(&slot, 0)?;
        if !binding.is_active() {
            continue;
        }
        active += 1;
        let idle = Duration::from_nanos(now.saturating_sub(binding.last_seen_ns));
        let kind = if binding.is_static() { "static" } else { "dynamic" };
        writeln!(
            out,
            "  {:<15} {:<39} {kind:<7} idle {}s",
            config.pool_address(slot).map_or_else(|| format!("slot {slot}"), |address| address.to_string()),
            Ipv6Addr::from(binding.ipv6),
            idle.as_secs()
        )?;
    }
    writeln!(out, "  {active} in use, {} free", assignable.saturating_sub(active))?;
    Ok(())
}

fn open<T: TryFrom<Map, Error = aya::maps::MapError>>(pin_dir: &Path, name: &str) -> Result<T> {
    let path = pin_dir.join(name);
    let data =
        MapData::from_pin(&path).with_context(|| format!("opening {} (is the translator running?)", path.display()))?;
    Ok(T::try_from(Map::from_map_data(data)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_whether_a_process_handles_hangup() {
        assert!(catches_hangup("Name:\txlat464\nSigIgn:\t0000000000001000\nSigCgt:\t0000000000004003\n"));
        assert!(!catches_hangup("Name:\txlat464\nSigCgt:\t0000000000004002\n"));
        assert!(!catches_hangup("Name:\txlat464\n"));
        // This test process installs no handler for it.
        assert!(!catches_hangup(&fs::read_to_string("/proc/self/status").unwrap()));
    }

    #[test]
    fn a_state_is_read_back_while_its_writer_lives() {
        let file = std::env::temp_dir().join(format!("xlat464-state-{}", std::process::id()));
        assert_eq!(read_state(&file), None);
        write_state(&file, "waiting for interface eth0").unwrap();
        assert_eq!(read_state(&file).as_deref(), Some("waiting for interface eth0"));
        write_state(&file, TRANSLATING).unwrap();
        assert_eq!(read_state(&file).as_deref(), Some(TRANSLATING));
        // Left behind by a process that no longer exists.
        fs::write(&file, format!("{}\nwaiting\n", u32::MAX)).unwrap();
        assert_eq!(read_state(&file), None);
        assert_eq!(read_record(&file), Some((u32::MAX, "waiting".to_owned())));
        fs::write(&file, "not a state file").unwrap();
        assert_eq!(read_state(&file), None);
        assert_eq!(read_record(&file), None);
        fs::remove_file(&file).unwrap();
    }

    /// One file per instance: two translators on one host have two TAP
    /// devices, and so two records.
    #[test]
    fn an_instance_is_found_by_its_tap_device() {
        let config: Config = r#"
            interface = "lan0"
            allowed_sources = ["2001:db8:1::/48"]
            tap_name = "xlat-test0"

            [[translation]]
            prefix = "64:ff9b::/96"
            pool = "10.64.0.0/24"
        "#
        .parse()
        .unwrap();
        assert_eq!(state_file(&config), Path::new("/run/xlat464/xlat-test0.state"));
    }

    #[test]
    fn a_state_is_for_root_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("xlat464-state-dir-{}", std::process::id()));
        let file = dir.join("instance.state");
        write_state(&file, RUNNING).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_record(&file), Some((std::process::id(), RUNNING.to_owned())));
        // A longer state does not survive a shorter one.
        write_state(&file, "waiting for the uplink").unwrap();
        write_state(&file, "up").unwrap();
        assert_eq!(read_state(&file).as_deref(), Some("up"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
