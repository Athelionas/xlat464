//! `xlat464 status`: counters and bindings of the running translator, read
//! from its pinned maps.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    net::Ipv6Addr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use aya::maps::{Array, Map, MapData, PerCpuArray};
use xlat464_common::maps::{Binding, Counter, map};

use crate::{clock, config::Config};

/// Where running CLATs say what they are doing ([`state_file`]). The
/// systemd unit provides it (`RuntimeDirectory`).
const STATE_DIR: &str = "/run/xlat464";
/// The state of a CLAT that translates; any other is something it waits for.
pub const TRANSLATING: &str = "translating this host's IPv4 traffic";

/// The file in which the CLAT of `config` describes its state: one per
/// instance, which its TAP device's name identifies.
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
    let text = fs::read_to_string(file).ok()?;
    let (pid, state) = text.split_once('\n')?;
    let pid: u32 = pid.parse().ok()?;
    Path::new("/proc").join(pid.to_string()).exists().then(|| state.trim_end().to_owned())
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
        fs::write(&file, "not a state file").unwrap();
        assert_eq!(read_state(&file), None);
        fs::remove_file(&file).unwrap();
    }
}
