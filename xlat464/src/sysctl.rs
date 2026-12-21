//! Kernel settings the translator depends on. They are checked, never
//! changed: the router's administrator owns them.

use std::{fs, io, path::Path, time::Duration};

use anyhow::{Context, Result, bail};
use log::warn;

use crate::config::Config;

const PROC_SYS: &str = "/proc/sys";
const NETFILTER: &str = "/proc/sys/net/netfilter";

pub fn check(config: &Config) -> Result<()> {
    if config.clat.is_some() {
        // A CLAT translates the host's own traffic: nothing is forwarded,
        // and there are no bindings for conntrack to outlive.
        return Ok(());
    }
    // Translated packets are forwarded as IPv4 from and to the LANs.
    require_enabled("net/ipv4/conf/all/forwarding")?;
    for interface in &config.interfaces {
        // An interface that does not exist is waited for: tunnel and PPP
        // interfaces come and go.
        if !exists(interface)? {
            warn!("interface {interface} does not exist: nothing is translated on it until it does");
            continue;
        }
        check_interface(interface)?;
        if read(&format!("net/ipv6/conf/{interface}/forwarding"))? != Some(1) {
            warn!(
                "IPv6 forwarding is disabled on {interface}: rejected packets will be dropped without an ICMPv6 error"
            );
        }
    }
    check_conntrack_timeouts(config.mapping_timeout)
}

/// Whether the kernel has settings for `interface`: whether it exists.
fn exists(interface: &str) -> Result<bool> {
    Ok(read(&format!("net/ipv4/conf/{interface}/forwarding"))?.is_some())
}

/// What a LAN interface of a NAT64 needs: translated packets are forwarded
/// as IPv4 from and to it.
pub fn check_interface(interface: &str) -> Result<()> {
    require_enabled(&format!("net/ipv4/conf/{interface}/forwarding"))
}

fn require_enabled(name: &str) -> Result<()> {
    match read(name)? {
        Some(1) => Ok(()),
        Some(_) => bail!("sysctl {} must be 1", name.replace('/', ".")),
        None => bail!("sysctl {} does not exist", name.replace('/', ".")),
    }
}

/// A pool address is reused only after its binding was idle for the
/// mapping timeout. If conntrack kept entries longer, replies belonging to
/// the previous client's connections would reach the next client.
fn check_conntrack_timeouts(mapping_timeout: Duration) -> Result<()> {
    let entries = match fs::read_dir(NETFILTER) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            warn!("netfilter is not loaded; conntrack timeouts were not checked against mapping_timeout_secs");
            return Ok(());
        }
        Err(error) => return Err(error).context(NETFILTER),
    };
    let mut longest: Option<(String, u64)> = None;
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !name.starts_with("nf_conntrack_") || !name.contains("timeout") {
            continue;
        }
        if let Some(secs) = read(&format!("net/netfilter/{name}"))?
            && longest.as_ref().is_none_or(|(_, longest)| secs > *longest)
        {
            longest = Some((name, secs));
        }
    }
    match longest {
        Some((name, secs)) if Duration::from_secs(secs) > mapping_timeout => bail!(
            "net.netfilter.{name} ({secs} s) exceeds mapping_timeout_secs ({} s): replies to a previous \
             client's connections could reach the next client of the same pool address. Lower the \
             conntrack timeout or raise mapping_timeout_secs",
            mapping_timeout.as_secs()
        ),
        Some(_) => Ok(()),
        None => {
            warn!("conntrack is not loaded; its timeouts were not checked against mapping_timeout_secs");
            Ok(())
        }
    }
}

/// Reads an integer sysctl; `None` if it does not exist.
fn read(name: &str) -> Result<Option<u64>> {
    let path = Path::new(PROC_SYS).join(name);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let value = text.trim().parse().with_context(|| format!("parsing {}", path.display()))?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}
