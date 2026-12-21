//! Kernel settings the translator depends on. They are checked, never
//! changed: the router's administrator owns them.

use std::{fs, io, path::Path, time::Duration};

use anyhow::{Context, Result, bail};
use log::warn;

use crate::config::Config;

const PROC_SYS: &str = "/proc/sys";
/// Below the root of the settings.
const NETFILTER: &str = "net/netfilter";

pub fn check(config: &Config) -> Result<()> {
    check_in(Path::new(PROC_SYS), config)
}

/// [`check`] of the settings below `root`.
fn check_in(root: &Path, config: &Config) -> Result<()> {
    if config.clat.is_some() {
        // A CLAT translates the host's own traffic: nothing is forwarded,
        // and there are no bindings for conntrack to outlive.
        return Ok(());
    }
    // Translated packets are forwarded as IPv4 from and to the LANs.
    require_enabled(root, "net/ipv4/conf/all/forwarding")?;
    for interface in &config.interfaces {
        // An interface that does not exist is waited for: tunnel and PPP
        // interfaces come and go.
        if !exists(root, interface)? {
            warn!("interface {interface} does not exist: nothing is translated on it until it does");
            continue;
        }
        check_interface_in(root, interface)?;
        if read(root, &format!("net/ipv6/conf/{interface}/forwarding"))? != Some(1) {
            warn!(
                "IPv6 forwarding is disabled on {interface}: rejected packets will be dropped without an ICMPv6 error"
            );
        }
    }
    check_conntrack_timeouts(root, config.mapping_timeout)
}

/// Whether the kernel has settings for `interface`: whether it exists.
fn exists(root: &Path, interface: &str) -> Result<bool> {
    Ok(read(root, &format!("net/ipv4/conf/{interface}/forwarding"))?.is_some())
}

/// What a LAN interface of a NAT64 needs: translated packets are forwarded
/// as IPv4 from and to it.
pub fn check_interface(interface: &str) -> Result<()> {
    check_interface_in(Path::new(PROC_SYS), interface)
}

fn check_interface_in(root: &Path, interface: &str) -> Result<()> {
    require_enabled(root, &format!("net/ipv4/conf/{interface}/forwarding"))
}

fn require_enabled(root: &Path, name: &str) -> Result<()> {
    match read(root, name)? {
        Some(1) => Ok(()),
        Some(_) => bail!("sysctl {} must be 1", name.replace('/', ".")),
        None => bail!("sysctl {} does not exist", name.replace('/', ".")),
    }
}

/// A pool address is reused only after its binding was idle for the
/// mapping timeout. If conntrack kept entries longer, replies belonging to
/// the previous client's connections would reach the next client.
fn check_conntrack_timeouts(root: &Path, mapping_timeout: Duration) -> Result<()> {
    let netfilter = root.join(NETFILTER);
    let entries = match fs::read_dir(&netfilter) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            warn!("netfilter is not loaded; conntrack timeouts were not checked against mapping_timeout_secs");
            return Ok(());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", netfilter.display())),
    };
    let mut longest: Option<(String, u64)> = None;
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !name.starts_with("nf_conntrack_") || !name.contains("timeout") {
            continue;
        }
        if let Some(secs) = read(root, &format!("{NETFILTER}/{name}"))?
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

/// Reads an integer sysctl below `root`; `None` if it does not exist.
fn read(root: &Path, name: &str) -> Result<Option<u64>> {
    let path = root.join(name);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let value = text.trim().parse().with_context(|| format!("parsing {}", path.display()))?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const NAT64: &str = r#"
        interface = "lan0"
        allowed_sources = ["2001:db8:1::/48"]
        mapping_timeout_secs = 7200

        [[translation]]
        prefix = "64:ff9b::/96"
        pool = "10.64.0.0/24"
    "#;

    /// A tree of settings like `/proc/sys`, removed when dropped.
    struct Settings(PathBuf);

    impl Settings {
        fn new(test: &str, settings: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!("xlat464-sysctl-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let tree = Self(root);
            for (name, value) in settings {
                tree.set(name, value);
            }
            tree
        }

        /// What a router that forwards IPv4 and IPv6 on lan0 has, with
        /// conntrack loaded.
        fn of_a_router(test: &str) -> Self {
            Self::new(
                test,
                &[
                    ("net/ipv4/conf/all/forwarding", "1"),
                    ("net/ipv4/conf/lan0/forwarding", "1"),
                    ("net/ipv6/conf/lan0/forwarding", "1"),
                    ("net/netfilter/nf_conntrack_tcp_timeout_established", "7200"),
                    ("net/netfilter/nf_conntrack_udp_timeout", "30"),
                    ("net/netfilter/nf_conntrack_max", "262144"),
                    ("net/netfilter/nf_log_all_netns", "0"),
                ],
            )
        }

        fn set(&self, name: &str, value: &str) {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, format!("{value}\n")).unwrap();
        }

        fn remove(&self, name: &str) {
            let path = self.0.join(name);
            if path.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) }.unwrap();
        }

        fn check(&self, config: &str) -> Result<()> {
            check_in(&self.0, &config.parse().unwrap())
        }

        fn error(&self, config: &str) -> String {
            format!("{:#}", self.check(config).expect_err("the settings do not allow it"))
        }
    }

    impl Drop for Settings {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn accepts_the_settings_of_a_router() {
        Settings::of_a_router("router").check(NAT64).unwrap();
    }

    #[test]
    fn requires_ipv4_forwarding() {
        let settings = Settings::of_a_router("forwarding");
        settings.set("net/ipv4/conf/lan0/forwarding", "0");
        assert!(settings.error(NAT64).contains("net.ipv4.conf.lan0.forwarding must be 1"));
        assert!(check_interface_in(&settings.0, "lan0").is_err());
        settings.set("net/ipv4/conf/lan0/forwarding", "1");
        check_interface_in(&settings.0, "lan0").unwrap();
        settings.set("net/ipv4/conf/all/forwarding", "0");
        assert!(settings.error(NAT64).contains("net.ipv4.conf.all.forwarding must be 1"));
        settings.remove("net/ipv4/conf/all/forwarding");
        assert!(settings.error(NAT64).contains("net.ipv4.conf.all.forwarding does not exist"));
    }

    /// Tunnel and PPP interfaces come and go: one that is absent is waited
    /// for, and IPv6 forwarding only decides whether rejections are answered.
    #[test]
    fn an_absent_interface_or_ipv6_forwarding_is_no_error() {
        let settings = Settings::of_a_router("absent");
        settings.set("net/ipv6/conf/lan0/forwarding", "0");
        settings.check(NAT64).unwrap();
        settings.remove("net/ipv6/conf/lan0");
        settings.check(NAT64).unwrap();
        settings.remove("net/ipv4/conf/lan0");
        settings.check(NAT64).unwrap();
    }

    /// A pool address is given to the next client after the mapping
    /// timeout: no conntrack entry may live longer.
    #[test]
    fn no_conntrack_timeout_may_exceed_the_mapping_timeout() {
        let settings = Settings::of_a_router("conntrack");
        settings.set("net/netfilter/nf_conntrack_tcp_timeout_established", "432000");
        let error = settings.error(NAT64);
        assert!(error.contains("nf_conntrack_tcp_timeout_established (432000 s)"), "{error}");
        assert!(error.contains("mapping_timeout_secs (7200 s)"), "{error}");
        // Not the longest alone is looked at, and only timeouts are.
        settings.set("net/netfilter/nf_conntrack_tcp_timeout_established", "7200");
        settings.set("net/netfilter/nf_conntrack_max", "1000000");
        settings.check(NAT64).unwrap();
        settings.set("net/netfilter/nf_conntrack_generic_timeout", "7201");
        assert!(settings.error(NAT64).contains("nf_conntrack_generic_timeout (7201 s)"));
    }

    #[test]
    fn without_conntrack_there_is_nothing_to_compare() {
        let settings = Settings::of_a_router("no-conntrack");
        settings.remove("net/netfilter/nf_conntrack_tcp_timeout_established");
        settings.remove("net/netfilter/nf_conntrack_udp_timeout");
        settings.check(NAT64).unwrap();
        settings.remove("net/netfilter");
        settings.check(NAT64).unwrap();
    }

    #[test]
    fn reports_a_setting_it_cannot_read() {
        let settings = Settings::of_a_router("unreadable");
        settings.set("net/netfilter/nf_conntrack_udp_timeout", "soon");
        assert!(settings.error(NAT64).contains("parsing"));
        // A directory where a value belongs.
        settings.remove("net/netfilter/nf_conntrack_udp_timeout");
        fs::create_dir(settings.0.join("net/netfilter/nf_conntrack_udp_timeout")).unwrap();
        assert!(settings.error(NAT64).contains("reading"));
        // And where the directory of the timeouts belongs, a file.
        settings.remove("net/netfilter");
        settings.set("net/netfilter", "0");
        assert!(settings.error(NAT64).contains("reading"));
    }

    /// A CLAT forwards nothing and has no bindings: none of the settings
    /// concerns it, and none is read.
    #[test]
    fn a_clat_depends_on_none_of_them() {
        let clat = r#"
            [clat]
            interface = "wlan0"
        "#;
        Settings::new("clat", &[]).check(clat).unwrap();
    }
}
