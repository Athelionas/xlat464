//! Builds the eBPF object (`xlat464-ebpf`'s `xlat464` binary) for the BPF
//! target so that it can be embedded into the daemon.
//!
//! The eBPF programs are built by the same pinned toolchain as the daemon,
//! not by a nightly one, so that a build is reproducible. Building `core`
//! for the BPF target (`-Z build-std`) is an unstable feature, which
//! `RUSTC_BOOTSTRAP` allows on a stable compiler; it is set for the nested
//! eBPF build only, never for the daemon.

use aya_build::{Package, Toolchain};
// The build dependency reruns this script when the eBPF crate or what it
// depends on (`xlat464-common`) changes: aya-build watches only the crate's
// own directory. Naming it here tells cargo that it is in use.
use xlat464_ebpf as _;

const EBPF_PACKAGE: &str = "xlat464-ebpf";
const TOOLCHAIN_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../rust-toolchain.toml");

fn main() -> anyhow::Result<()> {
    println!("cargo::rerun-if-changed={TOOLCHAIN_FILE}");
    let toolchain_file = std::fs::read_to_string(TOOLCHAIN_FILE)?;
    let pinned = toolchain_file
        .lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .ok_or_else(|| anyhow::anyhow!("no channel in {TOOLCHAIN_FILE}"))?;

    // For the nested build only: cargo accepts `-Z` on a stable toolchain
    // just with the value 1, not with a crate name.
    // SAFETY: a build script is single-threaded at this point.
    unsafe { std::env::set_var("RUSTC_BOOTSTRAP", "1") };

    let ebpf = Package {
        name: EBPF_PACKAGE,
        root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../xlat464-ebpf"),
        ..Default::default()
    };
    // With rustup this selects the pinned toolchain. Without rustup, as in a
    // distribution's build environment, aya-build uses the compiler in PATH.
    aya_build::build_ebpf([ebpf], Toolchain::Custom(pinned))
}
