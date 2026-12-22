# Changelog

The notes of every release, newest first. Versions below 1.0 raise the minor
number for anything an operator can notice, and the patch number for fixes.
Changes that are not released yet are collected under "Unreleased".

## Unreleased

## 0.2.3

### Changed

- Builds with rustup use Rust 1.100, which `rust-toolchain.toml` now pins;
  Rust 1.98 remains the minimum. The netlink crates are updated to
  rtnetlink 0.24 and netlink-packet-route 0.34, and the other crates of
  `Cargo.lock` to their latest versions. The updated crates bring one new
  indirect dependency, zerocopy, which regulated environments must review
  like the others.

## 0.2.2

### Fixed

- Conntrack entries no longer outlive the bindings of their pool addresses
  across a restart. A stop or a crash discards the bindings while the
  kernel kept the entries, for up to the longest conntrack timeout: a
  client given the same pool address afterwards could receive packets of
  an earlier client's connections. Every start now removes the IPv4
  conntrack entries that name a pool address without a binding, and logs
  their number. Entries of bindings kept over a reload stay.
- A packet for a pool address without a binding is discarded quietly. The
  router's own sockets were told that the transmission had failed locally,
  and a TCP connection from the router to a client whose binding was gone
  (an SSH session, for example) then repeated its keep-alive probe twice a
  second without ever ending, which also inflated `dropped_no_binding`.

## 0.2.1

### Changed

- The data path looks up the interface once per packet instead of twice,
  and leaves packets that are neither IPv4 nor IPv6 before any lookup.
  Translation is unchanged; the egress program takes a few per cent less
  time per packet.

### Added

- Releases, from 0.2.0 on, come with binary files on the repository's
  releases page: the Arch Linux package and an archive for other x86-64
  distributions with glibc. They are built from the tag by a public
  workflow and signed with a GitHub artifact attestation
  (`gh attestation verify`).

## 0.2.0

### Upgrade notes

- **Restart, do not reload, a translator of version 0.1.0.** It does not
  handle SIGHUP, which ends it, and systemd does not start it again after
  that. Use `systemctl restart` for this upgrade; later ones can use
  `systemctl reload`. `xlat464 reload` refuses a translator that cannot
  reload, and the package's upgrade message names the right command.
- The NAT64 unit gained a runtime directory (`/run/xlat464`, root only)
  for the daemon's process record, and both units gained `ExecReload`.
  Installations that copied the units by hand should copy them again;
  without the directory the translator works, but `xlat464 reload` does
  not find it.
- A configured LAN interface that does not exist is now a warning at
  start, not an error: check the log after changing interface names.

### Changed

- A NAT64 no longer exits when a LAN interface is removed or re-created,
  as tunnel and PPP interfaces are. It translates on the interfaces that
  exist and takes the others up when they appear. Clients keep their pool
  addresses through this, also those of an interface that was away.
- The limits of 8 LAN interfaces and 16 `[[translation]]` sections are
  gone. The data path finds an interface, a prefix and a pool through maps
  instead of comparing one after another. Throughput is unchanged within
  the variation between benchmark runs, for one section as for sixteen.

### Added

- `xlat464 reload`, `systemctl reload` and SIGHUP start the daemon again
  in place, with the current configuration and, after an upgrade, the new
  version. The clients of a NAT64 keep their pool addresses and
  connections; translation pauses for a fraction of a second. The
  bindings pass to the new process in memory only. A configuration that
  is not valid is refused, and the translator continues as before.

## 0.1.0

The first release.

### Added

- **NAT64 for routers.** A stateful NAT64 (RFC 6052, RFC 7915) on TC/TCX:
  each IPv6 client is bound to one address of an IPv4 pool, and translated
  packets pass through the kernel's IPv4 stack, so that the firewall,
  connection tracking and masquerading apply to them. Up to eight LAN
  interfaces, Ethernet or layer 3 such as WireGuard, each with its own pool.
- **CLAT for hosts** (RFC 6877). IPv4 for the programs of an IPv6-only host,
  through the network's NAT64. The NAT64 prefix is configured or discovered
  from router advertisements (RFC 8781) or DNS64 (RFC 7050). The CLAT
  follows the host between networks and waits, without exiting, for
  whatever a network lacks.
- **Slow path in the daemon** for what needs whole datagrams: fragmented
  ICMP, fragmented or long UDP without checksum, and ICMP errors with
  RFC 4884 extensions.
- **`xlat464 status`**: counters, bindings, and what a CLAT waits for.
- **systemd units** for both roles, sandboxed, and an **Arch Linux package**
  definition that builds and tests without network access after its
  preparation step.

### Limitations

See the README: "Protocol constraints", and "Limitations" in the section on
the CLAT. The translator has not yet run on production hardware.
