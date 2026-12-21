# Changelog

The notes of every release, newest first. Versions below 1.0 raise the minor
number for anything an operator can notice, and the patch number for fixes.
Changes that are not released yet are collected under "Unreleased".

## Unreleased

### Changed

- A NAT64 no longer exits when a LAN interface is removed or re-created.
  It translates on the interfaces that exist and takes the others up when
  they appear; clients keep their pool addresses. A configured interface
  that does not exist is now a warning at start, not an error.

- The limits of 8 LAN interfaces and 16 `[[translation]]` sections are
  gone. The data path finds an interface, a prefix and a pool through maps
  instead of comparing one after another. Throughput is unchanged within
  the variation between benchmark runs, for one section as for sixteen.

### Added

- `xlat464 reload` and `systemctl reload` (SIGHUP) start the daemon again
  in place, with the current configuration and, after an upgrade, the new
  version. The clients of a NAT64 keep their pool addresses and
  connections. The units gained `ExecReload`, and the NAT64 unit a runtime
  directory (`/run/xlat464`) for the daemon's process record: installations
  that copied the unit by hand should copy it again. A translator of
  version 0.1.0 cannot reload and must be restarted once: SIGHUP ends it.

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
