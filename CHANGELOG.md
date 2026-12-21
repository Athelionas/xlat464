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

### Added

- `systemctl reload` (SIGHUP) starts the daemon again in place, with the
  current configuration and, after an upgrade, the new version. The clients
  of a NAT64 keep their pool addresses and connections. The units gained
  `ExecReload`.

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
