# CLAUDE.md

`xlat464`: both translators of 464XLAT in Rust, a stateful NAT64 (RFC 6052,
RFC 7915) for routers and a CLAT (RFC 6877) for hosts: an aya eBPF data path
on TC/TCX plus a control-plane daemon. "NAT64" names the router's role only.
`README.md` documents the behaviour for operators; this file covers what is
needed to change the code safely.

## Layout

| Path | Contents |
|---|---|
| `xlat464-common/` | `no_std` code shared by both sides: wire headers, checksums, RFC 6052 addressing, ICMP mapping tables, map names and value layouts (`maps.rs`), counters. Host-testable. |
| `xlat464-ebpf/` | The eBPF programs `xlat464_ingress` (6→4), `xlat464_egress` (4→6), `xlat464_inject` (slow-path delivery from the TAP device). |
| `xlat464/` | The daemon: config, loader (`datapath.rs`), routes and interfaces (`network.rs`), binding expiry, removal of stale conntrack entries (`conntrack.rs`), `status`, the userspace slow path (`slow_path/`). |
| `harness/` | Rootless podman + KVM test and benchmark harness. |
| `tools/bpf-stack-depth.py` | Static stack-depth check of the eBPF object. |
| `tools/ci.sh`, `tools/coverage.sh` | The checks of `.github/workflows/ci.yml` (fresh container; the workflow adds the e2e suite on the runner), and line coverage of the unit tests and of the daemon in the VM. |
| `dist/` | systemd unit and example configurations, NAT64 and CLAT (parsed by unit tests). |
| `packaging/` | Arch Linux package: `arch/PKGBUILD` builds the checked-out commit and rewrites the units' paths to `/usr`; `aur.sh` derives the definition of a published release from it; `binaries.sh` builds a release's downloadable files, without the build machine's details; `ci.sh` does so in a fresh container, for `.github/workflows/release.yml`, which signs and publishes them when a tag is pushed. |

## Commands

```sh
cargo build --release           # builds the eBPF object too (aya-build, bpf-linker)
cargo test                      # host-side unit tests (common + daemon)
cargo clippy -p xlat464 -p xlat464-common --all-targets
cargo fmt --all                 # rustfmt.toml: max_width 120
tools/bpf-stack-depth.py        # every program must stay ≤ 512 bytes
harness/run.sh e2e [ours] [-k PATTERN]   # end-to-end in a VM; ours must pass all
harness/run.sh bench            # benchmark against plain routing and NAT44
harness/run.sh run CMD...       # run an ad-hoc command or script in the VM
(cd packaging/arch && makepkg -d -f)   # the package, from the last commit (commit first)
harness/run.sh run /work/harness/guest/package.sh   # install and test that package in the VM
harness/run.sh units            # run that package's units under systemd, sandbox included
tools/coverage.sh [--e2e]       # line coverage: unit tests, with --e2e also the daemon in the VM
podman run --rm -v "$PWD":/work:O docker.io/library/archlinux:base-devel /work/tools/ci.sh   # what CI checks
```

- The toolchain is pinned to 1.100 (`rust-toolchain.toml`); aya requires at
  least 1.98. It also builds the eBPF object: `xlat464/build.rs` sets
  `RUSTC_BOOTSTRAP=1` for the nested build only. Without rustup (a
  distribution's build environment) the compiler in PATH builds both; `packaging/aur.sh` plus a clean container tests that.
  A different compiler changes the eBPF code: rerun the stack check and e2e.
- The eBPF object the daemon embeds is
  `target/release/build/xlat464-*/out/xlat464` (newer cargo:
  `build/xlat464/*/out/xlat464`; `tools/bpf-stack-depth.py` finds it). **Do not measure or inspect
  `target/bpfel-unknown-none/release/xlat464`:** if it exists, it comes from a
  manual build, not from what the daemon loads.
- `harness/run.sh` builds the image on first use and caches it; use
  `--rebuild` after changing `harness/Containerfile`. A failed package
  download during the image build is usually a transient mirror error, so
  retry.
- A package build must never install or update a toolchain: the `PKGBUILD`
  calls rustup not at all, and its build and check steps run offline. Paths
  of the build host are kept out of the binary by the `RUSTC_WRAPPER` in the
  `PKGBUILD`, the only hook that reaches aya-build's nested eBPF build.
- Never load the programs on the development host: use the VM.
- Unit tests need no privileges and no kernel state, and CI runs them as
  root in a container: code that reads `/proc` or a device takes the path
  as a parameter (`sysctl::check_in`), and the slow path is tested with
  `Tap::to` in place of the TAP device. What needs the kernel is tested in
  `harness/guest/e2e.sh`.

## eBPF constraints

- **Stack ≤ 512 bytes** across the whole call chain. Keep large state in the
  per-CPU `SCRATCH` records (typed via `ScratchRecord`, borrowed from the
  run's `maps::Scratchpad`, which has one `Slot` per record type). Split work into `#[inline(never)]` phases (classify, then
  translate, then forward). Run `tools/bpf-stack-depth.py` after every
  data-path change.
- **At most 5 arguments** per BPF-to-BPF call, *including* the hidden return
  slot of a `Result`. More arguments spill to a stack-argument area that the
  verifier rejects ("invalid read from stack arg"). Pass a struct instead (see
  `slow_path::punt`).
- **BTF must stay valid.** Rust data enums and `Option` of a type with a niche
  (`bool`) in map values or scratch records produce BTF unions the kernel
  rejects ("Invalid member bits_offset"). Use plain `#[repr(C)]` structs; flags
  are `u8`/`u32` (see `Fragment::more`).
- **TCX verdicts** are only PASS (`TC_ACT_OK`), DROP (`TC_ACT_SHOT`) and
  REDIRECT. Any other code, such as `TC_ACT_STOLEN`, means "next", and in the
  end pass, so the packet continues unchanged. On egress a DROP reports an
  error to the sender, and the IPv4 stack then abandons the remaining
  fragments of a datagram; use `outcome::consumed_on_egress()` for packets
  that must disappear quietly.
- **Configuration** reaches the programs in two ways. The role is a
  `.rodata` global (`CLAT`), read through `config::setting`
  (`read_volatile`) so the compiler does not fold the default; the verifier
  prunes the other role's branches. Domains and LAN interfaces are in maps
  (`DOMAINS`, `PREFIXES`, `POOLS`, `INTERFACES`, and the array of queues
  `FREE_SLOTS`) that the loader sizes, and fills before it attaches
  anything: their number is not limited, and no lookup may become a loop
  over them. The loader keeps those maps in the `Ebpf` object
  (`datapath::map_of`): programs are loaded at attach time and refer to
  maps by file descriptor, so a map taken out and dropped before that
  fails the load.
- **A map value pointer does not survive** a return from a non-inlined
  function (the verifier sees a scalar) nor a round trip through a map.
  The packet records therefore hold a copy of their `Domain`.
- **Never assume an Ethernet header:** use `pkt.l3` for the network-header
  offset and `pkt.protocol()` (`skb->protocol`) for the EtherType. The link
  header length is per interface (`config::link_header_len_of(ifindex)`, 0 on
  WireGuard or PPP), so `pkt.l3` is a run-time value; keep it to the two
  values 0 and 14, or the verifier follows one path per interface.
- **Redirects between link types:** the kernel strips an Ethernet header when
  redirecting to a layer-3 device (the TAP device's frames to WireGuard), but
  drops a packet without one redirected to an Ethernet device. The egress
  program therefore never redirects to another interface.
- **Ingress never modifies a packet before it decides to translate:** a
  `Failure::Reject` hands the untouched packet to the IPv6 stack, which answers
  with an ICMPv6 error.
- Map names, global names, value layouts and counters live **only** in
  `xlat464-common/src/maps.rs`. Change both sides together. Add counters through
  the `counters!` macro, which `status` picks up automatically.

## Design invariants

- Translated IPv4 must traverse the kernel's IPv4 stack (conntrack, NAT,
  firewall) in both directions. That is why ingress returns PASS and why the
  slow path injects IPv4 *into LAN ingress*. Do not shortcut it.
- A domain is a prefix on one LAN interface with its own pool, and the pool
  is routed to that interface: the kernel's IPv4 view (routing, MTU,
  reverse-path filter, firewall interfaces) must stay true. Ingress selects
  the domain by `(ifindex, prefix)`, egress by pool and only on the pool's
  interface. `forward::to_client` delivers through that interface or drops.
  Slow-path packets return to the interface they were punted on
  (`PuntHeader::ifindex`, carried back in the frame's source MAC,
  `maps::inject_source_mac`). Do not share a pool between interfaces.
- The daemon's routes and neighbour entries are foreign configuration to a
  network manager. systemd-networkd removes them when it configures the
  interface, so the daemon restores them (`network::Removals`,
  `Routing::restore`), and they must stay removable: a locked route metric
  (`mtu lock`) makes networkd fail and leave the LAN interface unconfigured.
  The harness has no network manager except in the `network_manager` test;
  extend it when changing what the daemon installs.
- Allowed sources are per interface (`maps::SourceKey`: interface index,
  then address). The daemon owns the map: configured prefixes on every
  interface, and with `"on-link"` the prefixes of each interface's global
  addresses, followed through `network::Changes` and the maintenance tick.
  Never log the prefixes (a delegated prefix identifies the subscriber).
- One pool address per client and domain. Slots are numbered globally across
  domains (`slot_base`), each domain has its own free queue, and `FORWARD` is
  keyed by `ClientKey {ipv6, domain}`.
- The mapping timeout must be at least every conntrack timeout (checked at
  start-up). Otherwise a reused pool address leaks replies to another client.
  Bindings that are discarded instead of expiring (stop, crash, a client
  a reload no longer allows) leave conntrack entries behind: every start of the
  data path removes those of pool addresses without a binding, before the
  pools are routed (`conntrack::forget_unbound`). Anything new that frees a
  binding early must do the same for its address.
- The slow path handles only what needs whole datagrams: fragmented ICMP, UDP
  without checksum that is fragmented or longer than `SUM_MAX_LEN`, and ICMP
  errors with a movable RFC 4884 extension (the data path resolves the quoted
  addresses into `PuntHeader::quoted_*`). Fragmented checksum-less UDP is
  tracked per datagram in `PUNTED_DATAGRAMS` (`FAST`/`SLOW`/`HELD`), because a
  later fragment can arrive before the first. It verifies original checksums before
  recomputing, and its memory and time are bounded (`slow_path/reassembly.rs`).

- CLAT mode (`[clat]`, `ClatSettings`, `config::is_clat()`): the same
  programs on a host's uplink, egress translating the host's IPv4 from
  192.0.0.1 and ingress the replies to the CLAT address. The two roles differ
  only in `xlat464-ebpf/src/addresses.rs` (which address a packet gets), in the
  pre-filters of `to_ipv4`/`to_ipv6`, and in `forward::to_client`: a host
  does not forward, so `bpf_fib_lookup` refuses, and enabling forwarding
  would change its handling of router advertisements. Never require it.
  Domain 0 holds the NAT64 prefix and the uplink; there are no pools. New
  address logic goes through `addresses`, not `mapping` directly. Never log
  the CLAT address.
- A NAT64 never exits because an interface comes or goes.
  `main::run_nat64` loops: translate with the configuration restricted to
  the LAN interfaces that exist (`Config::restricted_to`), and start the
  data path again when `maintain` reports `Ended::InterfacesChanged`. The
  dynamic bindings are carried over every such restart (`datapath::Kept`:
  snapshot after the programs are detached, restored by pool address, so
  slot numbering may differ), and those of absent interfaces are parked.
- A reload (SIGHUP, `handover.rs`) is an orderly stop followed by executing
  the program file again, with the bindings in an inherited memory file.
  Bindings never go to a file system, and nothing stays pinned in between.
  The configuration is validated before anything is torn down. Whatever a
  new binary reads from the handover is untrusted: validate it, and change
  `VERSION` with the record layout.
- A CLAT never exits because of the network. `main::run_clat` loops: wait
  for the uplink to exist (`network::Uplink`), to be up, and for a NAT64
  prefix (configured, or discovered by `xlat464/src/discovery.rs`: PREF64 from
  a raw ICMPv6 socket, DNS64 as the fallback); then `translate` with a copy
  of the configuration that has the prefix, and return to waiting when it
  ends (`Ended`). A new condition of the network belongs there as an
  `Ended` variant, not as an error. A link that comes back does not end
  translation (`Discovery::reconfirm`). `status` reads what the CLAT waits
  for from `status::state_file`, because nothing is pinned while it waits.
  192.0.0.1 is on the uplink, not on the TAP device: masquerading takes the
  outgoing interface's address. The data path cannot tell whether a route
  to the NAT64 exists (see `forward::to_client`); the daemon checks it
  (`ClatAddresses::has_route`). CLAT interface identifiers are per
  on-link prefix (`ClatIdentifiers`): never one for all networks. Everything
  received there is untrusted input: validate it, bound what is kept, and
  never log a discovered prefix (only its source and length).

## Project rules

- Formal, professional tone in documentation and messages.
- Examples, tests and the harness use documentation addresses only:
  `2001:db8::/32`, `192.0.2.0/24`, `198.51.100.0/24`, and the pool
  `10.64.0.0/24`. Never use real addresses, names or identifiers.
- Bindings are personal data (GDPR). Never log client addresses or packet
  contents. Pins are root-only and removed on exit. Keep data minimisation in
  any new feature.
- Any new crate, external service or download is a third-party component
  that users in regulated environments must review. Say so, and add it to the
  README section "Third-party components".
- A change an operator can notice gets an entry in `CHANGELOG.md` under
  "Unreleased". Releases follow the `release` skill: a pushed tag is
  permanent.
- Commit after each significant milestone, so that every commit is a clean
  revert point. Run `cargo fmt --all`, tests, clippy, the stack check and the e2e
  suite before committing data-path changes.
