---
name: datapath-change
description: Checklist for changing the eBPF data path (xlat464-ebpf) or the maps, globals and counters it shares with the daemon. Use before editing anything under xlat464-ebpf/ or xlat464-common/src/maps.rs, and to verify such a change (verifier, stack depth, BTF, end-to-end tests).
---

# Changing the eBPF data path

Read the "eBPF constraints" section of `CLAUDE.md` first: the verifier or
the kernel enforces every rule there.

## While writing

1. **Shared definitions.** Map names, globals, value types, `PuntHeader` and
   counters belong in `xlat464-common/src/maps.rs`. If the daemon reads or
   writes a value type, add an `aya::Pod` impl under the `user` feature.
2. **New map:** declare it in `xlat464-ebpf/src/maps.rs`. If its size depends on
   the configuration, override it in `xlat464/src/datapath.rs::load`
   (`map_max_entries`), then take or initialise it there.
3. **New load-time setting:** add a `#[unsafe(no_mangle)] static` in
   `xlat464-ebpf/src/config.rs`, read it through `setting()`, and set it with
   `override_global` in `datapath.rs::load`.
4. **New program:** add a `#[classifier]` in `xlat464-ebpf/src/main.rs`, a name
   in `maps::program`, and an `attach(...)` in `Datapath::start`.
5. **State:** keep large state in a per-CPU scratch record, not on the
   stack: a `Slot` field of `Scratchpad` and a `ScratchRecord` impl with a
   new `SLOT` (raise `SCRATCH` max entries if needed).
6. **Functions:** mark heavy phases `#[inline(never)]`, with at most 5
   arguments including the `Result` return slot.
7. **Value types:** use `#[repr(C)]` with integers and byte arrays only. No
   enums with data, and no `bool` inside an `Option`.
8. **Offsets:** use `pkt.l3`, never 14; use `pkt.protocol()`, never the
   Ethernet header.
9. **Verdicts:** return only PASS, DROP or REDIRECT (see `outcome.rs`).

## Verifying

Run in this order and stop at the first failure:

```sh
cargo fmt --all
cargo build --release 2>&1 | grep -E '^(error|warning)' -A8
tools/bpf-stack-depth.py                 # exits 1 if a program exceeds 512 bytes
cargo test
cargo clippy -p xlat464 -p xlat464-common --all-targets
timeout 1200 harness/run.sh e2e ours     # all tests must pass
```

- **Build errors** from the eBPF crate appear as `cargo::warning=` lines of the
  `xlat464` build script. Read them there.
- **Verifier rejection** surfaces when the daemon starts in the VM:
  "verifying xlat464_…", followed by the verifier log. Find the failing
  instruction near the end of the log. Typical causes: an unbounded length
  passed to a helper (check `len > 0 && len <= MAX` immediately before the
  call), more than 5 arguments, or a packet pointer used without a bounds
  check.
- **BTF rejection** ("Invalid member bits_offset" or similar) means a new type
  in a map or scratch record has an enum or niche layout.

For a single area, run only the relevant tests, e.g.
`harness/run.sh e2e ours -k fragmented`. Run the full suite before
committing.

## Tests

- Add an end-to-end test to `harness/guest/e2e.sh` for any new behaviour.
- `test_<name>` runs in a fresh topology. An optional `setup_<name>` runs
  before the translator starts; it may change `INTERFACE`, `ALLOWED_SOURCES`,
  `EXTRA_SETTINGS`, `EARLIER_TRANSLATIONS` or `EXTRA_CONFIG`.
- Use documentation addresses only (see `topology.sh`).
- Host-testable logic belongs in `xlat464-common` or the daemon, with unit
  tests.

## Finishing

- Update `README.md` (behaviour, limitations, counters) if anything visible
  changed.
- Commit with a descriptive message.
