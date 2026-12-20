---
name: benchmark
description: Benchmark the translator against plain IPv6 routing and NAT44 in the harness VM, profile it with perf, and update the README tables. Use after performance-relevant changes or when asked about throughput.
---

# Benchmarking and profiling

## Run

```sh
timeout 1800 harness/run.sh bench                      # all scenarios, 3 × 5 s (run in the background)
timeout 900 harness/run.sh bench -n 3 ours nat44     # selected scenarios
cat harness/out/bench-results.md                       # also bench-results.json
```

Arguments after `bench` go to `harness/guest/bench.sh`:
`[-t SECONDS] [-n REPEATS] [SCENARIO...]`.

- **Scenarios:** `ipv6-routing` (upper bound), `nat44` (forwarding with
  masquerade: the realistic target), `ours`, `ours-full` (8 LAN interfaces
  and 16 translations, the measured one last: the cost of the longest
  configuration lookups), `clat` (464XLAT: a CLAT on the
  client in front of the NAT64). `baseline` with `-b BINARY` measures another
  build; name scenarios repeatedly to interleave them
  (`-b /work/harness/out/old baseline ours baseline ours`).
- **Metrics:** TCP upload and download with GSO; 4 streams; TCP without
  offloads; UDP 64-byte and 1400-byte packet rates; flood-ping RTT.
- **Noise:** results vary by a few per cent between runs, and the VM uses veth
  pairs. Compare against a baseline run made in the same session before
  claiming a regression or an improvement.

## Profile

Write `harness/out/prof.sh` and run it with `harness/run.sh run bash
/work/harness/out/prof.sh` (follow the `vm-debug` pitfalls: no piping of
`translator_up`, no bare `wait`):

```bash
#!/bin/bash
cd /work/harness/guest; source ./topology.sh
topology_up; write_config; translator_up ours >/tmp/daemon.log 2>&1
s iperf3 -s -D -B $SERVER4 >/dev/null; sleep 0.5
c iperf3 -c $SERVER6 -t 8 -A 2,4 -R >/tmp/iperf.log 2>&1 &   # -R: download
IPERF=$!
sleep 2
perf record -q -a -o /tmp/perf.data -- sleep 3 >/dev/null 2>&1
wait $IPERF; tail -3 /tmp/iperf.log
perf report -i /tmp/perf.data --sort sym --stdio 2>/dev/null | grep -E '^ +[0-9]' | head -30
perf report -i /tmp/perf.data --sort sym --stdio 2>/dev/null \
  | grep -iE 'bpf|fib|expand|change_proto|redirect|csum|gso' | head -25
```

The profile covers the whole system: client, router and server share the
VM. Attribute costs through the translator-specific symbols (`bpf_prog_*`,
`bpf_*` helpers, `fib*`, `pskb_expand_head`) rather than through the top of
the list.

For orientation: the translation programs take about 4 % of CPU time and FIB
lookups about 1.5 % during a TCP download.

## Report

- Update the benchmark table in `README.md` (section "Testing") with the new
  medians, the kernel version and the parameters.
- Keep the remarks on interpretation honest; in particular, veth results do
  not predict NIC results.
- Commit the README change together with the change that caused it.
