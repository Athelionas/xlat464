---
name: vm-debug
description: Investigate a failing end-to-end test or unexplained packet loss by running an ad-hoc script in the harness VM (packet captures, counters, kernel statistics, verifier output). Use when `harness/run.sh e2e` fails or behaviour inside the VM needs to be observed.
---

# Debugging inside the test VM

`harness/run.sh run bash /work/harness/out/<script>.sh` boots the VM and runs a
script with the repository at `/work`. `harness/out/` is git-ignored, so keep
ad-hoc scripts there.

## First look

```sh
timeout 900 harness/run.sh e2e ours -k <test> 2>&1 | grep -E '^  [a-z]|^    \|' | grep -v INFO
```

The indented `|` lines are the failing test's log: setup, daemon output and
probe output.

## Script template

```bash
#!/bin/bash
cd /work/harness/guest; source ./topology.sh
# Optional: reuse a test's setup hook
# source <(sed -n '/^setup_wireguard_lan/,/^}/p' e2e.sh)
topology_up; write_config
translator_up ours >/tmp/daemon.log 2>&1      # never pipe this (see below)
r timeout 4 tcpdump -lni lan0 2>/dev/null | sed 's/^/lan: /' &
CAPTURES=$!
r timeout 4 tcpdump -lni wan0 2>/dev/null | sed 's/^/wan: /' &
CAPTURES="$CAPTURES $!"     # not `jobs -p`: that includes the daemon
sleep 1
c ping -6 -c 1 -s 3000 -W 2 $SERVER6 | grep transmitted
wait $CAPTURES
r $XLAT464 status --config $CONFIG | grep -v ' 0  '     # non-zero counters
r nstat -az | grep -iE 'reasm|frag|discard|err' | grep -v ' 0 '
translator_down ours >>/tmp/daemon.log 2>&1
grep -iE 'error|slow|verif' /tmp/daemon.log | tail -30
```

Run it with a timeout and capture the output to a file:

```sh
timeout 300 harness/run.sh run bash /work/harness/out/dbg.sh \
  > /path/to/scratch/dbg.log 2>&1
grep -v 'SeaBIOS\|Booting\|TDX\|sysrq\|reboot' /path/to/scratch/dbg.log
```

## Pitfalls that hang the VM

When these happen, the run prints nothing until the timeout:

- **Piping `translator_up`** (`translator_up ours | tail`): the daemon runs in
  the background, inherits the pipe, and `tail` never ends. Redirect to a file.
- **A bare `wait`** also waits for the translator daemon. Use `wait $PID` or
  `wait $CAPTURES`.
- **`tcpdump -c N`** waits forever if fewer packets arrive. Use
  `timeout N tcpdump`.

After a timeout, check that no VM is left running:
`ps -eo pid,args | grep '[q]emu-system'`. Stop only VMs you started.

## Useful observations

- **Namespace helpers:** `c` = client, `r` = router, `s` = server. Variables
  are listed in `topology.sh` (`SERVER6`, `SERVER4`, `CLIENT6`, `PREFIX`,
  `POOL`, …).
- **Captures:** a capture on `lan0` in the router also shows packets the slow
  path injected into lan0 ingress. These never reach the wire. Capture on
  `xlat464-slow` to see what the daemon wrote.
- **Counters:** `punted_to_slow_path`, `dropped_*` and `rejected_*` in
  `status` tell where packets went. `nstat` shows kernel fragmentation and
  reassembly results; for example, `IpFragFails` means the IPv4 stack gave up
  fragmenting.
- **Drop reasons:** tracefs is at `/sys/kernel/tracing` (not under debugfs).
  `echo 1 > /sys/kernel/tracing/events/skb/kfree_skb/enable`, then read
  `/sys/kernel/tracing/trace`.
- **Profiling:** `perf` is in the image. See the `benchmark` skill.
- **Loaded programs:** `r bpftool prog show`, or `bpftool net` to see the TCX
  attachments.

Delete ad-hoc scripts from `harness/out/` once the problem is fixed, and turn
the reproducer into a test in `e2e.sh` where possible.
