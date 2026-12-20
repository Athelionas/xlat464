#!/bin/bash
# PID 1 of the test VM: prepares the system, runs the requested mode and
# powers off. The exit status is written to harness/out/status.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /dev/pts && mount -t devpts devpts /dev/pts
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/fd/0 /dev/stdin
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t bpf bpf /sys/fs/bpf
# `ip netns exec` remounts /sys; pins live on a bpffs below /run instead.
mkdir -p /run/bpffs && mount -t bpf bpf /run/bpffs
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
# The slow path needs /dev/net/tun; systemd would load tun on demand.
modprobe tun
ip link set lo up

mode=$(sed -n 's/.*harness\.mode=\([a-z0-9]*\).*/\1/p' /proc/cmdline)
mapfile -t args </work/harness/out/args
cd /work
case $mode in
    e2e) harness/guest/e2e.sh "${args[@]}" ;;
    bench) harness/guest/bench.sh "${args[@]}" ;;
    shell) setsid -c bash -l </dev/ttyS0 >/dev/ttyS0 2>&1 ;;
    run) "${args[@]}" ;;
esac
echo $? >/work/harness/out/status
sync
echo o >/proc/sysrq-trigger
# PID 1 must not exit while the power-off completes.
while :; do :; done
