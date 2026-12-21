#!/bin/bash
# Tests the units of the Arch package as systemd runs them, sandbox
# included: the end-to-end suite starts the daemon directly, so nothing else
# notices a restriction of the units that the daemon cannot live with.
# Installs the package built in packaging/arch, runs the NAT64 unit in the
# router's network namespace and the CLAT unit in the client's, and sends
# traffic through both, the slow path and discovery included.
#
#     (cd packaging/arch && makepkg -d -f) && harness/run.sh units
set -uo pipefail
cd /work/harness/guest
source ./topology.sh
PROBE="python3 $PWD/probe.py"
failures=0
check() { if "$@" >/dev/null 2>&1; then echo "  ok    $*"; else echo "  FAIL  $*"; failures=$((failures + 1)); fi; }
# Repeats a command until it succeeds, for 10 seconds.
eventually() {
    local _
    for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
    return 1
}
journal() { journalctl -u "$1" --no-pager -o cat | sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' | tail -25; }

[[ $(cat /proc/1/comm) == systemd ]] || { echo "systemd is not PID 1: use harness/run.sh units" >&2; exit 2; }
package=$(ls -t /work/packaging/arch/xlat464-[0-9]*.pkg.tar.zst 2>/dev/null | head -1)
[[ -n $package ]] || { echo "no package in packaging/arch: build it first" >&2; exit 2; }
echo "== $package"
pacman -U --noconfirm "$package" >/tmp/package-install.log 2>&1 || { cat /tmp/package-install.log; exit 1; }

# A unit in the network namespace of one of the topology's hosts.
in_namespace() {
    mkdir -p "/etc/systemd/system/$1.service.d"
    printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$2" >"/etc/systemd/system/$1.service.d/namespace.conf"
}

topology_up
in_namespace xlat464-nat64 router
in_namespace xlat464-clat client
systemctl daemon-reload

echo "== xlat464-nat64.service"
CONFIG=/etc/xlat464/nat64.toml
write_config
# The default pin directory: the unit leaves only /sys/fs/bpf writable.
sed -i '/^pin_dir/d' $CONFIG
check systemctl start xlat464-nat64
if eventually sh -c "ip -n router route show $POOL | grep -q ."; then
    check c ping -6 -c 3 -i 0.2 -W 2 $SERVER6
    # Fragments: the slow path, through the TAP device.
    check c ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6
    s $PROBE tcp-server --bind $SERVER4 &
    sleep 0.3
    check c $PROBE tcp-transfer $SERVER6 --size $((8 << 20))
    check sh -c "xlat464 status | grep -q 'translated_6to4 *[1-9]'"
    check sh -c "xlat464 status | grep -q 'punted_to_slow_path *[1-9]'"
    # A reload executes the program again inside the sandbox, and hands it
    # the bindings.
    bindings() { xlat464 status | awk '$1 ~ /^10\./ {print $1, $2}' | sort; }
    before=$(bindings)
    process=$(systemctl show -P MainPID xlat464-nat64)
    check test -n "$before"
    check systemctl reload xlat464-nat64
    check eventually sh -c "journalctl -u xlat464-nat64 -o cat | grep -q 'kept 1 of 1 binding'"
    check eventually c ping -6 -c 1 -W 1 $SERVER6
    # The command finds the unit's daemon through its runtime directory.
    # It checks the kernel settings where the unit runs.
    check r xlat464 reload
    check eventually sh -c "test \$(journalctl -u xlat464-nat64 -o cat | grep -c 'kept 1 of 1 binding') -eq 2"
    check eventually c ping -6 -c 1 -W 1 $SERVER6
    check test "$(bindings)" = "$before"
    check test "$(systemctl show -P MainPID xlat464-nat64)" = "$process"
else
    echo "  FAIL  the unit installs the pool route"
    failures=$((failures + 1))
    journal xlat464-nat64
fi
check test "$(systemctl show -P NRestarts xlat464-nat64)" = 0

echo "== xlat464-clat.service"
cat >/etc/xlat464/clat.toml <<TOML
tap_name = "clat"
pin_dir = "/sys/fs/bpf/xlat464-clat"
[clat]
interface = "eth0"
dns64 = false
TOML
c ip -4 addr flush dev eth0
check systemctl start xlat464-clat
check sh -c "xlat464 status --config /etc/xlat464/clat.toml | grep -q '^CLAT: waiting for a NAT64 prefix'"
# The prefix comes from a router advertisement: the raw ICMPv6 socket.
r $PROBE router-advertisement --interface lan0 --pref64 $PREFIX/$PREFIX_LEN &
advertiser=$!
if eventually sh -c "ip -n client route show default | grep -q 'src 192.0.0.1'"; then
    check c ping -4 -c 3 -i 0.2 -W 2 $SERVER4
    check c ping -4 -c 2 -i 0.2 -W 2 -s 3000 $SERVER4
    check c $PROBE tcp-transfer $SERVER4 --size $((8 << 20))
    check sh -c "xlat464 status --config /etc/xlat464/clat.toml | grep -q '^CLAT: translating'"
else
    echo "  FAIL  the unit installs the CLAT's default route"
    failures=$((failures + 1))
    journal xlat464-clat
fi
kill $advertiser
check test "$(systemctl show -P NRestarts xlat464-clat)" = 0

echo "== stopping"
check systemctl stop xlat464-clat
check sh -c "! ip -n client -4 addr show | grep -q 192.0.0.1"
check test ! -e /sys/fs/bpf/xlat464-clat
check systemctl stop xlat464-nat64
check sh -c "! ip -n router route show $POOL | grep -q ."
check test ! -e /sys/fs/bpf/xlat464
for unit in xlat464-nat64 xlat464-clat; do
    # Neither a failure nor a denied system call (SIGSYS).
    check test "$(systemctl show -P Result $unit)" = success
done
[[ $failures -eq 0 ]] || { journal xlat464-nat64; journal xlat464-clat; }

echo "== $failures failure(s)"
[[ $failures -eq 0 ]]
