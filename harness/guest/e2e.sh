#!/bin/bash
# End-to-end functional tests, run inside the test VM by harness/run.sh.
# Results: harness/out/e2e-results.md.
#
# Usage: e2e.sh [ours] [-k PATTERN]
set -uo pipefail
cd "$(dirname "$0")"
source ./topology.sh

PROBE="python3 $PWD/probe.py"
RESULTS=/work/harness/out/e2e-results.md
TRANSLATORS=()
FILTER=
while [[ $# -gt 0 ]]; do
    case $1 in
        -k) FILTER=$2; shift 2 ;;
        *) TRANSLATORS+=("$1"); shift ;;
    esac
done
[[ ${#TRANSLATORS[@]} -gt 0 ]] || TRANSLATORS=(ours)

# --- tests -----------------------------------------------------------------
# Each test_* function runs in a fresh topology with the translator up.

test_icmp_echo() {
    c ping -6 -c 3 -i 0.2 -W 2 $SERVER6
}

test_icmp_echo_fragmented() {
    # 3000-byte echo: fragmented by the client and by the server.
    c ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6
}

test_tcp_transfer() {
    s $PROBE tcp-server --bind $SERVER4 &
    sleep 0.3
    c $PROBE tcp-transfer $SERVER6 --size $((8 << 20))
}

test_tcp_gso_iperf() {
    # Offloaded (GSO) TCP in both directions.
    s iperf3 -s -B $SERVER4 >/dev/null &
    sleep 0.3
    c iperf3 -c $SERVER6 -t 1 >/dev/null && c iperf3 -c $SERVER6 -t 1 -R >/dev/null
}

test_udp() {
    s $PROBE udp-echo-server --bind $SERVER4 &
    sleep 0.3
    c $PROBE udp-echo $SERVER6 --sizes 1 100 1232
}

test_udp_fragmented() {
    s $PROBE udp-echo-server --bind $SERVER4 &
    sleep 0.3
    c $PROBE udp-echo $SERVER6 --sizes 4000 20000 65000
}

test_udp_zero_checksum() {
    s $PROBE udp-echo-server --bind $SERVER4 --no-checksum &
    sleep 0.3
    c $PROBE udp-echo $SERVER6 --sizes 1 100 1400
}

test_udp_zero_checksum_fragmented() {
    s $PROBE udp-echo-server --bind $SERVER4 --no-checksum &
    sleep 0.3
    c $PROBE udp-echo $SERVER6 --sizes 4000 30000
}

test_pmtud_ipv4_hop() {
    # A 1300-byte IPv4 hop must reach the client as Packet Too Big (+20).
    r ip link set wan0 mtu 1300
    c ping -6 -c 1 -W 2 -M do -s 1400 $SERVER6 >/dev/null 2>&1
    c ip -6 route get $SERVER6 | grep -q 'mtu 1320'
}

test_pmtud_towards_client() {
    # IPv4 senders must learn the pool route MTU (LAN MTU - 28).
    s $PROBE big-df-reply --bind $SERVER4 --expect-mtu 1472 &
    local server=$!
    sleep 0.3
    c $PROBE send-and-close $SERVER6 --port 6000
    wait $server
}

test_port_unreachable_to_ipv4() {
    s $PROBE port-unreachable --bind $SERVER4 &
    local server=$!
    sleep 0.3
    c $PROBE send-and-close $SERVER6
    wait $server
}

# Output of a command that is expected to fail.
output_of() {
    "$@" 2>&1 || true
}

test_hop_limit_exceeded() {
    output_of c ping -6 -c 1 -W 2 -t 1 $SERVER6 | grep -q 'Time exceeded: Hop limit'
}

test_rejected_destination() {
    output_of c ping -6 -c 1 -W 2 ${PREFIX}7f00:1 | grep -q 'Destination unreachable'
}

test_rejected_source() {
    ! c ping -6 -c 1 -W 2 -I $CLIENT6_DENIED $SERVER6 >/dev/null 2>&1
}

test_fragments_behind_extension_header_rejected() {
    # A Destination Options header in the fragmentable part cannot be
    # removed from the first fragment alone: both fragments are rejected.
    c $PROBE fragments-with-destination-options $SERVER6 || return 1
    sleep 0.3
    r "$XLAT464" status --config $CONFIG | awk '$1 == "rejected_unsupported" && $2 == 2 { found = 1 } END { exit !found }'
}

test_hairpin() {
    # The client reaches its own pool address through the prefix.
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null
    local pool_address
    pool_address=$(r "$XLAT464" status --config $CONFIG | awk '/2001:db8:1::10/ {print $1; exit}')
    [[ -n $pool_address ]] || return 1
    local hex
    hex=$(printf '%02x%02x:%02x%02x' ${pool_address//./ })
    c ping -6 -c 1 -W 2 ${PREFIX}$hex
}

test_status_and_shutdown() {
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null || return 1
    r "$XLAT464" status --config $CONFIG | grep -q "$CLIENT6" || return 1
    translator_down ours
    ! r ip route show $POOL | grep -q . && [[ ! -e /run/bpffs/xlat464 ]]
}

setup_two_domains() {
    EXTRA_CONFIG='
[[translation]]
prefix = "2001:db8:46::/96"
pool = "10.65.0.0/24"
allow_non_global = true'
}

test_two_domains() {
    # Each prefix maps the client into its own pool.
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null || return 1
    c ping -6 -c 1 -W 2 2001:db8:46::c000:202 >/dev/null || return 1
    local status
    status=$(r "$XLAT464" status --config $CONFIG)
    grep -q '^  10\.64\.0\.[0-9]* *2001:db8:1::10 ' <<<"$status" && grep -q '^  10\.65\.0\.[0-9]* *2001:db8:1::10 ' <<<"$status"
}

# The client's pool address, once it has one.
pool_address_of_client() {
    r "$XLAT464" status --config $CONFIG | awk '/2001:db8:1::10 / {print $1; exit}'
}

# Without NAT the router does not reassemble IPv4, so fragments reach the
# translator in the order the server sends them: here, last first.
setup_udp_fragments_out_of_order() {
    r nft flush ruleset
}

test_udp_fragments_out_of_order() {
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null || return 1
    local pool_address checksum ready=/tmp/udp-receive.ready
    pool_address=$(pool_address_of_client)
    [[ -n $pool_address ]] || return 1
    local ident=0x4240
    for checksum in "" --checksum; do
        ident=$((ident + 1))
        rm -f $ready
        c $PROBE udp-receive --source $SERVER6 --ready $ready &
        local receiver=$!
        while [[ ! -e $ready ]]; do sleep 0.05; done
        s $PROBE udp-reordered-fragments --bind $SERVER4 --dst $pool_address --ident $ident $checksum
        wait $receiver || { echo "failed ${checksum:-without checksum}"; return 1; }
    done
}

# Jumbo frames beyond what the data path checksums (9216 bytes).
setup_udp_zero_checksum_jumbo() {
    r ip link set lan0 mtu 16000
    c ip link set eth0 mtu 16000
    r ip link set wan0 mtu 16000
    s ip link set eth0 mtu 16000
}

test_udp_zero_checksum_jumbo() {
    s $PROBE udp-echo-server --bind $SERVER4 --no-checksum &
    sleep 0.3
    c $PROBE udp-echo $SERVER6 --sizes 12000 15000
}

test_icmp_error_extension_to_ipv6() {
    s $PROBE icmp-error-with-extension --bind $SERVER4 &
    sleep 0.3
    c $PROBE expect-icmp6-extension $SERVER6
}

test_icmp_error_extension_to_ipv4() {
    s $PROBE udp-reply-expect-icmp-extension --bind $SERVER4 &
    local server=$!
    sleep 0.3
    c $PROBE icmp6-error-with-extension $SERVER6 || return 1
    wait $server
}

# A layer-3 LAN: the client reaches the router through WireGuard.
setup_wireguard_lan() {
    local key
    for ns in client router; do
        key=$(wg genkey)
        echo "$key" >/tmp/wg-$ns.key
        echo "$key" | wg pubkey >/tmp/wg-$ns.pub
        ip -n $ns link add wg0 type wireguard
    done
    r wg set wg0 listen-port 51820 private-key /tmp/wg-router.key \
        peer "$(cat /tmp/wg-client.pub)" allowed-ips 2001:db8:77::/64
    c wg set wg0 private-key /tmp/wg-client.key \
        peer "$(cat /tmp/wg-router.pub)" endpoint "[$ROUTER_LAN6]:51820" allowed-ips ::/0
    r ip addr add 2001:db8:77::1/64 dev wg0
    c ip addr add 2001:db8:77::10/64 dev wg0
    r ip link set wg0 up
    c ip link set wg0 up
    c ip -6 route add $PREFIX/$PREFIX_LEN dev wg0
    INTERFACE=wg0
    ALLOWED_SOURCES='"2001:db8:77::/64"'
}

test_wireguard_lan() {
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || return 1
    # Fragmented: the slow path's injection into a layer-3 LAN.
    c ping -6 -c 2 -i 0.2 -s 3000 -W 2 $SERVER6 >/dev/null || return 1
    s $PROBE tcp-server --bind $SERVER4 &
    sleep 0.3
    c $PROBE tcp-transfer $SERVER6 --size $((4 << 20))
}

# A second client that reaches the router through WireGuard only, over its
# own link (2001:db8:3::/64). The router's wg0 is a layer-3 LAN.
wireguard_client2_up() {
    local ns key
    ip netns add client2
    NAMESPACES+=(client2)
    ip -n client2 link set lo up
    c2 sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    ip link add lan1 netns router type veth peer name eth0 netns client2
    r ip addr add 2001:db8:3::1/64 dev lan1 nodad
    c2 ip addr add 2001:db8:3::20/64 dev eth0 nodad
    r ip link set lan1 up
    c2 ip link set eth0 up
    for ns in client2 router; do
        key=$(wg genkey)
        echo "$key" >/tmp/wg-$ns.key
        echo "$key" | wg pubkey >/tmp/wg-$ns.pub
        ip -n $ns link add wg0 type wireguard
    done
    r wg set wg0 listen-port 51820 private-key /tmp/wg-router.key \
        peer "$(cat /tmp/wg-client2.pub)" allowed-ips ${WG_NET}/64
    c2 wg set wg0 private-key /tmp/wg-client2.key \
        peer "$(cat /tmp/wg-router.pub)" endpoint "[2001:db8:3::1]:51820" allowed-ips ::/0
    r ip addr add ${WG_NET}1/64 dev wg0
    c2 ip addr add $CLIENT2_6/64 dev wg0
    r ip link set wg0 up
    c2 ip link set wg0 up
    c2 ip -6 route add default dev wg0
}

# Repeats a command until it succeeds, for $1 seconds.
eventually() {
    local seconds=$1 _
    shift
    for _ in $(seq $((seconds * 10))); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    return 1
}

# Pool address and client of every binding.
bindings() { r "$XLAT464" status --config $CONFIG | awk '$1 ~ /^10\./ {print $1, $2}' | sort; }

router_wg0_up() {
    r ip link add wg0 type wireguard
    r wg set wg0 listen-port 51820 private-key /tmp/wg-router.key \
        peer "$(cat /tmp/wg-client2.pub)" allowed-ips ${WG_NET}/64
    r ip addr add ${WG_NET}1/64 dev wg0
    r ip link set wg0 up
}

# A LAN interface is removed and created again, as tunnel and PPP
# interfaces are: translation goes on for the other LAN, resumes on the new
# device, and every client keeps its pool address.
setup_lan_replaced() {
    wireguard_client2_up
    ALLOWED_SOURCES="\"$ALLOWED\", \"${WG_NET}/64\""
    EXTRA_CONFIG="
[[translation]]
interface = \"wg0\"
prefix = \"$PREFIX/$PREFIX_LEN\"
pool = \"$CLIENT2_POOL\"
allow_non_global = true"
}

test_lan_replaced() {
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "Ethernet client"; return 1; }
    c2 ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "WireGuard client"; return 1; }
    local before
    before=$(bindings)
    [[ $(wc -l <<<"$before") -eq 2 ]] || { echo "bindings: $before"; return 1; }

    r ip link del wg0
    eventually 10 c ping -6 -c 1 -W 1 $SERVER6 || { echo "Ethernet client, without the other LAN"; return 1; }
    kill -0 $TRANSLATOR_PID 2>/dev/null || { echo "the daemon stopped"; return 1; }
    r ip route show $CLIENT2_POOL | grep -q . && { echo "pool route of the removed interface"; return 1; }
    [[ $(bindings) == "$(grep ' 2001:db8:1::10$' <<<"$before")" ]] || { echo "Ethernet client's binding: $(bindings)"; return 1; }

    router_wg0_up
    eventually 15 c2 ping -6 -c 1 -W 1 $SERVER6 || { echo "WireGuard client, on the new interface"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "Ethernet client, afterwards"; return 1; }
    [[ $(bindings) == "$before" ]] || { echo "bindings changed: $(bindings), before: $before"; return 1; }
}

# The interface of a translation does not exist when the daemon starts:
# it translates on the other and takes the interface up when it appears.
setup_lan_appears_later() {
    setup_lan_replaced
    r ip link del wg0
}

test_lan_appears_later() {
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "Ethernet client"; return 1; }
    router_wg0_up
    eventually 15 c2 ping -6 -c 1 -W 1 $SERVER6 || { echo "WireGuard client"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "Ethernet client, afterwards"; return 1; }
}

# `xlat464 reload` and SIGHUP: the daemon starts again in place with the
# configuration as it is then, and the clients keep their pool addresses. A
# configuration it could not start with changes nothing.
test_reload() {
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || return 1
    local before
    before=$(bindings)
    [[ -n $before ]] || { echo "no binding"; return 1; }
    cp $CONFIG /tmp/before-reload.toml
    cat >>$CONFIG <<TOML
[[translation]]
prefix = "2001:db8:65::/96"
pool = "10.65.0.0/24"
allow_non_global = true
TOML
    r "$XLAT464" reload --config $CONFIG >/dev/null || { echo "the reload command"; return 1; }
    eventually 10 sh -c "ip -n router route show 10.65.0.0/24 | grep -q ." || { echo "the new translation is not there"; return 1; }
    kill -0 $TRANSLATOR_PID 2>/dev/null || { echo "another process"; return 1; }
    eventually 5 c ping -6 -c 1 -W 1 $SERVER6 || { echo "echo after the reload"; return 1; }
    [[ $(bindings) == "$before" ]] || { echo "bindings changed: $(bindings), before: $before"; return 1; }

    # Refused by the command, and by the daemon if signalled all the same.
    echo 'pool = "not a pool"' >>$CONFIG
    r "$XLAT464" reload --config $CONFIG >/dev/null 2>&1 && { echo "reload accepted an invalid configuration"; return 1; }
    kill -HUP $TRANSLATOR_PID
    sleep 1
    kill -0 $TRANSLATOR_PID 2>/dev/null || { echo "stopped at an invalid configuration"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "echo after the refused reload"; return 1; }
    # `status` reads the file too.
    cp /tmp/before-reload.toml $CONFIG
    [[ $(bindings) == "$before" ]] || { echo "bindings changed by a refused reload"; return 1; }
    # No translator of that name: nothing is signalled.
    sed 's/^pin_dir/tap_name = "xlat464-none"\npin_dir/' $CONFIG >/tmp/other.toml
    r "$XLAT464" reload --config /tmp/other.toml >/dev/null 2>&1 && { echo "reload found another instance"; return 1; }
    # The record goes with the daemon.
    translator_down ours
    ! ls /run/xlat464/*.state >/dev/null 2>&1 || { echo "the process record was left behind"; return 1; }
}

# Conntrack entries in the router's namespace.
conntrack_count() { r sysctl -n net.netfilter.nf_conntrack_count; }

# A stop discards the bindings, and the kernel keeps the conntrack entries
# of their pool addresses: the next start removes them, before another
# client gets the address. Entries of bindings that last, and those of
# other addresses, stay.
test_stale_conntrack_entries() {
    # One entry of the router's own, one of the client's pool address.
    r ping -c 1 -W 2 $SERVER4 >/dev/null || { echo "router to server"; return 1; }
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null || { echo "client to server"; return 1; }
    [[ $(conntrack_count) -eq 2 ]] || { echo "entries before: $(conntrack_count)"; return 1; }

    r "$XLAT464" reload --config $CONFIG >/dev/null || { echo "the reload command"; return 1; }
    eventually 10 c ping -6 -c 1 -W 1 -e 4242 $SERVER6 || { echo "echo after the reload"; return 1; }
    # The first echo's entry survived the reload with its binding.
    [[ $(conntrack_count) -eq 3 ]] || { echo "entries after the reload: $(conntrack_count)"; return 1; }

    translator_down ours
    [[ $(conntrack_count) -eq 3 ]] || { echo "entries after the stop: $(conntrack_count)"; return 1; }
    translator_up ours || { echo "the second start"; return 1; }
    [[ -z $(bindings) ]] || { echo "bindings after a stop: $(bindings)"; return 1; }
    [[ $(conntrack_count) -eq 1 ]] || { echo "entries after the start: $(conntrack_count)"; return 1; }
    c ping -6 -c 1 -W 2 $SERVER6 >/dev/null || { echo "client to server, afterwards"; return 1; }
}

# A packet for a pool address without a binding disappears like one for a
# host that is gone: a sender on the router sees no local error, which TCP
# would answer by repeating a keep-alive probe twice a second for ever.
test_unbound_pool_address_is_silent() {
    local unbound=${POOL%.*}.200 output
    output=$(output_of r ping -c 2 -i 0.2 -W 1 $unbound)
    grep -q '2 packets transmitted, 0 received' <<<"$output" || { echo "$output"; return 1; }
    grep -qi 'sendmsg\|buffer space\|errors' <<<"$output" && { echo "the sender saw an error: $output"; return 1; }
    r "$XLAT464" status --config $CONFIG | awk '$1 == "dropped_no_binding" && $2 == 2 { found = 1 } END { exit !found }'
}

# More interfaces and sections than a handful: 20 interfaces with two
# sections each before the client's own, which is the last one. Each
# section has its own queue of free addresses.
setup_many_sections() {
    local i
    for i in $(seq 10 29); do
        r ip link add idle$i type dummy
        r ip link set idle$i up
        EARLIER_TRANSLATIONS+="
[[translation]]
interface = \"idle$i\"
prefix = \"$PREFIX/$PREFIX_LEN\"
pool = \"10.1$i.0.0/24\"

[[translation]]
interface = \"idle$i\"
prefix = \"2001:db8:46::/96\"
pool = \"10.2$i.0.0/24\"
allow_non_global = true
"
    done
    EXTRA_CONFIG="
[[translation]]
prefix = \"2001:db8:46::/96\"
pool = \"10.65.0.0/24\"
allow_non_global = true"
}

test_many_sections() {
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "first prefix"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6 >/dev/null || { echo "first prefix, fragmented"; return 1; }
    local hex status
    hex=$(printf '%02x%02x:%02x%02x' ${SERVER4//./ })
    c ping -6 -c 2 -i 0.2 -W 2 2001:db8:46::$hex >/dev/null || { echo "second prefix"; return 1; }
    # An address of each of the client's two pools, none of the others'.
    status=$(bindings)
    [[ $(wc -l <<<"$status") -eq 2 ]] || { echo "bindings: $status"; return 1; }
    grep -q '^10\.64\.0\.' <<<"$status" && grep -q '^10\.65\.0\.' <<<"$status" || { echo "pools: $status"; return 1; }
    s $PROBE tcp-server --bind $SERVER4 &
    sleep 0.3
    c $PROBE tcp-transfer $SERVER6 --size $((4 << 20))
}

# Two LANs at once, each with its own pool for the same prefix: Ethernet and
# WireGuard, which has a smaller MTU. The slow path's TAP device has another
# name. The firewall is strict about interfaces in both directions.
setup_mixed_lans() {
    wireguard_client2_up
    ALLOWED_SOURCES="\"$ALLOWED\", \"${WG_NET}/64\""
    EXTRA_SETTINGS='tap_name = "xlat464-test"'
    EXTRA_CONFIG="
[[translation]]
interface = \"wg0\"
prefix = \"$PREFIX/$PREFIX_LEN\"
pool = \"$CLIENT2_POOL\"
allow_non_global = true

[[static_binding]]
ipv6 = \"$CLIENT2_6\"
ipv4 = \"$CLIENT2_POOL4\""
    # Strict reverse-path filtering holds: each pool is routed to its LAN.
    r sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
    # The firewall must see the packets of each pool arrive on, and leave
    # through, the pool's own interface. That includes what the slow path
    # injects (prerouting runs before defragmentation).
    r nft -f - <<NFT
table ip guard {
    chain prerouting {
        type filter hook prerouting priority -500;
        iifname != "wg0" ip saddr $CLIENT2_POOL counter drop
        iifname != "lan0" ip saddr $POOL counter drop
    }
    chain postrouting {
        type filter hook postrouting priority 500;
        oifname != "wg0" ip daddr $CLIENT2_POOL counter drop
        oifname != "lan0" ip daddr $POOL counter drop
    }
}
NFT
}

test_mixed_lans() {
    r ip link show xlat464-test >/dev/null || return 1
    # Each pool route carries the MTU of its own interface (minus 28).
    r ip route show $POOL | grep -q 'dev lan0 .*mtu 1472' || { echo "lan0 pool route"; return 1; }
    r ip route show $CLIENT2_POOL | grep -q 'dev wg0 .*mtu 1392' || { echo "wg0 pool route"; return 1; }
    # Both LANs, fast path and slow path (fragmented echo).
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "Ethernet client"; return 1; }
    c2 ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "WireGuard client"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6 >/dev/null || { echo "Ethernet client, fragmented"; return 1; }
    c2 ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6 >/dev/null || { echo "WireGuard client, fragmented"; return 1; }
    # Each client has an address of its own interface's pool.
    local pool_address hex
    pool_address=$(pool_address_of_client)
    [[ $pool_address == 10.64.0.* ]] || { echo "Ethernet client's pool address: $pool_address"; return 1; }
    # The first address of a pool is never assigned.
    [[ $pool_address != 10.64.0.0 ]] || { echo "the client got the pool's first address"; return 1; }
    # Across the LANs, through the pool addresses, in both directions.
    hex=$(printf '%02x%02x:%02x%02x' ${pool_address//./ })
    c2 ping -6 -c 2 -i 0.2 -W 2 ${PREFIX}$hex >/dev/null || { echo "WireGuard to Ethernet client"; return 1; }
    hex=$(printf '%02x%02x:%02x%02x' ${CLIENT2_POOL4//./ })
    c ping -6 -c 2 -i 0.2 -W 2 ${PREFIX}$hex >/dev/null || { echo "Ethernet to WireGuard client"; return 1; }
    c ping -6 -c 1 -W 2 -s 3000 ${PREFIX}$hex >/dev/null || { echo "Ethernet to WireGuard client, fragmented"; return 1; }
    # TCP and UDP of both clients.
    s $PROBE tcp-server --bind $SERVER4 &
    s $PROBE udp-echo-server --bind $SERVER4 --no-checksum &
    sleep 0.3
    c2 $PROBE tcp-transfer $SERVER6 --size $((4 << 20)) || { echo "WireGuard client, TCP"; return 1; }
    c2 $PROBE udp-echo $SERVER6 --sizes 100 1300 4000 || { echo "WireGuard client, UDP"; return 1; }
    c $PROBE tcp-transfer $SERVER6 --size $((4 << 20)) || { echo "Ethernet client, TCP"; return 1; }
    c $PROBE udp-echo $SERVER6 --sizes 100 1400 4000 || { echo "Ethernet client, UDP"; return 1; }
}

# --- coexistence with a network manager -------------------------------------

NETWORKD=/usr/lib/systemd/systemd-networkd
NETWORKD_LOG=/tmp/xlat464-e2e-networkd.log

# Runs systemd-networkd in the router namespace, managing lan0 with the
# addresses the topology gave it. Bounded by a timeout, because it outlives
# the shell that starts it.
networkd_up() {
    mkdir -p /run/systemd/network /run/systemd/netif/links /run/systemd/netif/leases /run/systemd/netif/lldp
    chown -R systemd-network:systemd-network /run/systemd/netif
    cat >/run/systemd/network/10-xlat464-e2e.network <<NET
[Match]
Name=lan0
[Network]
LinkLocalAddressing=ipv6
IPv6AcceptRA=no
Address=$ROUTER_LAN6/64
Address=2001:db8:1:ffff::1/64
Address=$ROUTER_LAN4/24
NET
    : >$NETWORKD_LOG
    # Without udev, networkd configures interfaces only where /sys is
    # read-only, as in a container. `ip netns exec` gives the command a mount
    # namespace of its own, so this does not affect anything else.
    ip netns exec router sh -c "mount -o remount,ro /sys; SYSTEMD_LOG_LEVEL=debug exec timeout 50 $NETWORKD" \
        >>$NETWORKD_LOG 2>&1 &
    local _
    for _ in $(seq 100); do
        grep -qE 'lan0: State changed: configuring -> configured|lan0: Failed' $NETWORKD_LOG && return 0
        sleep 0.1
    done
    echo "systemd-networkd did not configure lan0"
    return 1
}

networkd_down() {
    # The kernel truncates process names to 15 characters.
    pkill -x systemd-network
    local _
    for _ in $(seq 50); do pgrep -x systemd-network >/dev/null || break; sleep 0.1; done
    rm -f /run/systemd/network/10-xlat464-e2e.network
}

# Waits until the pool route is back.
pool_route_restored() {
    local _
    for _ in $(seq 30); do
        r ip route show $POOL | grep -q 'dev lan0' && return 0
        sleep 0.1
    done
    return 1
}

setup_network_manager() {
    [[ -x $NETWORKD ]] || { echo "systemd-networkd is not installed in the image"; return 1; }
    networkd_up
}

# systemd-networkd removes foreign routes when it configures an interface.
# It must be able to do so, and the translator must put its routes back.
test_network_manager() {
    local status=0
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "before the restart"; status=1; }
    # A locked MTU is what networkd cannot remove.
    r ip route show $POOL | grep -q 'mtu lock' && { echo "the pool route locks its MTU"; status=1; }

    networkd_down
    networkd_up || status=1
    if grep -E 'lan0: (Failed|Could not)' $NETWORKD_LOG; then
        echo "systemd-networkd failed to configure lan0"
        status=1
    fi
    grep -q "lan0: Removing foreign route.*dst: $POOL" $NETWORKD_LOG || echo "note: networkd kept the pool route"
    pool_route_restored || { echo "pool route after the restart"; status=1; }
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "after the restart"; status=1; }
    c ping -6 -c 2 -i 0.2 -W 2 -s 3000 $SERVER6 >/dev/null || { echo "after the restart, fragmented"; status=1; }
    networkd_down

    # The same, whoever removes them.
    r ip route del $POOL
    r ip -6 route del $PREFIX/$PREFIX_LEN
    r ip -6 neigh del $PREFIX dev lan0
    pool_route_restored || { echo "pool route after its removal"; status=1; }
    r ip -6 route show $PREFIX/$PREFIX_LEN | grep -q unreachable || { echo "prefix route after its removal"; status=1; }
    r ip -6 neigh show $PREFIX dev lan0 | grep -q PERMANENT || { echo "neighbour entry after its removal"; status=1; }
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "after the removal"; status=1; }
    return $status
}


# --- on-link prefixes as allowed sources ------------------------------------

setup_on_link_sources() {
    ALLOWED_SOURCES='"on-link"'
}

# With "on-link", the prefixes of the LAN interface's addresses are the
# allowed sources, and the translator follows them as they change.
test_on_link_sources() {
    rejected_sources() { r "$XLAT464" status --config $CONFIG | awk '$1 == "rejected_source" {print $2}'; }
    local before
    # lan0 has two prefixes; clients of both are translated for.
    c ping -6 -c 2 -i 0.2 -W 2 $SERVER6 >/dev/null || { echo "first on-link prefix"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 -I $CLIENT6_DENIED $SERVER6 >/dev/null || { echo "second on-link prefix"; return 1; }

    # A prefix that is not on-link is not.
    c ip addr add 2001:db8:5::10/64 dev eth0 nodad
    c ip addr add 2001:db8:5::11/64 dev eth0 nodad
    c ping -6 -c 1 -W 1 -I 2001:db8:5::10 $SERVER6 >/dev/null && { echo "translated for a foreign prefix"; return 1; }
    [[ $(rejected_sources) -ge 1 ]] || { echo "foreign prefix not counted as rejected"; return 1; }

    # It becomes on-link while the translator runs.
    r ip addr add 2001:db8:5::1/64 dev lan0 nodad
    sleep 1
    c ping -6 -c 2 -i 0.2 -W 2 -I 2001:db8:5::10 $SERVER6 >/dev/null || { echo "prefix added at run time"; return 1; }

    # And stops being on-link: no new client of it gets a binding.
    r ip addr del 2001:db8:5::1/64 dev lan0
    sleep 1
    before=$(rejected_sources)
    c ping -6 -c 1 -W 1 -I 2001:db8:5::11 $SERVER6 >/dev/null && { echo "translated for a removed prefix"; return 1; }
    [[ $(rejected_sources) -gt $before ]] || { echo "removed prefix not counted as rejected"; return 1; }
    # The routes survive the address changes.
    r ip route show $POOL | grep -q 'dev lan0' || { echo "pool route"; return 1; }
    c ping -6 -c 2 -i 0.2 -W 2 -I $CLIENT6 $SERVER6 >/dev/null || { echo "after the changes"; return 1; }
}


# --- CLAT: the client translates its own IPv4 (464XLAT) ----------------------

CLAT_CONFIG=/tmp/clat.toml
CLAT_LOG=/tmp/clat.log
CLAT_PID=

# Makes the client IPv6-only and starts a CLAT on it, towards the router's
# NAT64. The settings of the [clat] section after `interface` may be given;
# by default the NAT64 prefix.
clat_start() {
    local settings=${1-"prefix = \"$PREFIX/$PREFIX_LEN\""}
    h ip -4 addr flush dev eth0
    cat >$CLAT_CONFIG <<TOML
tap_name = "clat"
pin_dir = "/run/bpffs/clat"
[clat]
interface = "${CLAT_INTERFACE:-eth0}"
$settings
TOML
    ip netns exec "${CLAT_NS:-client}" "$XLAT464" run --config $CLAT_CONFIG >$CLAT_LOG 2>&1 &
    CLAT_PID=$!
}

clat_is_translating() { h ip route show default | grep -q 'src 192.0.0.1'; }

# Waits until the CLAT translates, for $1 seconds (default 10).
clat_wait() {
    local _
    for _ in $(seq $((${1:-10} * 10))); do
        clat_is_translating && return 0
        kill -0 $CLAT_PID 2>/dev/null || break
        sleep 0.1
    done
    return 1
}

# Waits until the CLAT no longer translates, for $1 seconds.
clat_wait_idle() {
    local _
    for _ in $(seq $(($1 * 10))); do
        clat_is_translating || return 0
        sleep 0.1
    done
    return 1
}

# Whether the CLAT address is gone within 2 seconds: the daemon removes it
# just after the route.
clat_address_gone() {
    local _
    for _ in $(seq 20); do
        [[ -z $(clat_address) ]] && return 0
        sleep 0.1
    done
    return 1
}

clat_up() {
    clat_start "$@"
    clat_wait && return 0
    echo "the CLAT failed to start"
    cat $CLAT_LOG
    return 1
}

clat_down() {
    [[ -n $CLAT_PID ]] || return 0
    kill $CLAT_PID 2>/dev/null
    local _
    for _ in $(seq 100); do kill -0 $CLAT_PID 2>/dev/null || break; sleep 0.1; done
    CLAT_PID=
}

clat_status() { h "$XLAT464" status --config $CLAT_CONFIG; }

clat_counter() { h "$XLAT464" status --config $CLAT_CONFIG | awk -v name="$1" '$1 == name {print $2}'; }

# The client's CLAT address: its only deprecated /128.
clat_address() { h ip -6 -o addr show dev ${CLAT_INTERFACE:-eth0} scope global 2>/dev/null | awk '$4 ~ /\/128$/ {sub(/\/128/, "", $4); print $4}'; }

test_clat() {
    clat_up || return 1
    local status=0 address
    address=$(clat_address)
    (
        # Chosen in the preferred on-link prefix, not in the deprecated one.
        [[ $address == 2001:db8:1:0:* ]] || { echo "CLAT address"; exit 1; }
        c ip route show default | grep -q 'via 192.0.0.2 dev eth0 .*src 192.0.0.1 metric 2048 .*mtu 1472' \
            || { echo "default route: $(c ip route show default)"; exit 1; }
        c ip route show default | grep -q 'mtu lock' && { echo "locked MTU"; exit 1; }

        clat_status | grep -q '^CLAT: translating' || { echo "status: $(clat_status | head -1)"; exit 1; }
        c ping -4 -c 3 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }
        # Fragmented both ways: the slow path, on a host.
        c ping -4 -c 2 -i 0.2 -W 2 -s 3000 $SERVER4 >/dev/null || { echo "fragmented echo"; exit 1; }

        s $PROBE tcp-server --bind $SERVER4 &
        s $PROBE udp-echo-server --bind $SERVER4 &
        s $PROBE udp-echo-server --bind $SERVER4 --port 8 --no-checksum &
        sleep 0.3
        c $PROBE tcp-transfer $SERVER4 --size $((8 << 20)) || { echo "TCP"; exit 1; }
        c $PROBE udp-echo $SERVER4 --sizes 1 100 1400 4000 20000 || { echo "UDP"; exit 1; }
        c $PROBE udp-echo $SERVER4 --port 8 --sizes 100 4000 || { echo "UDP without checksum"; exit 1; }

        # Errors of the IPv4 side. The CLAT is no hop: the NAT64 is the first.
        c $PROBE expect-refused $SERVER4 || { echo "port unreachable"; exit 1; }
        output_of c ping -4 -c 1 -W 2 -t 1 $SERVER4 | grep -q 'Time to live exceeded' || { echo "time exceeded"; exit 1; }
        c ping -4 -c 1 -W 2 -t 2 $SERVER4 >/dev/null || { echo "the CLAT counts as a hop"; exit 1; }
        r ip link set wan0 mtu 1300
        c ping -4 -c 1 -W 2 -M do -s 1400 $SERVER4 >/dev/null 2>&1
        c ip route get $SERVER4 | grep -q 'mtu 1300' || { echo "path MTU: $(c ip route get $SERVER4)"; exit 1; }
        r ip link set wan0 mtu 1500

        # The host's own IPv6 is untouched, and never uses the CLAT address.
        c ping -6 -c 1 -W 2 $SERVER6_NATIVE >/dev/null || { echo "native IPv6"; exit 1; }
        c ip -6 route get $SERVER6_NATIVE | grep -q "src $CLIENT6 " || { echo "IPv6 source address"; exit 1; }
        # Unroutable destinations stay on the host.
        c ping -4 -c 1 -W 1 127.0.0.1 >/dev/null || { echo "loopback"; exit 1; }
        # Neighbour discovery for the CLAT address is the host's, not a drop.
        [[ $(clat_counter dropped_untranslatable_icmp) == 0 ]] || { echo "neighbour discovery counted as dropped"; exit 1; }
        [[ $(clat_counter rejected_source) == 0 && $(clat_counter dropped_malformed) == 0 ]] \
            || { echo "unexpected drops"; c "$XLAT464" status --config $CLAT_CONFIG; exit 1; }

        # Another program removes the address: it comes back.
        c ip addr del $address/128 dev eth0
        sleep 1
        [[ $(clat_address) == "$address" ]] || { echo "address not restored"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "after restoring the address"; exit 1; }

        # Without a NAT64 the router has no route to the prefix. Its error
        # comes from an IPv6 address, which has no IPv4 counterpart:
        # RFC 7600's 192.0.0.8 stands in for it.
        translator_down ours
        output_of c ping -4 -c 1 -W 2 $SERVER4 | grep -q 'From 192.0.0.8 .*Unreachable' \
            || { echo "error of an IPv6 router: $(output_of c ping -4 -c 1 -W 2 $SERVER4)"; exit 1; }
    ) || status=1

    clat_down
    # Nothing stays behind, and the log does not identify the host.
    [[ -z $(clat_address) ]] || { echo "CLAT address left behind"; status=1; }
    c ip route show default | grep -q . && { echo "default route left behind"; status=1; }
    c ip -4 addr show | grep -q 192.0.0.1 && { echo "IPv4 address left behind"; status=1; }
    [[ -e /run/bpffs/clat ]] && { echo "pins left behind"; status=1; }
    grep -q "2001:db8:1:" $CLAT_LOG && { echo "the log contains the host's addresses"; status=1; }
    [[ $status -eq 0 ]] || cat $CLAT_LOG
    return $status
}

# When the prefix of its address leaves the uplink, the CLAT waits; back on
# the network it has the address it had there.
test_clat_prefix_withdrawn() {
    clat_up || return 1
    local status=0 address
    address=$(clat_address)
    (
        c ping -4 -c 1 -W 2 $SERVER4 >/dev/null || { echo "before"; exit 1; }
        c ip addr del $CLIENT6/64 dev eth0
        clat_wait_idle 10 || { echo "still translating"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped"; exit 1; }
        clat_address_gone || { echo "CLAT address left behind"; exit 1; }
        sleep 4
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped while waiting"; exit 1; }

        c ip addr add $CLIENT6/64 dev eth0 nodad
        c ip -6 route replace default via $ROUTER_LAN6
        clat_wait 15 || { echo "not translating after returning"; exit 1; }
        [[ $(clat_address) == "$address" ]] || { echo "another address on the same network"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after returning"; exit 1; }

        # On another network, another address: the identifier is not the
        # host's everywhere.
        c ip addr del $CLIENT6/64 dev eth0
        clat_wait_idle 10 || { echo "still translating on leaving again"; exit 1; }
        c ip addr add 2001:db8:5::10/64 dev eth0 nodad
        clat_wait 15 || { echo "not translating on the other network"; exit 1; }
        [[ $(clat_address) == 2001:db8:5:0:* && $(clat_address) != 2001:db8:5:0:${address#2001:db8:1:0:} ]] \
            || { echo "the identifier followed the host"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# The uplink is brought down and up again: the CLAT waits and resumes.
test_clat_link_down() {
    c sysctl -qw net.ipv6.conf.eth0.keep_addr_on_down=1
    advertise_prefix
    clat_start 'dns64 = false'
    local status=0 address
    (
        clat_wait 15 || { echo "not translating"; exit 1; }
        address=$(clat_address)
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        c ip link set eth0 down
        clat_wait_idle 10 || { echo "still translating while down"; exit 1; }
        sleep 1
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped while down"; exit 1; }
        grep -q 'waiting for eth0 to come up' $CLAT_LOG || { echo "not waiting for the link"; exit 1; }

        c ip link set eth0 up
        c ip -6 route replace default via $ROUTER_LAN6
        clat_wait 15 || { echo "not translating after the link came back"; exit 1; }
        [[ $(clat_address) == "$address" ]] || { echo "another address on the same network"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after the link came back"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# The uplink does not exist when the CLAT starts, and is later replaced by
# another device of its name.
uplink_up() {
    c ip link add up0 link eth0 type macvlan mode bridge || return 1
    c ip addr add 2001:db8:1::20/64 dev up0 nodad
    c ip link set up0 up
    c ip -6 route replace default via $ROUTER_LAN6 dev up0
}

test_clat_uplink_replaced() {
    CLAT_INTERFACE=up0
    # eth0 only carries the uplink.
    c ip addr del $CLIENT6/64 dev eth0
    advertise_prefix
    clat_start 'dns64 = false'
    local status=0
    (
        sleep 1
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped without its uplink"; exit 1; }
        grep -q 'waiting for interface up0' $CLAT_LOG || { echo "not waiting for the interface"; exit 1; }
        # Nothing is loaded yet, and the status says why.
        clat_status | grep -q '^CLAT: waiting for interface up0' || { echo "status: $(clat_status 2>&1 | head -1)"; exit 1; }

        uplink_up || { echo "cannot create the uplink"; exit 1; }
        clat_wait 15 || { echo "not translating on the new interface"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        c ip link del up0
        clat_wait_idle 10 || { echo "still translating without its uplink"; exit 1; }
        sleep 3
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped when the uplink was removed"; exit 1; }

        uplink_up
        clat_wait 15 || { echo "not translating on the replaced interface"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo on the replaced interface"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# A configured address is used as it is.
test_clat_configured_address() {
    clat_up "prefix = \"$PREFIX/$PREFIX_LEN\"
address = \"2001:db8:1::c1a7\"" || return 1
    local status=0
    [[ $(clat_address) == 2001:db8:1::c1a7 ]] || { echo "address: $(clat_address)"; status=1; }
    c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; status=1; }
    clat_down
    return $status
}


# --- CLAT: discovery of the NAT64 prefix -------------------------------------

# Advertises the NAT64 prefix on the LAN, in the background. Not via r():
# $! must be the sender, for the caller to stop it.
advertise_prefix() {
    ip netns exec router $PROBE router-advertisement --interface lan0 --pref64 $PREFIX/$PREFIX_LEN "$@" &
}

# The prefix comes from router advertisements (RFC 8781), and goes with them.
test_clat_discovers_pref64() {
    clat_start 'dns64 = false'
    local status=0
    (
        # Advertisements that crossed a router are not neighbour discovery.
        r $PROBE router-advertisement --interface lan0 --pref64 $PREFIX/$PREFIX_LEN --hop-limit 64 --count 5
        clat_is_translating && { echo "accepted a forwarded advertisement"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "not waiting for a prefix"; exit 1; }

        advertise_prefix
        local advertiser=$!
        clat_wait 15 || { echo "no prefix from the advertisement"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        # Withdrawn with a lifetime of zero: translation ends, the daemon
        # stays and leaves nothing behind.
        kill $advertiser
        r $PROBE router-advertisement --interface lan0 --pref64 $PREFIX/$PREFIX_LEN --lifetime 0 --count 2
        clat_wait_idle 10 || { echo "still translating after the withdrawal"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped at the withdrawal"; exit 1; }
        clat_address_gone || { echo "CLAT address left behind"; exit 1; }
        c ip -4 addr show | grep -q 192.0.0.1 && { echo "IPv4 address left behind"; exit 1; }

        # Announced again, for 25 seconds: translation resumes, and ends
        # when the lifetime does.
        r $PROBE router-advertisement --interface lan0 --pref64 $PREFIX/$PREFIX_LEN --lifetime 25 --count 2
        local announced=$SECONDS
        clat_wait 15 || { echo "no prefix from the second advertisement"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after the second advertisement"; exit 1; }
        sleep 3
        # A slow machine may have spent most of the lifetime starting.
        if ((SECONDS - announced < 20)); then
            clat_is_translating || { echo "ended before the lifetime"; exit 1; }
        fi
        clat_wait_idle 30 || { echo "still translating after the lifetime"; exit 1; }
    ) || status=1
    clat_down
    grep -q 'router advertisement' $CLAT_LOG || { echo "source not logged"; status=1; }
    # A network-specific prefix is part of the subscriber's.
    grep -q "2001:db8:" $CLAT_LOG && { echo "the log contains prefixes or addresses"; status=1; }
    [[ $status -eq 0 ]] || cat $CLAT_LOG
    return $status
}

# The uplink gets its address after the prefix was announced: the CLAT
# waits for it.
test_clat_waits_for_address() {
    c ip addr del $CLIENT6/64 dev eth0
    advertise_prefix
    clat_start ''
    local status=0
    (
        sleep 5
        clat_is_translating && { echo "translating without an address"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "not waiting for an address"; exit 1; }
        c ip addr add $CLIENT6/64 dev eth0 nodad
        c ip -6 route replace default via $ROUTER_LAN6
        clat_wait 15 || { echo "not translating with an address"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        # The host leaves the network: the CLAT waits for the next one.
        c ip addr del $CLIENT6/64 dev eth0
        clat_wait_idle 10 || { echo "still translating without its prefix"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped when the prefix left"; exit 1; }
        c ip addr add $CLIENT6/64 dev eth0 nodad
        c ip -6 route replace default via $ROUTER_LAN6
        clat_wait 15 || { echo "not translating after returning"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after returning"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || cat $CLAT_LOG
    return $status
}

# Starts a resolver that knows ipv4only.arpa where the system resolver
# asks. The root file system is read-only: resolv.conf is absent (the
# resolver then asks the local host), a link into /run, or gets a file
# mounted over it.
RESOLV_MOUNTED=
resolver_up() {
    local target
    target=$(readlink -m /etc/resolv.conf)
    if [[ ! -e $target && $target != /run/* ]]; then
        c $PROBE dns64-server --bind :: --prefix $PREFIX &
        return 0
    fi
    echo "nameserver $ROUTER_LAN6" >/tmp/resolv.conf
    if [[ $target == /run/* ]]; then
        mkdir -p "$(dirname "$target")" && cp /tmp/resolv.conf "$target" || return 1
    else
        mount --bind /tmp/resolv.conf /etc/resolv.conf && RESOLV_MOUNTED=1 || return 1
    fi
    r $PROBE dns64-server --bind $ROUTER_LAN6 --prefix $PREFIX &
}

resolver_down() {
    [[ -n $RESOLV_MOUNTED ]] && umount /etc/resolv.conf
    RESOLV_MOUNTED=
    return 0
}

# Without advertised prefix, the resolver's answer for ipv4only.arpa gives
# it (RFC 7050), unless the configuration forbids that.
test_clat_discovers_dns64() {
    resolver_up || { echo "cannot configure the resolver"; return 1; }
    sleep 0.3
    local status=0 address
    (
        clat_start 'dns64 = false'
        sleep 6
        clat_is_translating && { echo "asked DNS64 although forbidden"; exit 1; }
        clat_down

        clat_start ''
        clat_wait 15 || { echo "no prefix from DNS64"; exit 1; }
        grep -q 'DNS64' $CLAT_LOG || { echo "source not logged"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        # A router then advertises the same prefix: nothing is interrupted.
        address=$(clat_address)
        advertise_prefix
        sleep 2
        [[ $(clat_address) == "$address" ]] || { echo "restarted for the same prefix"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after the advertisement"; exit 1; }
    ) || status=1
    clat_down
    resolver_down
    [[ $status -eq 0 ]] || cat $CLAT_LOG
    return $status
}


# Behind a switch: the uplink can lose its carrier without anything else
# changing, as a wireless link does between two access points.
setup_clat_carrier_loss() {
    NAMESPACES+=(host)
    ip netns add host
    ip -n host link set lo up
    ip netns exec host sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    ip link add port0 netns client type veth peer name eth0 netns host
    # The client is the switch.
    c ip addr flush dev eth0 scope global
    c ip link add br0 type bridge
    c ip link set eth0 master br0
    c ip link set port0 master br0
    c ip link set port0 up
    c ip link set br0 up
    ip -n host addr add 2001:db8:1::30/64 dev eth0 nodad
    ip -n host link set eth0 up
    ip -n host -6 route add default via $ROUTER_LAN6
}

test_clat_carrier_loss() {
    CLAT_NS=host
    advertise_prefix
    local advertiser=$!
    clat_start 'dns64 = false'
    local status=0 address
    (
        clat_wait 15 || { echo "not translating"; exit 1; }
        address=$(clat_address)
        h ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }

        # The network confirms its prefix after the interruption: nothing
        # is interrupted, also not after the time it had for that.
        c ip link set port0 down
        sleep 1
        h ip link show eth0 | grep -q NO-CARRIER || { echo "the link did not lose its carrier"; exit 1; }
        c ip link set port0 up
        sleep 12
        clat_is_translating || { echo "ended although the prefix was confirmed"; exit 1; }
        [[ $(grep -c 'translating this host' $CLAT_LOG) == 1 && $(clat_address) == "$address" ]] \
            || { echo "translation was restarted"; exit 1; }
        h ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo after the interruption"; exit 1; }

        # Another network, in effect: nobody confirms the prefix.
        kill $advertiser
        c ip link set port0 down
        sleep 1
        c ip link set port0 up
        sleep 4
        clat_is_translating || { echo "ended before the network had time to confirm"; exit 1; }
        clat_wait_idle 10 || { echo "still translating with an unconfirmed prefix"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# A CLAT on a layer-3 uplink: WireGuard, which has no link header, no
# neighbours and a smaller MTU.
setup_clat_wireguard() {
    setup_mixed_lans
}

test_clat_wireguard() {
    CLAT_NS=client2
    CLAT_INTERFACE=wg0
    clat_up || return 1
    local status=0
    (
        h ip route show default | grep -q 'dev wg0 .*src 192.0.0.1 metric 2048 .*mtu 1392' \
            || { echo "default route: $(h ip route show default)"; exit 1; }
        h ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }
        h ping -4 -c 2 -i 0.2 -W 2 -s 3000 $SERVER4 >/dev/null || { echo "fragmented echo"; exit 1; }
        s $PROBE tcp-server --bind $SERVER4 &
        s $PROBE udp-echo-server --bind $SERVER4 &
        sleep 0.3
        h $PROBE tcp-transfer $SERVER4 --size $((4 << 20)) || { echo "TCP"; exit 1; }
        h $PROBE udp-echo $SERVER4 --sizes 100 1300 4000 || { echo "UDP"; exit 1; }
        h $PROBE expect-refused $SERVER4 || { echo "port unreachable"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# The host forwards for a guest behind it (a container, a tethered device)
# and masquerades: that traffic is translated like the host's own.
# A network behind the client, which forwards for it.
guest_network() {
    NAMESPACES+=(guest)
    ip netns add guest
    ip -n guest link set lo up
    ip link add g0 netns client type veth peer name eth0 netns guest
    c ip -4 addr flush dev eth0
    c ip addr add 198.51.100.65/26 dev g0
    c ip link set g0 up
    g ip addr add 198.51.100.66/26 dev eth0
    g ip link set eth0 up
    g ip route add default via 198.51.100.65
    c sysctl -qw net.ipv4.ip_forward=1
}

setup_clat_forwarding() {
    guest_network
    c nft -f - <<NFT
table ip guests {
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "eth0" masquerade
    }
}
NFT
}

test_clat_forwarding() {
    clat_up || return 1
    local status=0
    (
        g ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo from the guest"; exit 1; }
        s $PROBE tcp-server --bind $SERVER4 &
        s $PROBE udp-echo-server --bind $SERVER4 &
        sleep 0.3
        g $PROBE tcp-transfer $SERVER4 --size $((4 << 20)) || { echo "TCP from the guest"; exit 1; }
        g $PROBE udp-echo $SERVER4 --sizes 100 1400 || { echo "UDP from the guest"; exit 1; }
        # The host's own traffic, next to it.
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo from the host"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# Forwarded IPv4 that is not masqueraded cannot be translated: it is counted
# and discarded, and no IPv4 frame leaves the uplink.
setup_clat_unmasqueraded() { guest_network; }

test_clat_unmasqueraded() {
    clat_up || return 1
    local status=0
    (
        r timeout 3 tcpdump -lni lan0 ip >/tmp/leaked.txt 2>/dev/null &
        local capture=$!
        sleep 0.5
        g ping -4 -c 3 -i 0.2 -W 1 $SERVER4 >/dev/null && { echo "an unmasqueraded echo was answered"; exit 1; }
        wait $capture
        grep -q 'IP ' /tmp/leaked.txt && { echo "IPv4 left the uplink:"; head -3 /tmp/leaked.txt; exit 1; }
        [[ $(clat_counter dropped_foreign_source) -ge 3 ]] || { echo "not counted"; clat_status; exit 1; }
        # The host's own traffic is unaffected.
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo from the host"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}

# A router not heard before that advertises another prefix may be another
# network, reached without the link going down: the prefix in use holds
# only if its router confirms it.
test_clat_other_network() {
    clat_start 'dns64 = false'
    local status=0
    (
        # Each router keeps its own source address: the kernel would choose
        # the newest for all of them.
        local router
        router=$(r ip -6 -o addr show dev lan0 scope link | awk '{sub(/\/.*/, "", $4); print $4; exit}')
        advertise_prefix --source "$router"
        local advertiser=$!
        clat_wait 15 || { echo "no prefix from the advertisement"; exit 1; }
        r ip -6 addr add fe80::64:b/64 dev lan0 nodad
        r ip -6 addr add fe80::64:c/64 dev lan0 nodad

        # A second router of the same network: the first one confirms.
        r $PROBE router-advertisement --interface lan0 --source fe80::64:b --pref64 2001:db8:64:b::/96 --count 2
        sleep 12
        grep -q 'no longer announced' $CLAT_LOG && { echo "left a prefix its router confirmed"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo next to a second router"; exit 1; }

        # Another network: the first router is silent.
        kill $advertiser
        r $PROBE router-advertisement --interface lan0 --source fe80::64:c --pref64 2001:db8:64:c::/96 --count 2
        local _
        for _ in $(seq 140); do
            grep -q 'no longer announced' $CLAT_LOG && break
            sleep 0.1
        done
        grep -q 'no longer announced' $CLAT_LOG || { echo "kept the prefix of a silent router"; exit 1; }
        # Seconds on a slow machine: the data path starts again.
        clat_wait 15 || { echo "no translation with the new network's prefix"; exit 1; }
    ) || status=1
    clat_down
    grep -q "2001:db8:" $CLAT_LOG && { echo "the log contains prefixes or addresses"; status=1; }
    [[ $status -eq 0 ]] || cat $CLAT_LOG
    return $status
}

# Without an IPv6 route to the NAT64 prefix through the uplink the CLAT does
# not offer IPv4 it cannot deliver.
test_clat_waits_for_route() {
    c ip -6 route del default
    clat_start
    local status=0
    (
        sleep 2
        clat_is_translating && { echo "translating without a route"; exit 1; }
        clat_status | grep -q '^CLAT: waiting for an IPv6 route' || { echo "status: $(clat_status 2>&1 | head -1)"; exit 1; }
        c ip -6 route add default via $ROUTER_LAN6
        clat_wait 15 || { echo "not translating with a route"; exit 1; }
        c ping -4 -c 2 -i 0.2 -W 2 $SERVER4 >/dev/null || { echo "echo"; exit 1; }
        # The route is withdrawn: so is the IPv4 the CLAT offered.
        c ip -6 route del default
        clat_wait_idle 10 || { echo "still translating without a route"; exit 1; }
        kill -0 $CLAT_PID 2>/dev/null || { echo "stopped"; exit 1; }
    ) || status=1
    clat_down
    [[ $status -eq 0 ]] || sed -E 's/2001:db8:[0-9a-f:]+/<address>/g' $CLAT_LOG
    return $status
}



# --- runner ----------------------------------------------------------------

# Runs a shell function, killing it after $1 seconds.
with_timeout() {
    local seconds=$1 pid watchdog status
    shift
    "$@" &
    pid=$!
    (sleep "$seconds" && echo "timed out after ${seconds}s" && kill -TERM $pid 2>/dev/null) &
    watchdog=$!
    wait $pid
    status=$?
    kill $watchdog 2>/dev/null
    wait $watchdog 2>/dev/null
    return $status
}

run_test() {
    local translator=$1 test=$2 log
    log=$(mktemp)
    reset_settings
    topology_up
    if declare -F "setup_${test#test_}" >/dev/null; then
        "setup_${test#test_}" >"$log" 2>&1
    fi
    write_config
    if ! translator_up "$translator" >>"$log" 2>&1; then
        echo "translator failed to start" >>"$log"
        RESULT=FAIL
    elif with_timeout 180 "$test" >>"$log" 2>&1; then
        RESULT=pass
    else
        RESULT=FAIL
    fi
    translator_down "$translator" >>"$log" 2>&1
    jobs -p | xargs -r kill 2>/dev/null
    wait 2>/dev/null
    topology_down
    if [[ $RESULT == FAIL && $translator == ours ]]; then
        sed 's/^/    | /' "$log" | tail -25
    fi
    rm -f "$log" $CONFIG
}

mapfile -t TESTS < <(declare -F | awk '{print $3}' | grep '^test_' | grep -- "${FILTER:-.}")
declare -A RESULTS_BY
failures=0
for translator in "${TRANSLATORS[@]}"; do
    echo "== $translator"
    for test in "${TESTS[@]}"; do
        run_test "$translator" "$test"
        RESULTS_BY[$translator,$test]=$RESULT
        printf '  %-36s %s\n' "${test#test_}" "$RESULT"
        [[ $RESULT == FAIL && $translator == ours ]] && failures=$((failures + 1))
    done
done

{
    echo "# End-to-end results ($(uname -r))"
    echo
    printf '| Test |'; printf ' %s |' "${TRANSLATORS[@]}"; echo
    printf '|---|'; printf -- '---|%.0s' "${TRANSLATORS[@]}"; echo
    for test in "${TESTS[@]}"; do
        printf '| %s |' "${test#test_}"
        for translator in "${TRANSLATORS[@]}"; do printf ' %s |' "${RESULTS_BY[$translator,$test]}"; done
        echo
    done
} >$RESULTS
echo "== $failures failure(s) of ours; table in harness/out/e2e-results.md"
[[ $failures -eq 0 ]]
