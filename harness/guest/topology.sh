# Shared test topology, sourced by e2e.sh and bench.sh. All addresses are
# documentation ranges (RFC 3849, RFC 5737).
#
#   client ── eth0 ═ lan0 ── router ── wan0 ═ eth0 ── server
#   IPv6-only         NAT64 + NAT44 (masquerade)        IPv4-only
#   (dual-stack only for the baselines)
#
# 192.0.2.0/24 is not globally reachable, so the network-specific prefix
# below is used with allow_non_global (RFC 6052 §3.1).

PREFIX=2001:db8:64::
PREFIX_LEN=96
POOL=10.64.0.0/24
ALLOWED=2001:db8:1::/64
CLIENT6=2001:db8:1::10
CLIENT6_DENIED=2001:db8:1:ffff::10
ROUTER_LAN6=2001:db8:1::1
ROUTER_WAN4=192.0.2.1
SERVER4=192.0.2.2
SERVER6=${PREFIX}c000:202
# Baselines only: native IPv6 to the server, and IPv4 from the client.
ROUTER_WAN6=2001:db8:2::1
SERVER6_NATIVE=2001:db8:2::2
CLIENT4=198.51.100.10
ROUTER_LAN4=198.51.100.1

XLAT464=${XLAT464:-/work/target/release/xlat464}
NAMESPACES=(client router server)
# A second client, on a WireGuard LAN (e2e.sh: wireguard_client2_up).
WG_NET=2001:db8:77::
CLIENT2_6=${WG_NET}20
CLIENT2_POOL=10.66.0.0/24
CLIENT2_POOL4=10.66.0.77
CONFIG=/tmp/nat64.toml

c() { ip netns exec client "$@"; }
c2() { ip netns exec client2 "$@"; }
r() { ip netns exec router "$@"; }
s() { ip netns exec server "$@"; }
# The namespace a CLAT runs in (e2e.sh), and one behind the client.
h() { ip netns exec "${CLAT_NS:-client}" "$@"; }
g() { ip netns exec guest "$@"; }

topology_up() {
    local ns
    for ns in "${NAMESPACES[@]}"; do
        ip netns add "$ns"
        ip -n "$ns" link set lo up
        # No duplicate address detection: addresses are usable at once.
        ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    done
    ip link add lan0 netns router type veth peer name eth0 netns client
    ip link add wan0 netns router type veth peer name eth0 netns server

    c ip addr add $CLIENT6/64 dev eth0 nodad
    # Deprecated, so that it is used only when asked for explicitly.
    c ip addr add $CLIENT6_DENIED/64 dev eth0 nodad preferred_lft 0
    c ip addr add $CLIENT4/24 dev eth0
    c ip link set eth0 up
    c ip -6 route add default via $ROUTER_LAN6
    c ip -6 route add 2001:db8:1:ffff::/64 dev eth0
    c ip route add default via $ROUTER_LAN4

    r ip addr add $ROUTER_LAN6/64 dev lan0 nodad
    r ip addr add 2001:db8:1:ffff::1/64 dev lan0 nodad
    r ip addr add $ROUTER_LAN4/24 dev lan0
    r ip addr add $ROUTER_WAN4/24 dev wan0
    r ip addr add $ROUTER_WAN6/64 dev wan0 nodad
    r ip link set lan0 up
    r ip link set wan0 up
    r sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    r nft -f - <<NFT
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "wan0" masquerade
    }
    chain forward {
        type filter hook forward priority mangle;
        oifname "lan0" ip daddr $POOL tcp flags syn tcp option maxseg size set rt mtu
    }
}
NFT
    # Conntrack must not outlive bindings (checked by xlat464).
    r sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_established=3600

    s ip addr add $SERVER4/24 dev eth0
    s ip addr add $SERVER6_NATIVE/64 dev eth0 nodad
    s ip link set eth0 up
    s ip route add default via $ROUTER_WAN4
    s ip -6 route add default via $ROUTER_WAN6
}

topology_down() {
    local ns
    for ns in "${NAMESPACES[@]}"; do ip netns del "$ns" 2>/dev/null; done
    return 0
}

# Per-test settings, reset by reset_settings; tests change them in their
# setup_* hook (see e2e.sh).
reset_settings() {
    NAMESPACES=(client router server)
    INTERFACE=lan0
    ALLOWED_SOURCES="\"$ALLOWED\""
    # Top-level keys; [[translation]] sections before the main one; and
    # sections appended to the file.
    EXTRA_SETTINGS=
    EARLIER_TRANSLATIONS=
    EXTRA_CONFIG=
}
reset_settings

write_config() {
    cat >$CONFIG <<TOML
interface = "$INTERFACE"
$EXTRA_SETTINGS
allowed_sources = [$ALLOWED_SOURCES]
mapping_timeout_secs = 7200
pin_dir = "/run/bpffs/xlat464"
$EARLIER_TRANSLATIONS
[[translation]]
prefix = "$PREFIX/$PREFIX_LEN"
pool = "$POOL"
allow_non_global = true
$EXTRA_CONFIG
TOML
}

TRANSLATOR_PID=

# Starts the translator in the router ("ours"; any other name starts none,
# which the benchmark uses for its scenarios without a translator).
translator_up() {
    case $1 in
        ours)
            [[ -f $CONFIG ]] || write_config
            # Directly, not via r(): $! must be the daemon (ip netns exec execs it).
            ip netns exec router "$XLAT464" run --config $CONFIG &
            TRANSLATOR_PID=$!
            local _
            for _ in $(seq 100); do
                r ip route show $POOL | grep -q . && return 0
                kill -0 $TRANSLATOR_PID 2>/dev/null || return 1
                sleep 0.1
            done
            return 1
            ;;
        *) return 0 ;;
    esac
}

translator_down() {
    case $1 in
        ours)
            if [[ -n $TRANSLATOR_PID ]]; then
                kill $TRANSLATOR_PID 2>/dev/null
                # Poll: the caller may be a subshell, which cannot wait.
                local _
                for _ in $(seq 100); do kill -0 $TRANSLATOR_PID 2>/dev/null || break; sleep 0.1; done
            fi
            TRANSLATOR_PID=
            ;;
    esac
    return 0
}
