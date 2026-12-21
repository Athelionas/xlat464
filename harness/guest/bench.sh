#!/bin/bash
# Benchmarks, run inside the test VM by harness/run.sh.
#
# Scenarios, all on the same three-namespace topology:
#   ipv6-routing  plain IPv6 forwarding, no translation (upper bound)
#   nat44         IPv4 client, masquerade only (the IPv4 half of NAT64)
#   ours          this translator
#   ours-full     this translator with 8 LAN interfaces and 16 translations:
#                 whether a larger configuration costs anything
#   clat          464XLAT: the client's IPv4 through this translator as a
#                 CLAT on the client and as the NAT64 on the router
#   baseline      as ours, with another build of the translator (-b), to
#                 compare two builds in one session; not run by default
#   baseline-full as ours-full, with that other build
#
# A scenario named more than once is measured that often, and all its runs
# count: "baseline ours baseline ours" interleaves two builds.
#
# Usage: bench.sh [-t SECONDS] [-n REPEATS] [-b BINARY] [SCENARIO...]
# Results: harness/out/bench-results.{json,md}
set -uo pipefail
cd "$(dirname "$0")"
source ./topology.sh

DURATION=5
REPEATS=3
BASELINE=
SCENARIOS=()
while [[ $# -gt 0 ]]; do
    case $1 in
        -t) DURATION=$2; shift 2 ;;
        -n) REPEATS=$2; shift 2 ;;
        -b) BASELINE=$2; shift 2 ;;
        *) SCENARIOS+=("$1"); shift ;;
    esac
done
[[ ${#SCENARIOS[@]} -gt 0 ]] || SCENARIOS=(ipv6-routing nat44 ours ours-full clat)

# The build under test; `baseline` swaps in another.
OURS=$XLAT464
RAW=/tmp/bench-raw.jsonl
: >$RAW
# Sender and receiver on fixed CPUs: veth processing, including the
# translator, runs in the sender's softirq context.
CLIENT_CPU=2
SERVER_CPU=4

target_of() {
    case $1 in
        ipv6-routing) echo $SERVER6_NATIVE ;;
        nat44 | clat) echo $SERVER4 ;;
        *) echo $SERVER6 ;;
    esac
}

translator_of() {
    case $1 in
        ours) echo "$1" ;;
        ours-full | clat | baseline | baseline-full) echo ours ;;
        *) echo none ;;
    esac
}

# Fills the configuration: seven idle LAN interfaces with two translations
# each and a second prefix on lan0, all listed before the measured
# translation.
full_configuration() {
    local i
    for i in 1 2 3 4 5 6 7; do
        r ip link add idle$i type dummy
        r ip link set idle$i up
        EARLIER_TRANSLATIONS+="
[[translation]]
interface = \"idle$i\"
prefix = \"$PREFIX/$PREFIX_LEN\"
pool = \"10.7$i.0.0/24\"
allow_non_global = true

[[translation]]
interface = \"idle$i\"
prefix = \"2001:db8:46::/96\"
pool = \"10.8$i.0.0/24\"
allow_non_global = true
"
    done
    EARLIER_TRANSLATIONS+="
[[translation]]
interface = \"lan0\"
prefix = \"2001:db8:46::/96\"
pool = \"10.65.0.0/24\"
allow_non_global = true
"
}

CLAT_PID=

# Makes the client IPv6-only and starts a CLAT on it.
clat_up() {
    c ip -4 addr flush dev eth0
    cat >/tmp/clat.toml <<TOML
tap_name = "clat"
pin_dir = "/run/bpffs/clat"
[clat]
interface = "eth0"
prefix = "$PREFIX/$PREFIX_LEN"
TOML
    ip netns exec client "$OURS" run --config /tmp/clat.toml >/tmp/clat.log 2>&1 &
    CLAT_PID=$!
    local _
    for _ in $(seq 100); do
        c ip route show default | grep -q 'src 192.0.0.1' && return 0
        sleep 0.1
    done
    cat /tmp/clat.log
    return 1
}

clat_down() {
    [[ -n $CLAT_PID ]] || return 0
    kill $CLAT_PID 2>/dev/null
    local _
    for _ in $(seq 100); do kill -0 $CLAT_PID 2>/dev/null || break; sleep 0.1; done
    CLAT_PID=
}

record() { # scenario metric run value unit
    printf '{"scenario":"%s","metric":"%s","run":%d,"value":%s,"unit":"%s"}\n' "$@" >>$RAW
}

iperf() { # scenario metric run target iperf-args...
    local scenario=$1 metric=$2 run=$3 target=$4 json
    shift 4
    json=$(c iperf3 -c "$target" -t "$DURATION" -A $CLIENT_CPU,$SERVER_CPU -J "$@" 2>/dev/null)
    python3 - "$scenario" "$metric" "$run" "$json" >>$RAW <<'PY'
import json, sys
scenario, metric, run, raw = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    result = json.loads(raw)
    end, protocol = result["end"], result["start"]["test_start"]["protocol"]
except (ValueError, KeyError):
    print(json.dumps({"scenario": scenario, "metric": metric, "run": run, "value": None, "unit": "error"}))
    sys.exit()
if protocol == "TCP":
    value, unit = end["sum_received"]["bits_per_second"] / 1e9, "Gbit/s"
else:  # UDP: datagrams that arrived, per second
    s = end["sum"]
    value, unit = (s["packets"] - s["lost_packets"]) / s["seconds"] / 1e6, "Mpps"
print(json.dumps({"scenario": scenario, "metric": metric, "run": run, "value": round(value, 4), "unit": unit}))
PY
}

latency() { # scenario run target
    # A flood ping sends the next request when the reply arrives, so the
    # total time over the count is the mean round trip, at a finer
    # resolution than the per-packet RTTs ping prints.
    local count=20000 total_ms
    total_ms=$(c ping -q -f -c $count "$3" 2>/dev/null | sed -n 's/.* time \([0-9]*\)ms.*/\1/p')
    record "$1" "latency_avg" "$2" "$(python3 -c "print(round(${total_ms:-0} * 1000 / $count, 2))")" "us"
}

set_offloads() { # on|off
    c ethtool -K eth0 tso "$1" gso "$1" gro "$1" >/dev/null 2>&1
    r ethtool -K lan0 tso "$1" gso "$1" gro "$1" >/dev/null 2>&1
    r ethtool -K wan0 tso "$1" gso "$1" gro "$1" >/dev/null 2>&1
    s ethtool -K eth0 tso "$1" gso "$1" gro "$1" >/dev/null 2>&1
}

run_scenario() {
    local scenario=$1 target translator run
    target=$(target_of "$scenario")
    translator=$(translator_of "$scenario")
    echo "== $scenario → $target"
    XLAT464=$OURS
    if [[ $scenario == baseline* ]]; then
        [[ -x $BASELINE ]] || { echo "baseline needs -b BINARY"; return; }
        XLAT464=$BASELINE
    fi
    reset_settings
    topology_up
    [[ $scenario != *-full ]] || full_configuration
    write_config
    if ! translator_up "$translator" >/tmp/translator.log 2>&1; then
        cat /tmp/translator.log
        topology_down
        return
    fi
    if [[ $scenario == clat ]] && ! clat_up; then
        translator_down "$translator" >/dev/null 2>&1
        topology_down
        return
    fi
    s iperf3 -s -D --pidfile /tmp/iperf3.pid >/dev/null
    sleep 0.5
    c ping -c 2 -W 1 "$target" >/dev/null   # warm up bindings and neighbours

    for run in $(seq "$REPEATS"); do
        set_offloads on
        iperf "$scenario" tcp_upload_1 "$run" "$target"
        iperf "$scenario" tcp_download_1 "$run" "$target" -R
        iperf "$scenario" tcp_upload_4 "$run" "$target" -P 4
        set_offloads off
        iperf "$scenario" tcp_upload_1_no_offload "$run" "$target"
        iperf "$scenario" udp_64b "$run" "$target" -u -b 0 -l 64
        iperf "$scenario" udp_1400b "$run" "$target" -u -b 0 -l 1400
        latency "$scenario" "$run" "$target"
        echo "   run $run done"
    done

    kill "$(cat /tmp/iperf3.pid)" 2>/dev/null
    clat_down
    translator_down "$translator" >/dev/null 2>&1
    topology_down
}

for scenario in "${SCENARIOS[@]}"; do
    run_scenario "$scenario"
done

python3 ./bench_report.py $RAW /work/harness/out/bench-results "$DURATION" "$REPEATS"
