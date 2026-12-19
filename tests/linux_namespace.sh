#!/usr/bin/env bash
# All packet/filter tests run in a private network namespace. Never use the host ruleset.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${GTM_INSIDE_TEST_NS:-0} != 1 ]]; then
    exec unshare -n env GTM_INSIDE_TEST_NS=1 bash "$0"
fi
source ./gre.sh
gtm_paths
test_dir=$(mktemp -d)
cleanup() {
    local status=$?
    if ((status)); then for log in "$test_dir"/*.log; do [[ ! -f $log ]] || tail -20 "$log" >&2; done; fi
    for child in "${routing_pid:-}" "${realm_peer_pid:-}" "${health_pid:-}" "${held_pid:-}" "${proxy_server_pid:-}" "${capture_pid:-}" "${rathole_client_pid:-}" "${rathole_server_pid:-}" "${backhaul_client_pid:-}" "${backhaul_server_pid:-}" "${gost_client_pid:-}" "${gost_server_pid:-}" "${gateway_pid:-}" "${relay_pid:-}" "${frpc_pid:-}" "${frps_pid:-}" "${server_pid:-}" "${client_ns:-}" "${backend_ns:-}"; do [[ -z $child ]] || kill "$child" 2>/dev/null || true; done
    # mktemp above creates this absolute private root; never follow symlinks out.
    [[ $test_dir == /tmp/tmp.* && -d $test_dir ]] || return 1
    find "$test_dir" -mindepth 1 -depth -delete; rmdir "$test_dir"
}
trap cleanup EXIT
GTM_RUN_DIR=$test_dir
mkdir -m 700 "$GTM_RUN_DIR/haproxy"

GTM_RECORDS=($'F000001\tWeighted forward\tnftables\tboth\t192.0.2.10\t443\trandom\t1\tmasquerade\tany\t203.0.113.20:443@2,203.0.113.21:8443@1\t1')
gtm_nft_render > "$test_dir/rules.nft"
nft -c -f "$test_dir/rules.nft"
nft -f "$test_dir/rules.nft"
nft list table inet gre_manager > "$test_dir/first"
nft -f "$test_dir/rules.nft"
nft list table inet gre_manager > "$test_dir/second"
cmp "$test_dir/first" "$test_dir/second"
# IPv6 grammar and actual kernel acceptance, including changed destination ports.
GTM_RECORDS=($'F000001\tIPv6 forward\tnftables\tboth\t2001:db8::1\t51820\trandom\t1\tmasquerade\tany\t[2001:db8::2]:51820@1,[2001:db8::3]:51821@2\t1')
gtm_nft_render > "$test_dir/rules.nft"
nft -c -f "$test_dir/rules.nft"
nft -f "$test_dir/rules.nft"
# Weighted incremental and stable source-IP selectors, accepted by the kernel.
for selector in roundrobin source stable stable64; do
    GTM_RECORDS=("${GTM_RECORDS[0]/$'\trandom\t'/$'\t'${selector}$'\t'}")
    gtm_nft_render > "$test_dir/rules.nft"
    nft -c -f "$test_dir/rules.nft"
    nft -f "$test_dir/rules.nft"
    GTM_RECORDS=("${GTM_RECORDS[0]/$'\t'${selector}$'\t'/$'\trandom\t'}")
done
GTM_RECORDS=()
gtm_nft_render > "$test_dir/rules.nft"
nft -f "$test_dir/rules.nft"
if nft list table inet gre_manager | grep -q 'gtm-F000001'; then printf 'Unexpected success: %s\n' 'nft list table inet gre_manager  grep -q gtm-F000001' >&2; exit 1; fi

# Real request/reply paths, without touching host interfaces or /run/netns.
unshare -n sleep infinity & client_ns=$!
unshare -n sleep infinity & backend_ns=$!
sleep 0.2
ip link set lo up
ip link add tm_in type veth peer name tm_client
ip link set tm_client netns "$client_ns"
ip addr add 192.0.2.10/24 dev tm_in
ip link set tm_in up
nsenter -t "$client_ns" -n ip addr add 192.0.2.2/24 dev tm_client
nsenter -t "$client_ns" -n ip link set tm_client up
nsenter -t "$client_ns" -n ip route add default via 192.0.2.10
ip link add tm_out type veth peer name tm_backend
ip link set tm_backend netns "$backend_ns"
ip addr add 203.0.113.1/24 dev tm_out
ip link set tm_out up
nsenter -t "$backend_ns" -n ip addr add 203.0.113.20/24 dev tm_backend
nsenter -t "$backend_ns" -n ip link set tm_backend up
nsenter -t "$backend_ns" -n ip link set lo up
nsenter -t "$backend_ns" -n ip route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
nsenter -t "$backend_ns" -n python3 tests/packet_probe.py server & server_pid=$!
sleep 0.2
GTM_RECORDS=($'F000002\tPacket test\tnftables\tboth\t192.0.2.10\t28443\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
gtm_preflight
gtm_nft_render | nft -f -
nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
# Live packet path: the owned rule counters saw that probe in both directions.
path=$(gtm_path_nft F000002)
awk -F '\t' '$2 == "new" && $4 > 0 {n = 1} $2 == "out" && $3 == "203.0.113.20" && $4 > 0 {o = 1} $2 == "back" && $3 == "203.0.113.20" && $4 > 0 {b = 1} END {exit !(n && o && b)}' <<< "$path" || { printf 'Packet path counters missing:\n%s\n' "$path" >&2; exit 1; }
printf 'PASS: the live packet path reads real nftables counters in both directions.\n'
# An out-of-window segment from the destination is INVALID to conntrack and so
# not NATed. It must be dropped, not answered by this server's own stack with a
# reset that closes the destination's side of a live flow (fixed in v1.8.0). Without the
# owned drop the reset appears and the held connection breaks: the field fault.
# stray_round prints "RESETS BROKEN" (resets this server sent, 1 if the held
# connection failed).
# Wait until a relay listens instead of guessing its start-up time.
listening() { local attempt; for attempt in {1..60}; do ! ss -Hltn "sport = :$1" | grep -q . || return 0; sleep 0.1; done; printf 'Nothing listens on TCP %s\n' "$1" >&2; return 1; }
out_rsts() { awk '$1 == "Tcp:" && !h {for (i = 1; i <= NF; i++) if ($i == "OutRsts") c = i; h = 1; next} $1 == "Tcp:" {print $c}' /proc/net/snmp; }
stray_round() {
    local before stray_pid hold_pid broken=0
    before=$(out_rsts)
    nsenter -t "$backend_ns" -n python3 tests/packet_probe.py stray tm_backend 203.0.113.20 28001 & stray_pid=$!
    sleep 0.3
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py hold 192.0.2.10 "$1" 1.5 > "$test_dir/hold.log" 2>&1 & hold_pid=$!
    wait "$stray_pid" || { printf 'The stray segment was not sent\n' >&2; exit 1; }
    wait "$hold_pid" || broken=1
    sleep 0.2
    printf '%s %s\n' "$(( $(out_rsts) - before ))" "$broken"
}
[[ $(stray_round 28443) == '0 0' ]] || { cat "$test_dir/hold.log" >&2; printf 'An INVALID segment caused a reset or broke the held connection\n' >&2; exit 1; }
nft list chain inet gre_manager gtm_invalid | grep -q 'ip saddr 203.0.113.20 tcp sport 28001 ct state invalid counter packets [1-9]' \
    || { printf 'The INVALID drop did not count the stray segment\n' >&2; exit 1; }
nft flush chain inet gre_manager gtm_invalid
read -r resets broken < <(stray_round 28443)
(( resets > 0 && broken )) || { printf 'Without the drop the fault did not reproduce (resets %s, broken %s)\n' "$resets" "$broken" >&2; exit 1; }
gtm_nft_render | nft -f -
printf 'PASS: INVALID segments of an owned flow are dropped instead of reset; the flow keeps working.\n'
# Firewall guard (inet gtm_guard): source allow/deny lists on a forward and
# abuse protection for new uplink traffic to private ranges.
(
    GTM_CONFIG_DIR=$test_dir/guard; mkdir -m 700 "$GTM_CONFIG_DIR"
    gtm_guard_paths
    blocked() { if nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443 tcp >/dev/null 2>&1; then printf 'Firewall guard let %s through\n' "$1" >&2; exit 1; fi; }
    printf 'access\tF000002\tallow\t0\t0\t198.51.100.0/24\n' > "$GTM_GUARD_FILE"; gtm_guard_apply
    blocked 'a client outside the allow list'
    printf 'access\tF000002\tallow\t5\t50\t192.0.2.0/24\n' > "$GTM_GUARD_FILE"; gtm_guard_apply
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
    printf 'access\tF000002\tdeny\t0\t0\t192.0.2.2\n' > "$GTM_GUARD_FILE"; gtm_guard_apply
    blocked 'a denied client'
    nft list table inet gtm_guard | grep -q 'gtm-F000002-deny' || exit 1
    gtm_path_guard F000002 | awk -F '\t' '$2 == "blocked" && $4 > 0 {found = 1} END {exit !found}' || { printf 'The packet path missed blocked packets\n' >&2; exit 1; }
    # A private address beyond the uplink: new connections stop unless excepted.
    ip route add default via 203.0.113.20 dev tm_out
    nsenter -t "$backend_ns" -n ip addr add 10.99.0.20/24 dev tm_backend
    ip route add 10.99.0.0/24 dev tm_out
    printf 'protect\tprivate\t1\n' > "$GTM_GUARD_FILE"; gtm_guard_apply
    if python3 tests/packet_probe.py client 10.99.0.20 28001 tcp >/dev/null 2>&1; then printf 'Abuse protection let a private destination through\n' >&2; exit 1; fi
    printf 'protect\tprivate\t1\nexcept\t10.99.0.0/24\n' > "$GTM_GUARD_FILE"; gtm_guard_apply
    python3 tests/packet_probe.py client 10.99.0.20 28001 tcp
    rm "$GTM_GUARD_FILE"; gtm_guard_apply
    if nft list table inet gtm_guard >/dev/null 2>&1; then printf 'Guard table kept without settings\n' >&2; exit 1; fi
    ip route del 10.99.0.0/24 dev tm_out; ip route del default via 203.0.113.20 dev tm_out
    nsenter -t "$backend_ns" -n ip addr del 10.99.0.20/24 dev tm_backend
    printf 'PASS: firewall allow/deny lists and private-range abuse protection.\n'
)
# Optional Go panel counters: both directions count actual forwarded TCP/UDP
# packets. Removing the separate accounting table must leave forwarding intact.
if [[ -n ${GTM_PANEL_TEST_BINARY:-} && -x $GTM_PANEL_TEST_BINARY ]]; then
    printf '%s\n' "${GTM_RECORDS[@]}" > "$test_dir/panel-state.tsv"
    "$GTM_PANEL_TEST_BINARY" metrics-plan --state-file "$test_dir/panel-state.tsv" > "$test_dir/panel-metrics.nft"
    nft -c -f "$test_dir/panel-metrics.nft"
    nft -f "$test_dir/panel-metrics.nft"
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
    nft -j list table inet gtm_panel_metrics > "$test_dir/panel-counters.json"
    python3 - "$test_dir/panel-counters.json" <<'PY'
import json, sys
counters={entry['counter']['name']:entry['counter']['bytes'] for entry in json.load(open(sys.argv[1]))['nftables'] if 'counter' in entry}
assert counters['F000002_rx'] > 0 and counters['F000002_tx'] > 0, counters
PY
    nft delete table inet gtm_panel_metrics
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
    printf 'PASS: Go panel counters measure both directions without replacing forwarding rules.\n'
fi
# Rejected candidates must leave already-active forwarding intact.
nft -s list table inet gre_manager > "$test_dir/before-preflight"
saved_record=${GTM_RECORDS[0]}
GTM_RECORDS=("${saved_record/192.0.2.10/192.0.2.99}")
if gtm_preflight; then printf 'Invalid local bind passed preflight\n' >&2; exit 1; fi
nft -s list table inet gre_manager > "$test_dir/after-preflight"
cmp "$test_dir/before-preflight" "$test_dir/after-preflight"
GTM_RECORDS=("$saved_record")
# A native syntax-check failure must also preserve the active table.
if (gtm_nft_render() { printf 'invalid nft syntax\n'; }; gtm_preflight); then
    printf 'Invalid native config passed preflight\n' >&2; exit 1
fi
nft -s list table inet gre_manager > "$test_dir/after-syntax-preflight"
cmp "$test_dir/before-preflight" "$test_dir/after-syntax-preflight"
nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
GTM_RECORDS=()
gtm_nft_render | nft -f -
if nft list table inet gre_manager >/dev/null 2>&1; then printf 'Owned table survived without records\n' >&2; exit 1; fi

# Additional IPs: an all-addresses kernel forward accepts on every local IP,
# while an explicit bind still matches only its own address.
ip addr add 192.0.2.11/24 dev tm_in
GTM_RECORDS=($'F000004\tAll addresses\tnftables\tboth\t0.0.0.0\t28446\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1'
             $'F000005\tOne address\tnftables\ttcp\t192.0.2.11\t28447\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
gtm_preflight
gtm_nft_render | nft -f -
for address in 192.0.2.10 192.0.2.11; do
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$address" 28446
done
nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.11 28447 tcp
if nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28447 tcp 2>/dev/null; then
    printf 'An explicit bind forwarded another local address\n' >&2; exit 1
fi
# Removing balanced targets must not leave stale per-target chains behind.
GTM_RECORDS=($'F000006\tBalanced\tnftables\ttcp\t0.0.0.0\t28448\trandom\t1\tmasquerade\tany\t203.0.113.20:28001@1,203.0.113.21:28001@1\t1')
gtm_nft_render | nft -f -
ruleset=$(nft list table inet gre_manager)
if [[ $ruleset != *"chain b_F000006_tcp_1 "* ]]; then printf 'Balancing chain missing\n' >&2; exit 1; fi
GTM_RECORDS=($'F000006\tBalanced\tnftables\ttcp\t0.0.0.0\t28448\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1')
gtm_nft_render | nft -f -
ruleset=$(nft list table inet gre_manager)
if [[ $ruleset == *"chain b_F000006_"* ]]; then printf 'Stale balancing chain kept\n' >&2; exit 1; fi
if command -v iptables-restore >/dev/null; then
    GTM_RECORDS=($'F000007\tAll addresses\tiptables\ttcp\t0.0.0.0\t28449\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
    gtm_preflight
    gtm_iptables_apply 4
    for address in 192.0.2.10 192.0.2.11; do
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$address" 28449 tcp
    done
    GTM_RECORDS=()
    gtm_iptables_apply 4
fi
GTM_RECORDS=()
gtm_nft_render | nft -f -
ip addr del 192.0.2.11/24 dev tm_in
printf 'PASS: all-address kernel forwards work on additional IPs; explicit binds stay scoped.\n'

# IPv6 additional addresses and dual-stack listeners on one port.
ip -6 addr add 2001:db8:1::10/64 dev tm_in nodad
ip -6 addr add 2001:db8:1::11/64 dev tm_in nodad
ip -6 addr add 2001:db8:2::1/64 dev tm_out nodad
nsenter -t "$client_ns" -n ip -6 addr add 2001:db8:1::2/64 dev tm_client nodad
nsenter -t "$client_ns" -n ip -6 route add default via 2001:db8:1::10
nsenter -t "$backend_ns" -n ip -6 addr add 2001:db8:2::20/64 dev tm_backend nodad
nsenter -t "$backend_ns" -n ip -6 route add default via 2001:db8:2::1
sysctl -qw net.ipv6.conf.all.forwarding=1
printf '%s\n' $'F000012\tAll IPv4\tnftables\tboth\t0.0.0.0\t28454\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1' \
    $'F000013\tAll IPv6\tnftables\tboth\t::\t28454\tsingle\t1\tmasquerade\tany\t[2001:db8:2::20]:28001@1\t1' > "$test_dir/dual.tsv"
gtm_load_records "$test_dir/dual.tsv"
gtm_preflight
gtm_nft_render | nft -f -
for address in 192.0.2.10 2001:db8:1::10 2001:db8:1::11; do
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$address" 28454
done
if command -v ip6tables-restore >/dev/null; then
    GTM_RECORDS=($'F000014\tAll IPv6\tiptables\ttcp\t::\t28455\tsingle\t1\tmasquerade\tany\t[2001:db8:2::20]:28001@1\t1')
    gtm_preflight
    gtm_iptables_apply 6
    for address in 2001:db8:1::10 2001:db8:1::11; do
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$address" 28455 tcp
    done
    GTM_RECORDS=()
    gtm_iptables_apply 6
fi
# Per-protocol SNAT pools. Only sources assigned to the actual egress
# device are accepted. A failed preflight leaves working routes in place.
ip addr add 203.0.113.9/24 dev tm_out
pool_row=$'F000025\tPool\tnftables\tboth\t192.0.2.10\t28469\tsingle\t1\tpool:203.0.113.1,203.0.113.9\ttm_in\t203.0.113.20:28001@1\t1'
GTM_RECORDS=("$pool_row")
gtm_preflight
gtm_nft_render live > "$test_dir/pool.nft"
nft -f "$test_dir/pool.nft"
GTM_RECORDS=("${pool_row/203.0.113.9/192.0.2.10}")
if gtm_preflight; then exit 1; fi
for i in 1 2 3 4; do
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28469 both
done
if command -v conntrack >/dev/null; then
    for proto in tcp udp; do
        tracked=$(conntrack -L -p "$proto" --orig-port-dst 28469 2>/dev/null)
        for source in 203.0.113.1 203.0.113.9; do
            [[ $tracked == *"dst=$source "* ]] || exit 1
        done
    done
fi
ip addr del 203.0.113.9/24 dev tm_out
echo "PASS: nftables SNAT pool egress validation and TCP/UDP replies"
# Regression: a missing address during boot must not suppress other listeners.
(
    GTM_STATE=$test_dir/missing-pool.tsv
    healthy=$'F000027\tOther\tnftables\tboth\t192.0.2.10\t28474\troundrobin\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1,203.0.113.21:28001@1\t1'
    printf '%s\n%s\n' "$pool_row" "$healthy" > "$GTM_STATE"
    gtm_load_records
    if gtm_preflight; then exit 1; fi
    gtm_kernel_apply 2>"$test_dir/pool.log"
    grep -Eq 'Warning: .*F000025' "$test_dir/pool.log"
    rules=$(nft -t list table inet gre_manager)
    [[ $rules == *gtm-F000027* && $rules != *gtm-F000025* ]]
    gtm_forward_exclude F000027 2
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28474 both
    if gtm_snat_drift; then exit 1; fi
    ip addr add 203.0.113.9/24 dev tm_out
    gtm_snat_drift
    gtm_kernel_apply
    [[ $(nft -t list table inet gre_manager) == *gtm-F000025* ]]
    ip addr del 203.0.113.9/24 dev tm_out
    gtm_snat_drift
    gtm_kernel_apply
    [[ $(nft -t list table inet gre_manager) != *gtm-F000025* ]]
    : > "$test_dir/excluded.tsv"
    echo "PASS: isolated missing SNAT pool during boot, failover and refresh"
)
# Timed assignment is shared across protocols.
memory4=$'F000022\tMemory\tnftables\tboth\t192.0.2.10\t28468\troundrobin\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1,203.0.113.21:28001@1\t6\tstates=aa;roles=pp;ttl=5'
memory6=$'F000023\tMemory6\tnftables\tboth\t2001:db8:1::10\t28468\trandom\t1\tmasquerade\ttm_in\t[2001:db8:2::20]:28001@1,[2001:db8:2::21]:28001@1\t6\tstates=aa;roles=pb;ttl=60'
memory_apply() {
    gtm_nft_apply "$test_dir/memory.nft"
}
memory_probe() { nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$1" 28468 "${2:-both}"; }
# Regression: only the failed endpoint loses its leases, even across rejoin.
(
    GTM_RECORDS=("${memory4/ttl=5/ttl=300}" "$memory6")
    memory_apply
    name=$(nft -t list table inet gre_manager | awk '$1=="map" && $2~/^mem_F000022_/ {print $2}')
    nft "add element inet gre_manager $name { 192.0.2.4 : 203.0.113.20 . 28001, 192.0.2.5 : 203.0.113.21 . 28001 }"
    printf 'F000022\t203.0.113.20:28001@1,203.0.113.21:28001@1\t2\n' > "$test_dir/excluded.tsv"
    memory_apply
    kept=$(nft -nn list map inet gre_manager "$name")
    [[ $kept == *192.0.2.4* && $kept != *192.0.2.5* ]]
    : > "$test_dir/excluded.tsv"
    memory_apply
    kept=$(nft -nn list map inet gre_manager "$name")
    [[ $kept == *192.0.2.4* && $kept != *192.0.2.5* ]]
    # IPv6 has an address-only value and can include an explicit timeout.
    name6=$(nft -t list table inet gre_manager | awk '$1=="map" && $2~/^mem_F000023_/ {print $2}')
    memory_probe 2001:db8:1::10 tcp
    nft "add element inet gre_manager $name6 { 2001:db8:1::5 : 2001:db8:2::21 }"
    printf 'F000023\t[2001:db8:2::20]:28001@1,[2001:db8:2::21]:28001@1\t1\n' > "$test_dir/excluded.tsv"
    memory_apply
    kept=$(nft -nn list map inet gre_manager "$name6")
    [[ $kept != *2001:db8:1::2* && $kept == *2001:db8:1::5* ]]
    : > "$test_dir/excluded.tsv"
    memory_apply
    kept=$(nft -nn list map inet gre_manager "$name6")
    [[ $kept != *2001:db8:1::5* ]]
    echo "PASS: timed memory retains healthy assignments across loss and return"
)
GTM_RECORDS=("$memory4" "$memory6")
memory_apply
memory_probe 2001:db8:1::10
memory_probe 192.0.2.10
sleep 3
memory_probe 192.0.2.10 udp
sleep 3
# A new UDP tuple extended the original TCP choice.
nft list table inet gre_manager | grep '192.0.2.2 .*expires.*203.0.113.20'
counts=$(gtm_api forward-counters F000022)
grep -Fxq $'flows\ttcp\t0\t1' <<< "$counts"
grep -Fxq $'flows\tudp\t0\t2' <<< "$counts"
sleep 3
nsenter -t "$backend_ns" -n ip addr add 203.0.113.21/24 dev tm_backend
memory_probe 192.0.2.10 tcp
memory_probe 192.0.2.10 tcp
# An expired timer advances the rotation exactly once, and the second
# destination survives a repeat lookup and a rebuild with a renamed rule.
grep -Fxq $'flows\ttcp\t1\t2' <<< "$(gtm_api forward-counters F000022)"
swapped=${memory4/203.0.113.20:28001@1,203.0.113.21:28001@1/203.0.113.21:28001@1,203.0.113.20:28001@1}
GTM_RECORDS=("${swapped/Memory/Renamed}" "$memory6")
memory_apply
nft list table inet gre_manager | grep '192.0.2.2 .*expires.*203.0.113.21'
memory_probe 192.0.2.10 tcp
grep -Fxq $'flows\ttcp\t0\t1' <<< "$(gtm_api forward-counters F000022)"
nft list table inet gre_manager | grep '192.0.2.2 .*expires.*203.0.113.21'
nft list table inet gre_manager | grep '2001:db8:1::2 .*expires.*2001:db8:2::20'
# Verify counts and clearing in isolation. The saved row must still match.
(
    gtm_load_records() { :; }
    gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
    rev=$(printf '%s' "${GTM_RECORDS[0]}" | sha256sum); rev=${rev:0:64}
    memory_usage() {
        local name capacity n
        IFS=$'\t' read -r name capacity < <(gtm_api memory-info "$@") || return 1
        n=$(nft -nn list map inet gre_manager "$name" | awk '{n+=gsub(/ expires /,"")} END {print n+0}') || return 1
        if [[ -n ${GTM_MAP_TEST_BINARY:-} ]]; then
            GTM_TEST_NFT_MAP=$name GTM_TEST_NFT_COUNT=$n "$GTM_MAP_TEST_BINARY" -test.run '^TestMapCountNamespace$' >&2 || return 1
        fi
        printf '%d\t%d\n' "$n" "$capacity"
    }
    rev6=$(printf '%s' "$memory6" | sha256sum); rev6=${rev6:0:64}
    [[ $(memory_usage F000022 "$rev") == $'1\t131072' ]]
    if gtm_api memory-clear F000022 "$rev6"; then exit 1; fi
    counters=$(gtm_api forward-counters F000022)
    grep -q '^epoch' <<< "$counters"
    printf '%s\n%s\n' "${GTM_RECORDS[0]}" "${GTM_RECORDS[0]}" | gtm_api update | grep -Fxq unchanged
    [[ $(gtm_api forward-counters F000022) == "$counters" ]]
    gtm_api memory-clear F000022 "$rev"
    [[ $(memory_usage F000022 "$rev") == $'0\t131072' ]]
    [[ $(memory_usage F000023 "$rev6") == $'1\t131072' ]]
    GTM_RECORDS=("$memory4;cap=8192" "$memory6")
    memory_apply
    memory_probe 192.0.2.10 both
    rev=$(printf '%s' "${GTM_RECORDS[0]}" | sha256sum); rev=${rev:0:64}
    [[ $(memory_usage F000022 "$rev") == $'1\t8192' ]]
    if command -v conntrack >/dev/null; then
        gtm_api forward-active F000022 "$rev" | awk '$1=="active"{n+=$5} END{exit n<1}'
        if gtm_api pool-reset F000022 "$rev6" 0 udp; then exit 1; fi
        if gtm_api pool-reset F000022 "$rev" 3 udp; then exit 1; fi
        gtm_api pool-reset F000022 "$rev" 0 udp | grep -E '^Cleared [1-9]'
        gtm_api forward-active F000022 "$rev" | awk '$1=="active"{udp+=$7; tcp+=$6} END{exit udp!=0 || tcp<1}'
        [[ $(memory_usage F000022 "$rev") == $'1\t8192' ]]
        echo "PASS: revision-bound UDP reset preserved TCP and timed memory"
    fi
    echo "PASS: scoped timed map count, resize and clear"
)
# A metadata-only group link keeps the timed map and shares endpoints
# with a stable member. A maintenance window leaves only the second endpoint.
(
    group_a=${memory4/$'\t6\t'/$'\t7\t'}$'\tDE'
    group_b=$'F000026\tSecond\tnftables\ttcp\t192.0.2.10\t28473\tstable\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1,203.0.113.21:28001@1\t7\t-\tDE'
    GTM_RECORDS=("$memory4" "$memory6")
    memory_apply
    memory_probe 192.0.2.10 tcp
    GTM_RECORDS=("$group_a" "$group_b" "$memory6")
    memory_apply
    nft list table inet gre_manager | grep '192.0.2.2 .*expires.*203.0.113.'
    GTM_RECORDS=("${group_a/states=aa/states=da}@0:1800000000:1800000600" "${group_b/$'\t-\t'/$'\tstates=da\t'}@0:1800000000:1800000600" "$memory6")
    memory_apply
    memory_probe 192.0.2.10 tcp
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28473 tcp
    for member in F000022 F000026; do
        grep -Fxq $'flows\ttcp\t1\t1' <<< "$(gtm_api forward-counters "$member")"
    done
    echo "PASS: shared group, preserved timed assignment and drained destination"
)
# Changing the active set invalidates only that listener. A backup is
# selectable once all primaries are excluded, and retires upon recovery.
GTM_RECORDS=("${memory4/roles=pp/roles=pb}" "$memory6")
memory_apply
memory_probe 192.0.2.10 tcp
grep -Fxq $'flows\ttcp\t0\t1' <<< "$(gtm_api forward-counters F000022)"
printf 'F000022\t203.0.113.20:28001@1,203.0.113.21:28001@1\t1\n' > "$test_dir/excluded.tsv"
memory_apply
memory_probe 192.0.2.10 tcp
grep -Fxq $'flows\ttcp\t1\t1' <<< "$(gtm_api forward-counters F000022)"
: > "$test_dir/excluded.tsv"
memory_apply
memory_probe 192.0.2.10 tcp
grep -Fxq $'flows\ttcp\t0\t1' <<< "$(gtm_api forward-counters F000022)"
[[ $(nft -t list table inet gre_manager | grep -c 'map mem_') == 2 ]]
GTM_RECORDS=("${memory4/roles=pp/roles=pb}")
memory_apply
[[ $(nft -t list table inet gre_manager | grep -c 'map mem_') == 1 ]]
# Exercise a full map without generating 131072 clients. The second source
# must still reach a backend, and the stored first choice must survive.
gtm_nft_render | sed 's/size 131072/size 1/' | nft -f -
memory_probe 192.0.2.10 tcp
nsenter -t "$client_ns" -n ip addr add 192.0.2.3/24 dev tm_client
nsenter -t "$client_ns" -n python3 - <<'PY'
import socket
with socket.create_connection(('192.0.2.10', 28468), timeout=3, source_address=('192.0.2.3', 0)) as sock:
    sock.sendall(b'\x00\x00\x00\x04full')
    assert sock.makefile('rb').read(8) == b'tcp:full'
PY
nsenter -t "$client_ns" -n ip addr del 192.0.2.3/24 dev tm_client
nft list table inet gre_manager | grep '192.0.2.2 .*expires.*203.0.113.20'
if nft list table inet gre_manager | grep -q '192.0.2.3 .*expires'; then exit 1; fi
printf 'PASS: timed IPv4/IPv6 memory, expiry, refresh, reapply, backup takeover, recovery and map cleanup.\n'

# Real stable maps. Two literal backend addresses share the echo server.
# Both protocols must choose the same chain, even after a reorder.
nsenter -t "$backend_ns" -n ip -6 addr add 2001:db8:2::21/64 dev tm_backend nodad
nsenter -t "$client_ns" -n ip -6 addr add 2001:db8:1::3/64 dev tm_client nodad
for strategy in stable stable64; do
    bind=192.0.2.10
    left=203.0.113.20:28001@1 right=203.0.113.21:28001@1
    if [[ $strategy == stable64 ]]; then
        bind=2001:db8:1::10
        left='[2001:db8:2::20]:28001@1' right='[2001:db8:2::21]:28001@1'
    fi
    for order in "$left,$right" "$right,$left"; do
        GTM_RECORDS=($'F000021\tStable\tnftables\tboth\t'"$bind"$'\t28462\t'"$strategy"$'\t1\tmasquerade\ttm_in\t'"$order"$'\t1')
        gtm_nft_render > "$test_dir/rules.nft"
        nft -f "$test_dir/rules.nft"
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$bind" 28462
        if [[ $strategy == stable64 ]]; then
            nsenter -t "$client_ns" -n python3 - <<'PY'
import socket
for source in ['2001:db8:1::2','2001:db8:1::3']:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.bind((source,0))
        sock.sendto(b'check', ('2001:db8:1::10',28462))
        assert sock.recv(64) == b'udp:check'
PY
        fi
        counts=$(gtm_api forward-counters F000021)
        awk -F '\t' '$1=="flows" {f+=$4} $1=="bytes" && $3=="saddr" {b+=$6} $1=="bytes" && $3=="daddr" {o+=$6} END {exit !(f>=2 && b>0 && o>0)}' <<< "$counts" || { printf 'Missing counters: %s\n' "$counts" >&2; exit 1; }
        winner=$(nft -j list table inet gre_manager | python3 -c '
import json,sys
hits={r["chain"] for item in json.load(sys.stdin)["nftables"]
      if (r:=item.get("rule")) and r["chain"].startswith("b_F000021_")
      and any(x.get("counter",{}).get("packets") for x in r["expr"])}
assert len(hits)==2 and len({name[-1] for name in hits})==1,hits
print(hits.pop()[-1])')
        if [[ $order == "$left,$right" ]]; then previous=$winner; else [[ $winner != "$previous" ]]; fi
        GTM_RECORDS=("${GTM_RECORDS[0]%$'\t1'}"$'\t6\tstates=aa;roles=pp;ttl=0;seed=4294967295;swap=512')
        gtm_nft_render > "$test_dir/rotated.nft"
        grep -q 'seed 4294967295 vmap' "$test_dir/rotated.nft"
        nft -f "$test_dir/rotated.nft"
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client "$bind" 28462
        echo "PASS: persistent hash seed and partial slot rotation for $strategy"
    done
done
nsenter -t "$backend_ns" -n ip addr del 203.0.113.21/24 dev tm_backend
nsenter -t "$backend_ns" -n ip -6 addr del 2001:db8:2::21/64 dev tm_backend
nsenter -t "$client_ns" -n ip -6 addr del 2001:db8:1::3/64 dev tm_client
printf 'PASS: stable IPv4 and IPv6 /64 keep the same TCP and UDP exit after reorder.\n'

GTM_RECORDS=()
gtm_nft_render | nft -f -
sysctl -qw net.ipv6.conf.all.forwarding=0
printf 'PASS: IPv6 additional addresses forward; IPv4 and IPv6 share a port.\n'

# An additional IP with its own gateway (source policy routing). Upstream
# anti-spoofing is modelled by strict rp_filter in the client namespace: a reply
# from 198.51.100.10 is accepted only through that address's own link.
ip link add tm_in2 type veth peer name tm_client2
ip link set tm_client2 netns "$client_ns"
ip addr add 198.51.100.10/24 dev tm_in2
ip link set tm_in2 up
nsenter -t "$client_ns" -n ip link set lo up
nsenter -t "$client_ns" -n ip addr add 100.64.0.5/32 dev lo
nsenter -t "$client_ns" -n ip addr add 198.51.100.2/24 dev tm_client2
nsenter -t "$client_ns" -n ip link set tm_client2 up
nsenter -t "$client_ns" -n ip route add 198.51.100.10/32 dev tm_client2 src 100.64.0.5
for key in all tm_client tm_client2; do nsenter -t "$client_ns" -n sysctl -qw "net.ipv4.conf.$key.rp_filter=1"; done
for key in all tm_in tm_in2; do sysctl -qw "net.ipv4.conf.$key.rp_filter=2"; done
ip route add default via 192.0.2.2 dev tm_in
ip rule add pref 1000 from 198.51.100.10 lookup 100
ip route add default via 198.51.100.2 dev tm_in2 table 100
saved_state=$GTM_STATE GTM_STATE=$test_dir/policy.tsv
for engine in nftables iptables; do
    [[ $engine == nftables ]] || command -v iptables-restore >/dev/null || continue
    printf '%s\n' $'F000015\tAll addresses\t'"$engine"$'\ttcp\t0.0.0.0\t28456\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1' \
        $'F000016\tMain only\t'"$engine"$'\ttcp\t192.0.2.10\t28457\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1' > "$GTM_STATE"
    gtm_load_records
    gtm_preflight
    gtm_kernel_apply >/dev/null
    [[ $(ip rule show) == *"31001:"*"from all fwmark 0x1000000/0xf000000 lookup 100"* ]] || { printf 'Return rule missing (%s)\n' "$engine" >&2; exit 1; }
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 198.51.100.10 28456 tcp
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28456 tcp
    # Without the owned rule, replies leave through the main gateway and are dropped.
    ip rule del pref 31001 fwmark 0x1000000/0xf000000 lookup 100
    if nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 198.51.100.10 28456 tcp 2>/dev/null; then
        printf 'Policy-routed address worked without its return rule (%s)\n' "$engine" >&2; exit 1
    fi
    gtm_kernel_apply >/dev/null
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 198.51.100.10 28456 tcp
done
sysctl -qw net.ipv4.conf.tm_in2.rp_filter=1
report=$(gtm_doctor_addresses)
sysctl -qw net.ipv4.conf.tm_in2.rp_filter=2
for expected in '198.51.100.10 on tm_in2 / table 100 / return rule active' 'Strict rp_filter drops forwarded flows that enter on tm_in2' 'F000016 listens only on 192.0.2.10; 2 other local IPv4 address(es) are not forwarded.'; do
    [[ $report == *"$expected"* ]] || { printf 'Doctor report lacks: %s\n%s\n' "$expected" "$report" >&2; exit 1; }
done
: > "$GTM_STATE"
gtm_kernel_apply >/dev/null
[[ $(ip rule show) != *0xf000000* ]] || { printf 'Owned return rule survived without records\n' >&2; exit 1; }
[[ $(ip rule show) == *"from 198.51.100.10 lookup 100"* ]] || { printf 'Foreign policy rule was removed\n' >&2; exit 1; }
ip rule del pref 1000 from 198.51.100.10 lookup 100
ip route flush table 100
ip route del default via 192.0.2.2 dev tm_in
ip link del tm_in2
for key in all tm_client; do nsenter -t "$client_ns" -n sysctl -qw "net.ipv4.conf.$key.rp_filter=0"; done
GTM_STATE=$saved_state
printf 'PASS: replies for an additional IP with its own gateway follow its routing table.\n'

# Maintenance: reapplying rules keeps established flows; a flow reset clears
# only the selected forward's DNAT entries.
if command -v conntrack >/dev/null; then
    saved_state=$GTM_STATE GTM_STATE=$test_dir/flows.tsv
    printf '%s\n' $'F000017\tReset me\tnftables\ttcp\t0.0.0.0\t28458\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1' \
        $'F000018\tKeep me\tnftables\ttcp\t192.0.2.10\t28459\tsingle\t1\tmasquerade\tany\t203.0.113.20:28001@1\t1' > "$GTM_STATE"
    gtm_load_records
    gtm_preflight
    gtm_kernel_apply >/dev/null
    hold='import socket, sys, time
held = [socket.create_connection((sys.argv[1], int(sys.argv[2]))) for _ in range(int(sys.argv[3]))]
time.sleep(30)'
    nsenter -t "$client_ns" -n python3 -c "$hold" 192.0.2.10 28458 2 & hold_reset=$!
    nsenter -t "$client_ns" -n python3 -c "$hold" 192.0.2.10 28459 1 & hold_keep=$!
    flows() { conntrack -L -p tcp --orig-port-dst "$1" 2>/dev/null | grep -c ESTABLISHED || true; }
    for _ in $(seq 50); do [[ $(flows 28458) == 2 && $(flows 28459) == 1 ]] && break; sleep 0.1; done
    [[ $(flows 28458) == 2 && $(flows 28459) == 1 ]] || { printf 'Held flows missing: %s/%s\n' "$(flows 28458)" "$(flows 28459)" >&2; exit 1; }
    gtm_kernel_apply >/dev/null
    [[ $(flows 28458) == 2 && $(flows 28459) == 1 ]] || { printf 'Rule refresh dropped established flows\n' >&2; exit 1; }
    pressure=$(gtm_api snat-pressure F000017)
    awk -F '\t' '$1=="tcp" && $2=="203.0.113.20" && $3==28001 && $4=="203.0.113.1" && $5>=3 {seen=1} END {exit !seen}' <<< "$pressure" || { printf 'SNAT group missing: %s\n' "$pressure" >&2; exit 1; }
    [[ $pressure != *192.0.2.2* ]] || exit 1
    [[ $(gtm_api conntrack-events) == *insert_failed=* ]] || exit 1
    printf 'PASS: scoped SNAT pressure includes shared translated ports without exposing client IPs.\n'
    result=$(gtm_flows_reset F000017)
    [[ $result == 'Cleared 2 tracked flow(s) for F000017;'* ]] || { printf 'Unexpected reset result: %s\n' "$result" >&2; exit 1; }
    [[ $(flows 28458) == 0 && $(flows 28459) == 1 ]] || { printf 'Flow reset touched other forwards: %s/%s\n' "$(flows 28458)" "$(flows 28459)" >&2; exit 1; }
    kill "$hold_reset" "$hold_keep" 2>/dev/null || true
    wait "$hold_reset" "$hold_keep" 2>/dev/null || true
    : > "$GTM_STATE"
    gtm_kernel_apply >/dev/null
    GTM_STATE=$saved_state
    printf 'PASS: rule refresh keeps established flows; flow reset clears only the selected forward.\n'
else
    printf 'SKIP: conntrack CLI unavailable; flow reset fixture not run.\n'
fi

# Health failover: a runtime exclusion sends every new connection of a
# balanced forward to the live destination; clearing it restores the spread.
saved_state=$GTM_STATE GTM_STATE=$test_dir/failover.tsv
printf '%s\n' $'F000019\tPool\tnftables\ttcp\t192.0.2.10\t28460\troundrobin\t1\tmasquerade\tany\t203.0.113.20:28001@1,203.0.113.20:28009@1\t1' > "$GTM_STATE"
gtm_load_records
gtm_preflight
gtm_kernel_apply >/dev/null
failed=0
for _ in 1 2 3 4; do nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28460 tcp 2>/dev/null || ((failed+=1)); done
((failed == 2)) || { printf 'Round robin should reach the dead destination twice, failed %d\n' "$failed" >&2; exit 1; }
result=$(gtm_forward_exclude F000019 2)
[[ $result == *'Destinations 2 of F000019 receive no new flows'* ]] || { printf 'Unexpected exclusion result: %s\n' "$result" >&2; exit 1; }
for _ in 1 2 3 4; do nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28460 tcp; done
packets=$(nft -j list chain inet gre_manager b_F000019_tcp_0 | python3 -c 'import json,sys; print(sum(e["counter"]["packets"] for i in json.load(sys.stdin)["nftables"] if "rule" in i for e in i["rule"]["expr"] if "counter" in e))')
((packets >= 4)) || { printf 'Destination counter did not count new connections: %s\n' "$packets" >&2; exit 1; }
# A reordered and reweighted list must keep the failed endpoint out even
# before the next probe, and reject a delayed result for the previous order.
sed -i 's/203.0.113.20:28001@1,203.0.113.20:28009@1/203.0.113.20:28009@2,203.0.113.20:28001@2/' "$GTM_STATE"
gtm_kernel_apply >/dev/null
if gtm_forward_exclude F000019 2 '203.0.113.20:28001@1,203.0.113.20:28009@1' 2>/dev/null; then
    printf 'Accepted stale failover positions\n' >&2; exit 1
fi
for _ in 1 2 3 4; do nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28460 tcp; done
gtm_forward_exclude F000019 1 '203.0.113.20:28009@2,203.0.113.20:28001@2' >/dev/null
gtm_forward_exclude F000019 - >/dev/null
[[ ! -s $(gtm_exclusions_file) ]] || { printf 'Exclusion survived the restore\n' >&2; exit 1; }
failed=0
for _ in 1 2 3 4; do nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28460 tcp 2>/dev/null || ((failed+=1)); done
((failed == 2)) || { printf 'Restoring the destination did not restore the spread (%d failures)\n' "$failed" >&2; exit 1; }
: > "$GTM_STATE"
gtm_kernel_apply >/dev/null
GTM_STATE=$saved_state
printf 'PASS: failover keeps new connections off an excluded destination; per-destination counters count them.\n'

# Same UDP tuple across three atomic applies. Draining preserves its mapping.
# A new socket must reach the other (unserved) port. Pause then blocks the
# held tuple too, and resuming the target restores it without a global reset.
pool=$'F000020\tMaintenance\tnftables\tboth\t192.0.2.10\t28461\tstable\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1,203.0.113.20:28009@1\t5\tstates='
GTM_RECORDS=("${pool}ad")
gtm_nft_render > "$test_dir/rules.nft"
nft -f "$test_dir/rules.nft"
nsenter -t "$client_ns" -n python3 tests/maintenance_probe.py "$test_dir" &
held=$!
for state in da oa ad; do
    for _ in {1..120}; do [[ -f $test_dir/ready-$state ]] && break; sleep 0.05; done
    [[ -f $test_dir/ready-$state ]] || exit 1
    GTM_RECORDS=("$pool$state")
    gtm_nft_render > "$test_dir/rules.nft"
    nft -f "$test_dir/rules.nft"
    touch "$test_dir/applied-$state"
done
wait "$held"
printf 'PASS: draining keeps established UDP, pause blocks it and resume restores it.\n'

# Real GRE encapsulation using the retained key/address/MTU contracts.
ip tunnel add gre10 mode gre local 203.0.113.1 remote 203.0.113.20 key 10
nsenter -t "$backend_ns" -n ip tunnel add gre-out-10 mode gre local 203.0.113.20 remote 203.0.113.1 key 10
ip address add 10.0.10.1/30 dev gre10
nsenter -t "$backend_ns" -n ip address add 10.0.10.2/30 dev gre-out-10
ip link set gre10 mtu 1430 up
nsenter -t "$backend_ns" -n ip link set gre-out-10 mtu 1430 up
GTM_RECORDS=($'F000010\tGRE packet test\tnftables\tboth\t192.0.2.10\t28445\tsingle\t1\tmasquerade\ttm_in\t10.0.10.2:28001@1\t1')
gtm_preflight
gtm_nft_render | nft -f -
python3 tests/packet_probe.py mss gre10 10.0.10.2 1390 & capture_pid=$!
sleep 0.2
nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28445 tcp 131072
wait "$capture_pid"; capture_pid=''
# A peer advertising a smaller MSS must never have it increased by the rule.
python3 tests/packet_probe.py mss gre10 10.0.10.2 1200 & capture_pid=$!
sleep 0.2
nsenter -t "$client_ns" -n env GTM_TEST_TCP_MSS=1200 python3 tests/packet_probe.py client 192.0.2.10 28445 tcp 131072
wait "$capture_pid"; capture_pid=''
nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28445 udp 1200
GTM_RECORDS=()
gtm_nft_render | nft -f -
ip link del gre10
nsenter -t "$backend_ns" -n ip link del gre-out-10

if command -v iptables-restore >/dev/null; then
    GTM_RECORDS=($'F000001\tKernel forward\tiptables\tboth\t192.0.2.10\t443\trandom\t1\tmasquerade\tany\t203.0.113.20:443@3,203.0.113.21:8443@1\t1')
    gtm_iptables_apply 4
    gtm_iptables_apply 4
    [[ $(iptables -t nat -S PREROUTING | grep -c -- '-j GTM_PRE') == 1 ]]
    [[ $(iptables -t nat -S GTM_PRE | grep -c -- '-j DNAT') == 4 ]]
    GTM_RECORDS=()
    gtm_iptables_apply 4
    if iptables -t nat -S GTM_PRE | grep -q -- '-j DNAT'; then printf 'Owned iptables DNAT kept\n' >&2; exit 1; fi
    GTM_RECORDS=($'F000003\tPacket test\tiptables\tboth\t192.0.2.10\t28444\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
    gtm_preflight
    gtm_iptables_apply 4
    iptables -P FORWARD DROP
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28444
    # The packet path reads iptables-save counters (new flows and both directions).
    path=$(gtm_path_iptables F000003 4)
    awk -F '\t' '$2 == "new" && $4 > 0 {n = 1} $2 == "out" && $3 == "203.0.113.20" && $4 > 0 {o = 1} $2 == "back" && $3 == "203.0.113.20" && $4 > 0 {b = 1} END {exit !(n && o && b)}' <<< "$path" || { printf 'iptables packet path counters missing:\n%s\n' "$path" >&2; exit 1; }
    printf 'PASS: the live packet path reads real iptables counters in both directions.\n'
    [[ $(stray_round 28444) == '0 0' ]] || { cat "$test_dir/hold.log" >&2; printf 'An INVALID segment of an iptables forward caused a reset or broke the connection\n' >&2; exit 1; }
    iptables -t mangle -S GTM_INV | grep -q -- '-s 203.0.113.20/32 -p tcp -m tcp --sport 28001 -m conntrack --ctstate INVALID' \
        || { printf 'The iptables INVALID drop is missing\n' >&2; exit 1; }
    printf 'PASS: iptables forwards drop INVALID segments instead of resetting them.\n'
    GTM_RECORDS=()
    gtm_iptables_apply 4
    iptables -P FORWARD ACCEPT
    # Docker/UFW: an iptables FORWARD DROP policy must not silently block an
    # nftables forward; the owned iptables accept carries its flows.
    GTM_RECORDS=($'F000004\tDocker policy\tnftables\tboth\t192.0.2.10\t28446\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
    gtm_preflight
    gtm_nft_render | nft -f -
    gtm_iptables_apply 4
    iptables -P FORWARD DROP
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28446
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28446 udp
    GTM_RECORDS=()
    gtm_nft_render | nft -f -
    gtm_iptables_apply 4
    iptables -P FORWARD ACCEPT
    # UFW may keep its FORWARD DROP in iptables-legacy while "iptables" is the
    # nf_tables variant. Packets traverse both, so both need the owned accept.
    if iptables -V | grep -q nf_tables && command -v iptables-legacy-restore >/dev/null && iptables-legacy -P FORWARD DROP 2>/dev/null; then
        GTM_RECORDS=($'F000005\tLegacy UFW policy\tnftables\tboth\t192.0.2.10\t28447\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1')
        gtm_preflight
        gtm_nft_render | nft -f -
        gtm_iptables_apply 4
        iptables-legacy -C FORWARD -j GTM_FWD
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28447
        # A firewall reload flushes the legacy hook; the refresh check sees it.
        iptables-legacy -D FORWARD -j GTM_FWD
        gtm_forward_guard_missing
        gtm_iptables_apply 4
        if gtm_forward_guard_missing; then printf 'Legacy forward accept not restored\n' >&2; exit 1; fi
        GTM_RECORDS=()
        gtm_nft_render | nft -f -
        gtm_iptables_apply 4
        iptables-legacy -P FORWARD ACCEPT
        printf 'PASS: an iptables-legacy FORWARD DROP gets the owned accept.\n'
    fi
fi

if command -v haproxy >/dev/null; then
    line=$'F000001\tChecked failover\thaproxy\ttcp\t0.0.0.0\t28443\tfailover\t1\tpreserve\tany\t203.0.113.20:28002@1,203.0.113.20:28001@1\t2\tidle=86400;tunnel=86400;fin=30;retries=2'
    gtm_record_validate "$line"
    gtm_relay_loop_check
    gtm_haproxy_render > "$test_dir/haproxy.conf"
    haproxy -c -f "$test_dir/haproxy.conf"
    if command -v systemd-analyze >/dev/null; then
        gtm_haproxy_unit "$(command -v haproxy)" "$test_dir/haproxy.conf" F000001 > "$test_dir/gtm-F000001.service"
        systemd-analyze verify --man=no "$test_dir/gtm-F000001.service"
    fi
    haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
    listening 28443
    python3 tests/packet_probe.py client 127.0.0.1 28443 tcp
    if command -v socat >/dev/null; then
        old_worker=$(gtm_haproxy_pid F000001)
        gtm_haproxy_status F000001
        python3 tests/haproxy_probe.py hold 28443 "$test_dir/held-ready" "$test_dir/held-proceed" & held_pid=$!
        for attempt in {1..40}; do [[ ! -f $test_dir/held-ready ]] || break; sleep 0.05; done
        [[ -f $test_dir/held-ready ]]
        H_IDLE=7200; gtm_haproxy_render > "$test_dir/haproxy.conf"
        haproxy -c -f "$test_dir/haproxy.conf"
        kill -USR2 "$relay_pid"
        (systemctl() { [[ $1 == is-active ]]; }; gtm_haproxy_wait F000001 "$old_worker")
        touch "$test_dir/held-proceed"
        wait "$held_pid"; held_pid=''
        python3 tests/packet_probe.py client 127.0.0.1 28443 tcp
    fi
    kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    # The data port is reachable, but the separate application probe is 503.
    # Changing its readiness must affect new connections without changing data bytes.
    nsenter -t "$backend_ns" -n python3 tests/http_health_probe.py "$test_dir/http-ready" > "$test_dir/http-health.log" 2>&1 & health_pid=$!
    line=$'F000001\tHTTP readiness\thaproxy\ttcp\t0.0.0.0\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28001@1\t2\tcheck_mode=http;check_port=28004;check_path=/ready/live;check_host=health.example.com;check_status=204;check_interval=1;check_fall=1;check_rise=1;check_timeout=1'
    gtm_record_validate "$line"
    gtm_haproxy_render > "$test_dir/haproxy.conf"
    haproxy -c -f "$test_dir/haproxy.conf"
    haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
    # A refused connection during worker startup is not a failed health check.
    listening 28443
    # Health checks run every second; a loaded host may need a few rounds.
    for attempt in {1..50}; do
        python3 tests/packet_probe.py client 127.0.0.1 28443 tcp > "$test_dir/http-unready.log" 2>&1 || break
        sleep 0.2
    done
    if python3 tests/packet_probe.py client 127.0.0.1 28443 tcp > "$test_dir/http-unready.log" 2>&1; then
        printf 'HTTP readiness incorrectly accepted an unhealthy application.\n' >&2; exit 1
    fi
    touch "$test_dir/http-ready"
    for attempt in {1..50}; do
        if python3 tests/packet_probe.py client 127.0.0.1 28443 tcp > "$test_dir/http-ready.log" 2>&1; then break; fi
        sleep 0.2
    done
    python3 tests/packet_probe.py client 127.0.0.1 28443 tcp
    rm "$test_dir/http-ready"
    for attempt in {1..50}; do
        python3 tests/packet_probe.py client 127.0.0.1 28443 tcp > "$test_dir/http-unready.log" 2>&1 || break
        sleep 0.2
    done
    if python3 tests/packet_probe.py client 127.0.0.1 28443 tcp > "$test_dir/http-unready.log" 2>&1; then exit 1; fi
    kill "$relay_pid" "$health_pid"; wait "$relay_pid" || true; wait "$health_pid" || true; relay_pid=''; health_pid=''
    printf 'PASS: HTTP readiness rejects reachable-but-unhealthy targets and recovers without changing TCP data.\n'
    # Real exact Host/path, SNI passthrough and TLS termination routing.
    mkdir -m 700 "$test_dir/certificates"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$test_dir/route.key" -out "$test_dir/route.crt" -subj /CN=route-b.test -addext subjectAltName=DNS:route-b.test,DNS:route-a.test -days 1 > "$test_dir/route-cert.log" 2>&1
    cat "$test_dir/route.crt" "$test_dir/route.key" > "$test_dir/certificates/test.pem"
    chmod 600 "$test_dir/certificates/test.pem"
    nsenter -t "$backend_ns" -n python3 tests/routing_probe.py serve "$test_dir/route.crt" "$test_dir/route.key" > "$test_dir/routing-server.log" 2>&1 & routing_pid=$!
    # HTTPServer may still be resolving its name under load. The last
    # listener starts only once both HTTP and both TLS sockets have bound.
    for attempt in {1..100}; do
        if nsenter -t "$backend_ns" -n ss -Hltn "sport = :28008" | grep -q .; then break; fi
        kill -0 "$routing_pid" || exit 1
        sleep .1
    done
    nsenter -t "$backend_ns" -n ss -Hltn "sport = :28008" | grep -q . || { echo 'Routing fixture did not start' >&2; exit 1; }
    for routing_mode in http sni https; do
        route_cert=-; route_path=/special; target_a=28005; target_b=28006; request_mode=http
        if [[ $routing_mode == sni ]]; then route_path=-; target_a=28007; target_b=28008; request_mode=https; fi
        if [[ $routing_mode == https ]]; then route_cert=test; request_mode=https; fi
        line=$'F000001\tApplication routing\thaproxy\ttcp\t0.0.0.0\t28443\troundrobin\t1\tpreserve\tany\t'
        line+="203.0.113.20:$target_a@1,203.0.113.20:$target_b@1"$'\t4\tconnect=5\t'"1|$routing_mode|$route_cert|route-b.test~$route_path~2"
        gtm_record_validate "$line"
        if [[ $routing_mode == https ]]; then (GTM_CONFIG_DIR=$test_dir; gtm_haproxy_certificate >/dev/null); fi
        (GTM_CONFIG_DIR=$test_dir; gtm_haproxy_render) > "$test_dir/haproxy.conf"
        haproxy -c -f "$test_dir/haproxy.conf"
        haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
        listening 28443
        python3 tests/routing_probe.py client "$request_mode" 28443 route-b.test /special/child B "$test_dir/route.crt"
        kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    done
    # Source-IP memory affinity must keep repeated IPv4 connections on one target.
    line=$'F000001\tRemember clients\thaproxy\ttcp\t0.0.0.0\t28443\troundrobin\t1\tpreserve\tany\t203.0.113.20:28005@1,203.0.113.20:28006@1\t2\tstick=source;stick_size=1024;stick_expire=60'
    gtm_record_validate "$line"; gtm_haproxy_render > "$test_dir/haproxy.conf"
    haproxy -c -f "$test_dir/haproxy.conf"
    haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
    listening 28443
    affinity_target=$(python3 tests/routing_probe.py client http 28443 route-a.test / 'A|B' "$test_dir/route.crt")
    for attempt in {1..5}; do python3 tests/routing_probe.py client http 28443 route-a.test / "$affinity_target" "$test_dir/route.crt"; done
    kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    printf 'PASS: bounded source-IP affinity preserves the selected target across new connections.\n'
    line=${line/$'\t0.0.0.0\t'/$'\t::\t'}
    gtm_record_validate "$line"; gtm_haproxy_render > "$test_dir/haproxy.conf"
    haproxy -c -f "$test_dir/haproxy.conf"
    haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
    listening 28443
    affinity_target=$(python3 tests/routing_probe.py client http 28443 route-a.test / 'A|B' "$test_dir/route.crt" ::1)
    for attempt in {1..3}; do python3 tests/routing_probe.py client http 28443 route-a.test / "$affinity_target" "$test_dir/route.crt" ::1; done
    kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    printf 'PASS: bounded source-IP affinity supports IPv6 clients.\n'

    kill "$routing_pid"; wait "$routing_pid" || true; routing_pid=''
    printf 'PASS: exact Host/path routing, SNI passthrough and verified HTTPS termination.\n'
    nsenter -t "$backend_ns" -n python3 tests/haproxy_probe.py server 192.0.2.2 > "$test_dir/proxy-server.log" 2>&1 & proxy_server_pid=$!
    sleep 0.2
    for proxy_version in v1 v2; do
        line=$'F000001\tPROXY metadata\thaproxy\ttcp\t192.0.2.10\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28003@1\t2\tproxy='
        line+="$proxy_version;check_interval=1;slowstart=2;server_maxconn=20;idle=86400;log=errors"
        gtm_record_validate "$line"
        gtm_haproxy_render > "$test_dir/haproxy.conf"
        haproxy -c -f "$test_dir/haproxy.conf"
        haproxy -W -db -f "$test_dir/haproxy.conf" > "$test_dir/haproxy.log" 2>&1 & relay_pid=$!
        listening 28443
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443 tcp
        kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    done
    kill "$proxy_server_pid"; wait "$proxy_server_pid" || true; proxy_server_pid=''
fi

if command -v realm >/dev/null; then
    line=$'F000001\tRealm test\trealm\tboth\t0.0.0.0\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28001@1\t1'
    gtm_record_validate "$line"
    gtm_relay_loop_check
    gtm_realm_render > "$test_dir/realm.toml"
    realm -c "$test_dir/realm.toml" > "$test_dir/realm.log" 2>&1 & relay_pid=$!
    listening 28443
    python3 tests/packet_probe.py client 127.0.0.1 28443
    nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443
    kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    line=$'F000001\tRealm advanced\trealm\tboth\t0.0.0.0\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28001@1\t3\ttcp_timeout=8;udp_timeout=45;tcp_keepalive=20;tcp_keepalive_probe=4;accept_proxy_timeout=2;log=error'
    gtm_record_validate "$line"
    gtm_realm_render > "$test_dir/realm.toml"
    realm -c "$test_dir/realm.toml" > "$test_dir/realm.log" 2>&1 & relay_pid=$!
    listening 28443
    python3 tests/packet_probe.py client 127.0.0.1 28443
    kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    nsenter -t "$backend_ns" -n python3 tests/haproxy_probe.py server 192.0.2.2 > "$test_dir/proxy-server.log" 2>&1 & proxy_server_pid=$!
    sleep 0.2
    for proxy_version in 1 2; do
        line=$'F000001\tRealm PROXY\trealm\ttcp\t192.0.2.10\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28003@1\t3\tsend_proxy=true;send_proxy_version='
        line+="$proxy_version;log=error"
        gtm_record_validate "$line"; gtm_realm_render > "$test_dir/realm.toml"
        realm -c "$test_dir/realm.toml" > "$test_dir/realm.log" 2>&1 & relay_pid=$!
        listening 28443
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28443 tcp
        kill "$relay_pid"; wait "$relay_pid" || true; relay_pid=''
    done
    kill "$proxy_server_pid"; wait "$proxy_server_pid" || true; proxy_server_pid=''
    # A pair of pinned Realm WS profiles must carry unmodified TCP bytes.
    line=$'F000001\tRealm WS peer\trealm\ttcp\t203.0.113.20\t28009\tsingle\t1\tpreserve\tany\t127.0.0.1:28001@1\t3\tlisten_transport=ws;ws_host=relay.test;ws_path=/relay;log=error'
    gtm_record_validate "$line"; gtm_realm_profile_preflight; gtm_realm_render > "$test_dir/realm-peer.toml"
    nsenter -t "$backend_ns" -n realm -c "$test_dir/realm-peer.toml" > "$test_dir/realm-peer.log" 2>&1 & realm_peer_pid=$!
    line=$'F000001\tRealm WS entrance\trealm\ttcp\t0.0.0.0\t28443\tsingle\t1\tpreserve\tany\t203.0.113.20:28009@1\t3\tremote_transport=ws;ws_host=relay.test;ws_path=/relay;log=error'
    gtm_record_validate "$line"; gtm_realm_profile_preflight; gtm_realm_render > "$test_dir/realm.toml"
    realm -c "$test_dir/realm.toml" > "$test_dir/realm.log" 2>&1 & relay_pid=$!
    listening 28443
    python3 tests/packet_probe.py client 127.0.0.1 28443 tcp 131072
    kill "$relay_pid" "$realm_peer_pid"; wait "$relay_pid" "$realm_peer_pid" || true; relay_pid=''; realm_peer_pid=''
    printf 'PASS: pinned Realm WebSocket profiles carry TCP payloads.\n'
    printf 'PASS: Realm v3 network options and PROXY v1/v2 metadata on real traffic.\n'
fi

if command -v frpc >/dev/null && command -v frps >/dev/null; then
    P_NAME=namespace-test; P_HOST=127.0.0.1; P_CONTROL=27000; P_PUBLIC=28443
    P_LOCAL_IP=127.0.0.1; P_LOCAL_PORT=28001; P_PROTO=tcp; P_MUX=true
    P_TOKEN=abcdefghijklmnopqrstuvwx; P_GROUP=destinations
    P_INTERNAL=27001; P_GATEWAY_CERT="$test_dir/tls.pem"; P_TLS_CA="$test_dir/tls.crt"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$test_dir/tls.key" -out "$P_TLS_CA" -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 -days 1 > "$test_dir/cert.log" 2>&1
    cat "$P_TLS_CA" "$test_dir/tls.key" > "$P_GATEWAY_CERT"
    for P_TRANSPORT in tcp websocket wss quic kcp; do
        for P_ROLE in entrance destination; do
            gtm_frp_render > "$test_dir/frp.toml"
            if [[ $P_ROLE == entrance ]]; then frps verify -c "$test_dir/frp.toml"; else frpc verify -c "$test_dir/frp.toml"; fi
        done
        P_ROLE=entrance; gtm_frp_render > "$test_dir/frps.toml"
        P_ROLE=destination; P_LOCAL_IP=203.0.113.20; P_LOCAL_PORT=28001
        gtm_frp_render > "$test_dir/frpc.toml"
        frps -c "$test_dir/frps.toml" > "$test_dir/frps.log" 2>&1 & frps_pid=$!
        if [[ $P_TRANSPORT == wss ]]; then
            gtm_wss_haproxy_render > "$test_dir/gateway.conf"
            haproxy -c -f "$test_dir/gateway.conf"
            haproxy -db -f "$test_dir/gateway.conf" > "$test_dir/gateway.log" 2>&1 & gateway_pid=$!
        fi
        # frps (and the WSS gateway) can take a few hundred milliseconds to bind,
        # and frpc exits after its first failed login.
        for port in "$P_CONTROL" ${gateway_pid:+"$P_INTERNAL"}; do
            for attempt in {1..60}; do [[ -z $(ss -Hlntu "sport = :$port") ]] || break; sleep 0.1; done
        done
        frpc -c "$test_dir/frpc.toml" > "$test_dir/frpc.log" 2>&1 & frpc_pid=$!
        # Registration is asynchronous; KCP/TLS can need more than a fixed 0.7s.
        ready=0
        for ((attempt=0;attempt<50;attempt++)); do
            if [[ -n $(ss -Hltn "sport = :$P_PUBLIC") ]]; then ready=1; break; fi
            kill -0 "$frpc_pid" "$frps_pid" 2>/dev/null || break
            sleep 0.1
        done
        ((ready==1)) || { printf 'FRP %s did not expose its public TCP port.\n' "$P_TRANSPORT" >&2; exit 1; }
        python3 tests/packet_probe.py client 127.0.0.1 28443 tcp
        kill "$frpc_pid" "$frps_pid"; wait "$frpc_pid" "$frps_pid" || true
        frpc_pid=''; frps_pid=''
        if [[ -n ${gateway_pid:-} ]]; then kill "$gateway_pid"; wait "$gateway_pid" || true; gateway_pid=''; fi
    done
    # TCP + UDP: a TCP and a UDP proxy share the public port.
    P_TRANSPORT=tcp; P_PROTO=both
    P_ROLE=entrance; P_LOCAL_IP=127.0.0.1; gtm_frp_render > "$test_dir/frps.toml"
    P_ROLE=destination; P_LOCAL_IP=203.0.113.20; gtm_frp_render > "$test_dir/frpc.toml"
    frpc verify -c "$test_dir/frpc.toml"
    frps -c "$test_dir/frps.toml" > "$test_dir/frps.log" 2>&1 & frps_pid=$!
    for attempt in {1..60}; do [[ -z $(ss -Hlnt "sport = :$P_CONTROL") ]] || break; sleep 0.1; done
    frpc -c "$test_dir/frpc.toml" > "$test_dir/frpc.log" 2>&1 & frpc_pid=$!
    for attempt in {1..50}; do [[ -z $(ss -Hlnt "sport = :$P_PUBLIC") || -z $(ss -Hlnu "sport = :$P_PUBLIC") ]] || break; sleep 0.1; done
    python3 tests/packet_probe.py client 127.0.0.1 28443 tcp 131072
    python3 tests/packet_probe.py client 127.0.0.1 28443 udp 1200
    kill "$frpc_pid" "$frps_pid"; wait "$frpc_pid" "$frps_pid" || true
    frpc_pid=''; frps_pid=''; P_PROTO=tcp
    printf 'PASS: FRP TCP + UDP shares one public port through two proxies.\n'
fi

if command -v rathole >/dev/null; then
    gtm_rathole_binary
    keys=$(rathole --genkey)
    private_key=$(awk '/^Private Key:/ {getline; print; exit}' <<< "$keys")
    public_key=$(awk '/^Public Key:/ {getline; print; exit}' <<< "$keys")
    RATH_NAME=namespace-test; RATH_HOST=127.0.0.1; RATH_CONTROL=27333; RATH_PUBLIC=28555
    RATH_LOCAL_IP=203.0.113.20; RATH_LOCAL_PORT=28001; RATH_PROTO=both
    RATH_TOKEN=abcdefghijklmnopqrstuvwx
    RATH_ROLE=entrance; RATH_KEY=$private_key; gtm_rathole_render > "$test_dir/rathole-server.toml"
    RATH_ROLE=destination; RATH_KEY=$public_key; gtm_rathole_render > "$test_dir/rathole-client.toml"
    RUST_LOG=warn rathole "$test_dir/rathole-server.toml" > "$test_dir/rathole-server.log" 2>&1 & rathole_server_pid=$!
    sleep 0.2
    # A different, otherwise valid server key must not establish a tunnel.
    RATH_KEY=$(rathole --genkey | awk '/^Public Key:/ && key == "" {getline; key = $0} END {print key}')
    gtm_rathole_render > "$test_dir/rathole-wrong-key.toml"
    RUST_LOG=warn rathole "$test_dir/rathole-wrong-key.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
    sleep 0.5
    if python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 2> "$test_dir/expected-rejection.log"; then
        printf 'An incorrect Noise key established a tunnel\n' >&2; exit 1
    fi
    kill "$rathole_client_pid"; wait "$rathole_client_pid" || true; rathole_client_pid=''
    RUST_LOG=warn rathole "$test_dir/rathole-client.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
    listening 28555
    python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 131072
    python3 tests/packet_probe.py client 127.0.0.1 28555 udp 1200
    kill "$rathole_client_pid" "$rathole_server_pid"; wait "$rathole_client_pid" "$rathole_server_pid" || true
    rathole_client_pid=''; rathole_server_pid=''
    # Plain TCP transport: no key on either side, same TCP and UDP services.
    RATH_TRANSPORT=plain; RATH_KEY=-
    RATH_ROLE=entrance; gtm_rathole_render > "$test_dir/rathole-plain-server.toml"
    RATH_ROLE=destination; gtm_rathole_render > "$test_dir/rathole-plain-client.toml"
    ! grep -q noise "$test_dir/rathole-plain-server.toml" "$test_dir/rathole-plain-client.toml" || { printf 'Plain rathole config contains Noise\n' >&2; exit 1; }
    RUST_LOG=warn rathole "$test_dir/rathole-plain-server.toml" > "$test_dir/rathole-server.log" 2>&1 & rathole_server_pid=$!
    sleep 0.2
    RUST_LOG=warn rathole "$test_dir/rathole-plain-client.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
    listening 28555
    python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 131072
    python3 tests/packet_probe.py client 127.0.0.1 28555 udp 1200
    kill "$rathole_client_pid" "$rathole_server_pid"; wait "$rathole_client_pid" "$rathole_server_pid" || true
    rathole_client_pid=''; rathole_server_pid=''; unset RATH_TRANSPORT
    # Plain WebSocket, where the build has it (x86_64; the aarch64 build does not).
    if gtm_rathole_feature websocket; then
        RATH_TRANSPORT=websocket; RATH_KEY=-
        RATH_ROLE=entrance; gtm_rathole_render > "$test_dir/rathole-ws-server.toml"
        RATH_ROLE=destination; gtm_rathole_render > "$test_dir/rathole-ws-client.toml"
        RUST_LOG=warn rathole "$test_dir/rathole-ws-server.toml" > "$test_dir/rathole-server.log" 2>&1 & rathole_server_pid=$!
        sleep 0.3
        RUST_LOG=warn rathole "$test_dir/rathole-ws-client.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
        listening 28555
        python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 131072
        python3 tests/packet_probe.py client 127.0.0.1 28555 udp 1200
        kill "$rathole_client_pid" "$rathole_server_pid"; wait "$rathole_client_pid" "$rathole_server_pid" || true
        rathole_client_pid=''; rathole_server_pid=''; unset RATH_TRANSPORT
        printf 'PASS: rathole plain WebSocket carries TCP and UDP.\n'
    fi
    # TLS and WSS verify the entrance certificate, issued for the tunnel's name.
    if gtm_rathole_feature tls && gtm_rathole_feature websocket; then
        saved_config=$GTM_CONFIG_DIR; GTM_CONFIG_DIR=$test_dir; RATH_KEY=''
        for name in namespace-test other; do
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$name" \
                -addext "subjectAltName=DNS:$name" -keyout "$test_dir/$name.pem" -out "$test_dir/$name.crt.pem" 2>/dev/null
        done
        rathole_der() { openssl "$1" -in "$2" -outform DER | base64 -w0; }
        for RATH_TRANSPORT in tls wss; do
            RATH_CERT=$(rathole_der x509 "$test_dir/namespace-test.crt.pem")
            RATH_ROLE=entrance; RATH_TLS_KEY=$(rathole_der pkey "$test_dir/namespace-test.pem")
            gtm_rathole_tls_files "$test_dir" gtm-rathole-entrance-namespace-test
            gtm_rathole_render > "$test_dir/rathole-tls-server.toml"
            RATH_ROLE=destination; RATH_TLS_KEY=''
            # A destination trusting another certificate must not connect.
            RATH_CERT=$(rathole_der x509 "$test_dir/other.crt.pem")
            gtm_rathole_tls_files "$test_dir" gtm-rathole-destination-namespace-test
            gtm_rathole_render > "$test_dir/rathole-tls-client.toml"
            [[ $(stat -c %a "$test_dir/gtm-rathole-entrance-namespace-test.p12") == 600 && ! -e $test_dir/gtm-rathole-destination-namespace-test.key ]] || { printf 'rathole TLS file modes or ownership\n' >&2; exit 1; }
            RUST_LOG=warn rathole "$test_dir/rathole-tls-server.toml" > "$test_dir/rathole-server.log" 2>&1 & rathole_server_pid=$!
            sleep 0.3
            RUST_LOG=warn rathole "$test_dir/rathole-tls-client.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
            sleep 1.5
            if python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 2> "$test_dir/expected-rejection.log"; then
                printf 'rathole %s accepted an untrusted certificate\n' "$RATH_TRANSPORT" >&2; exit 1
            fi
            kill "$rathole_client_pid"; wait "$rathole_client_pid" || true
            RATH_CERT=$(rathole_der x509 "$test_dir/namespace-test.crt.pem")
            gtm_rathole_tls_files "$test_dir" gtm-rathole-destination-namespace-test
            RUST_LOG=warn rathole "$test_dir/rathole-tls-client.toml" > "$test_dir/rathole-client.log" 2>&1 & rathole_client_pid=$!
            listening 28555
            python3 tests/packet_probe.py client 127.0.0.1 28555 tcp 131072
            python3 tests/packet_probe.py client 127.0.0.1 28555 udp 1200
            kill "$rathole_client_pid" "$rathole_server_pid"; wait "$rathole_client_pid" "$rathole_server_pid" || true
            rathole_client_pid=''; rathole_server_pid=''
            rm -f "$test_dir"/gtm-rathole-*-namespace-test.*
        done
        GTM_CONFIG_DIR=$saved_config; unset RATH_TRANSPORT RATH_CERT RATH_TLS_KEY
        printf 'PASS: rathole TLS and WSS carry TCP and UDP and refuse an untrusted certificate.\n'
    fi
fi
if command -v backhaul >/dev/null; then
    gtm_backhaul_binary
    saved_config=$GTM_CONFIG_DIR; GTM_CONFIG_DIR=$test_dir
    BH_NAME=namespace-test; BH_HOST=127.0.0.1; BH_CONTROL=27334; BH_PUBLIC=28556
    BH_LOCAL_IP=203.0.113.20; BH_LOCAL_PORT=28001; BH_TOKEN=abcdefghijklmnopqrstuvwx
    # tcp also carries UDP; the mux and WSS transports carry TCP; udp carries UDP.
    for pair in tcp:both tcpmux:tcp wssmux:tcp udp:udp; do
        BH_TRANSPORT=${pair%:*}; BH_PROTO=${pair#*:}
        BH_ROLE=entrance
        if gtm_backhaul_tls; then gtm_backhaul_certificate "$GTM_CONFIG_DIR/gtm-backhaul-entrance-$BH_NAME.crt" "$GTM_CONFIG_DIR/gtm-backhaul-entrance-$BH_NAME.key"; fi
        gtm_backhaul_render > "$test_dir/backhaul-server.toml"
        BH_ROLE=destination; gtm_backhaul_render > "$test_dir/backhaul-client.toml"
        backhaul -c "$test_dir/backhaul-server.toml" > "$test_dir/backhaul-server.log" 2>&1 & backhaul_server_pid=$!
        sleep 0.3
        backhaul -c "$test_dir/backhaul-client.toml" > "$test_dir/backhaul-client.log" 2>&1 & backhaul_client_pid=$!
        sleep 1.5
        [[ $BH_PROTO == udp ]] || python3 tests/packet_probe.py client 127.0.0.1 28556 tcp 131072
        [[ $BH_PROTO == tcp ]] || python3 tests/packet_probe.py client 127.0.0.1 28556 udp 1200
        kill "$backhaul_client_pid" "$backhaul_server_pid"; wait "$backhaul_client_pid" "$backhaul_server_pid" || true
        backhaul_client_pid=''; backhaul_server_pid=''
        # skip_optz keeps host-wide sysctls untouched.
        ! grep -q 'Applying TCP optimizations' "$test_dir/backhaul-server.log" "$test_dir/backhaul-client.log" || { printf 'Backhaul changed host tuning\n' >&2; exit 1; }
    done
    GTM_CONFIG_DIR=$saved_config
    printf 'PASS: Backhaul tcp (TCP+UDP), tcpmux, wssmux and udp carry traffic without host tuning.\n'
fi
if command -v gost >/dev/null; then
    gtm_gost_binary
    GT_NAME=namespace-test; GT_HOST=127.0.0.1; GT_CONTROL=27335; GT_PUBLIC=28557
    GT_LOCAL_IP=203.0.113.20; GT_LOCAL_PORT=28001; GT_TOKEN=abcdefghijklmnopqrstuvwx
    for pair in tcp:both mwss:both grpc:tcp quic:udp tcp:tcp; do
        GT_TRANSPORT=${pair%:*}; GT_PROTO=${pair#*:}
        GT_ROLE=entrance; gtm_gost_render > "$test_dir/gost-server.yaml"
        GT_ROLE=destination; gtm_gost_render > "$test_dir/gost-client.yaml"
        gost -C "$test_dir/gost-server.yaml" > "$test_dir/gost-server.log" 2>&1 & gost_server_pid=$!
        sleep 0.5
        gost -C "$test_dir/gost-client.yaml" > "$test_dir/gost-client.log" 2>&1 & gost_client_pid=$!
        sleep 2
        [[ $GT_PROTO == udp ]] || python3 tests/packet_probe.py client 127.0.0.1 28557 tcp 131072
        [[ $GT_PROTO == tcp ]] || python3 tests/packet_probe.py client 127.0.0.1 28557 udp 1200
        kill "$gost_client_pid"; wait "$gost_client_pid" || true; gost_client_pid=''
        if [[ $GT_PROTO == tcp ]]; then
            # The relay refuses CONNECT to anything but its public address.
            gost -L "tcp://127.0.0.1:28558/203.0.113.20:28001" -F "relay://gtm:$GT_TOKEN@127.0.0.1:27335" > "$test_dir/gost-proxy.log" 2>&1 & gost_client_pid=$!
            sleep 1
            if python3 tests/packet_probe.py client 127.0.0.1 28558 tcp 2> /dev/null; then printf 'The GOST relay allowed CONNECT\n' >&2; exit 1; fi
            kill "$gost_client_pid"; wait "$gost_client_pid" || true; gost_client_pid=''
        fi
        kill "$gost_server_pid"; wait "$gost_server_pid" || true; gost_server_pid=''
    done
    printf 'PASS: GOST relay over tcp, mwss, grpc and quic carries TCP and UDP; CONNECT is refused for TCP services.\n'
fi

if command -v iptables >/dev/null; then
    (
        GTM_CONFIG_DIR="$test_dir/manager"; GTM_SERVICE_DIR=$GTM_CONFIG_DIR
        GTM_SIMPLE_SCRIPT="$GTM_CONFIG_DIR/simple.sh"; gtm_paths
        mkdir -p "$GTM_CONFIG_DIR/backups"
        systemctl() { return 0; }; gtm_confirm() { return 0; }
        FW_SCRIPT="$GTM_CONFIG_DIR/legacy.sh"; FW_SERVICE="$GTM_CONFIG_DIR/legacy.service"
        printf '#!/bin/bash\n# Custom GRE Forwarding Rules\n' > "$FW_SCRIPT"
        for proto in tcp udp; do
            for repeat in 1 2; do
                iptables -t nat -A PREROUTING -p "$proto" --dport 28556 -j DNAT --to-destination 203.0.113.20:28001
            done
            iptables -t nat -A POSTROUTING -d 203.0.113.20 -p "$proto" --dport 28001 -j MASQUERADE
            iptables -I FORWARD -d 203.0.113.20 -p "$proto" --dport 28001 -j ACCEPT
            printf 'iptables -t nat -A PREROUTING -p %s --dport 28556 -j DNAT --to-destination 203.0.113.20:28001\n' "$proto" >> "$FW_SCRIPT"
            printf 'iptables -t nat -A POSTROUTING -d 203.0.113.20 -p %s --dport 28001 -j MASQUERADE\n' "$proto" >> "$FW_SCRIPT"
            printf 'iptables -I FORWARD -d 203.0.113.20 -p %s --dport 28001 -j ACCEPT\n' "$proto" >> "$FW_SCRIPT"
        done
        gtm_legacy_forward_unit > "$FW_SERVICE"
        iptables -N TEST_MANUAL
        iptables -A TEST_MANUAL -j RETURN
        nsenter -t "$client_ns" -n python3 tests/packet_probe.py client 192.0.2.10 28556
        gtm_legacy_cleanup_all
        if iptables -t nat -S PREROUTING | grep -q -- '--dport 28556'; then printf 'Unexpected success: %s\n' 'iptables -t nat -S PREROUTING  grep -q -- --dport 28556' >&2; exit 1; fi
        iptables -C TEST_MANUAL -j RETURN
        [[ ! -e $FW_SCRIPT && ! -e $FW_SERVICE ]]
        ip tunnel add gre_simp mode gre local 203.0.113.1 remote 203.0.113.20 ttl 255
        ip addr add 172.16.200.2/30 dev gre_simp
        ip link set gre_simp up
        cat > "$GTM_SIMPLE_SCRIPT" <<EOF
#!/bin/bash
# Generated by GRE Master - Simple Mode v12
ip tunnel add gre_simp mode gre local 203.0.113.1 remote 203.0.113.20 ttl 255
ip addr add 172.16.200.2/30 dev gre_simp
ip link set gre_simp up
EOF
        gtm_simple_unit > "$GTM_SIMPLE_UNIT"
        gtm_simple_cleanup
        if ip link show dev gre_simp >/dev/null 2>&1; then printf 'Unexpected success: %s\n' 'ip link show dev gre_simp /dev/null 21' >&2; exit 1; fi
        [[ ! -e $GTM_SIMPLE_SCRIPT && ! -e $GTM_SIMPLE_UNIT ]]
        iptables -C TEST_MANUAL -j RETURN
        printf 'PASS: real legacy duplicate cleanup and Simple GRE removal preserve unrelated rules.\n'
    )
fi
# Exercise paired FRP native validation, startup and guarded removal. Both
# processes live in private namespaces; the unit runner never contacts systemd.
if command -v frps >/dev/null && command -v frpc >/dev/null; then
    (
        GTM_CONFIG_DIR="$test_dir/pair-frp"; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; mkdir -p "$GTM_CONFIG_DIR"
        gtm_paths
        trap 'for file in "$GTM_CONFIG_DIR"/*.pid; do [[ ! -f $file ]] || { read -r child < "$file"; kill "$child" 2>/dev/null || true; }; done' EXIT
        systemctl() {
            local verb=$1 unit=${*: -1} line child
            local -a args=()
            case $verb in
                daemon-reload) return 0;;
                enable)
                    while IFS= read -r line; do
                        [[ $line == ExecStart=* ]] || continue
                        read -r -a args <<< "${line#ExecStart=}"
                        [[ ${args[0]} == "$(command -v frps)" || ${args[0]} == "$(command -v frpc)" ]] || return 1
                        if [[ $unit == gtm-frp-destination-* ]]; then
                            nsenter -t "$backend_ns" -n "${args[@]}" > "$GTM_CONFIG_DIR/$unit.log" 2>&1 &
                        else "${args[@]}" > "$GTM_CONFIG_DIR/$unit.log" 2>&1 & fi
                        printf '%s\n' "$!" > "$GTM_CONFIG_DIR/$unit.pid"
                    done < "$GTM_SERVICE_DIR/$unit.service";;
                is-active) read -r child < "$GTM_CONFIG_DIR/$unit.pid"; kill -0 "$child";;
                disable) read -r child < "$GTM_CONFIG_DIR/$unit.pid"; kill "$child" && rm -f "$GTM_CONFIG_DIR/$unit.pid";;
                *) return 1;;
            esac
        }
        entrance=$'frp\tpair-namespace\tentrance\t203.0.113.1\t28660\t28661\t127.0.0.1\t28001\ttcp\ttcp\ttrue\tabcdefghijklmnopqrstuvwxyz123456\tpair-namespace\t-\t-\t0'
        destination=${entrance/$'\tentrance\t'/$'\tdestination\t'}
        revision=$(gtm_pair_api pair-check-frp <<< "$entrance")
        peer_revision=$(gtm_pair_api pair-check-frp <<< "$destination")
        fingerprint=$(gtm_pair_api pair-apply-frp "$revision" <<< "$entrance")
        peer_fingerprint=$(gtm_pair_api pair-apply-frp "$peer_revision" <<< "$destination")
        python3 tests/packet_probe.py client 203.0.113.1 28661 tcp
        gtm_pair_api pair-delete gtm-frp-destination-pair-namespace "$peer_fingerprint"
        gtm_pair_api pair-delete gtm-frp-entrance-pair-namespace "$fingerprint"
        printf 'PASS: paired FRP validates, carries TCP, and removes only its fingerprint-matching resources.\n'
    )
fi
# Exercise the paired GRE compare/apply/delete boundary with real interfaces in
# two existing private namespaces. Only systemd is replaced by a unit runner.
(
    GTM_CONFIG_DIR="$test_dir/pair-a"; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; mkdir -p "$GTM_CONFIG_DIR"
    gtm_paths
    systemctl() {
        local verb=$1 unit=${*: -1} line
        local -a args=()
        case $verb in
            daemon-reload) return 0;;
            enable)
                [[ " $* " == *" --now "* ]] || return 0
                while IFS= read -r line; do
                    [[ $line == ExecStart=* ]] || continue
                    read -r -a args <<< "${line#ExecStart=}"
                    [[ ${args[0]} == /sbin/ip ]] || return 1
                    ip "${args[@]:1}" || return 1
                done < "$GTM_SERVICE_DIR/$unit.service";;
            disable) ip link del dev gre-out-240;;
            is-active) ip link show gre-out-240 >/dev/null 2>&1;;
            is-enabled) echo enabled;;
            restart) systemctl disable "$unit"; systemctl enable --now "$unit";;
            *) return 1;;
        esac
    }
    revision=$(gtm_pair_api pair-check-gre 240 iran 203.0.113.20 203.0.113.1 1430)
    fingerprint=$(gtm_pair_api pair-apply-gre "$revision" 240 iran 203.0.113.20 203.0.113.1 1430)
    nsenter -t "$backend_ns" -n bash -c '
        source ./gre.sh; gtm_paths
        GTM_CONFIG_DIR=$1; GTM_SERVICE_DIR=$1; GTM_RUN_DIR=$1; mkdir -p "$1"
        systemctl() { return 0; }
        gtm_link_create 240 kharej 203.0.113.1 203.0.113.20 1430
    ' _ "$test_dir/pair-b" >/dev/null
    # The destination unit above is rendered but this isolated namespace has no
    # systemd. Execute only its validated ip ExecStart arrays in that namespace.
    while IFS= read -r line; do
        [[ $line == ExecStart=* ]] || continue
        read -r -a args <<< "${line#ExecStart=}"
        [[ ${args[0]} == /sbin/ip ]]
        nsenter -t "$backend_ns" -n ip "${args[@]:1}"
    done < "$test_dir/pair-b/gre-tun-240.service"
    python3 tests/packet_probe.py client 10.0.240.1 28001
    gtm_pair_api pair-verify gre-tun-240 "$fingerprint"
    # A change of the existing tunnel (pair-*-link): live, then taken back.
    change=(update gre-tun-240 iran 203.0.113.20 203.0.113.1 1380)
    revision=$(gtm_pair_link_api pair-check-link "${change[@]}")
    changed=$(gtm_pair_link_api pair-apply-link "$revision" "${change[@]}" 2>/dev/null)
    kept=$(sed -n 's/^keep //p' <<< "$changed"); changed=$(tail -n 1 <<< "$changed")
    [[ $(ip -o link show gre-out-240) == *" mtu 1380 "* ]] || { printf 'The paired MTU change is not live\n' >&2; exit 1; }
    gtm_pair_link_api pair-verify-link update gre-tun-240 "$changed"
    python3 tests/packet_probe.py client 10.0.240.1 28001
    gtm_pair_link_api pair-undo-link update gre-tun-240 "$changed" "$kept"
    [[ $(ip -o link show gre-out-240) == *" mtu 1430 "* ]] || { printf 'The paired MTU change was not undone\n' >&2; exit 1; }
    gtm_pair_api pair-verify gre-tun-240 "$fingerprint"
    printf '# edited by operator\n' >> "$GTM_SERVICE_DIR/gre-tun-240.service"
    if gtm_pair_api pair-delete gre-tun-240 "$fingerprint"; then printf 'Unexpected success: %s\n' 'gtm_pair_api pair-delete gre-tun-240 fingerprint' >&2; exit 1; fi
    ip link show gre-out-240 >/dev/null
    sed -i '$d' "$GTM_SERVICE_DIR/gre-tun-240.service"
    gtm_pair_api pair-delete gre-tun-240 "$fingerprint"
    if ip link show gre-out-240 >/dev/null 2>&1; then printf 'Unexpected success: %s\n' 'ip link show gre-out-240 /dev/null 21' >&2; exit 1; fi
    nsenter -t "$backend_ns" -n ip link del dev gre240
    printf 'PASS: paired GRE carries TCP/UDP, changes on request and goes back, and fingerprint recovery preserves operator changes.\n'
)
# GRE edits on real interfaces: a custom inner network carries traffic, a new
# MTU is applied live, and a deleted tunnel comes back from its restore point.
(
    GTM_CONFIG_DIR="$test_dir/edit-a"; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR; mkdir -p "$GTM_CONFIG_DIR"
    gtm_paths
    GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR
    systemctl() {
        local verb=$1 unit=${*: -1} line
        local -a args=()
        unit=${unit%.service}
        case $verb in
            daemon-reload) return 0;;
            is-active) ip link show gre-out-241 >/dev/null 2>&1;;
            enable|restart)
                [[ $verb != restart ]] || ip link del dev gre-out-241 2>/dev/null
                while IFS= read -r line; do
                    [[ $line == ExecStart=* ]] || continue
                    read -r -a args <<< "${line#ExecStart=}"
                    [[ ${args[0]} == /sbin/ip ]] || return 1
                    ip "${args[@]:1}" || return 1
                done < "$GTM_SERVICE_DIR/$unit.service";;
            disable) ip link del dev gre-out-241;;
            *) return 1;;
        esac
    }
    gtm_link_create 241 iran 203.0.113.20 203.0.113.1 1430 172.16.41.0 >/dev/null
    nsenter -t "$backend_ns" -n bash -c '
        source ./gre.sh; gtm_paths
        GTM_CONFIG_DIR=$1; GTM_SERVICE_DIR=$1; GTM_RUN_DIR=$1; mkdir -p "$1"
        systemctl() { return 0; }
        gtm_link_create 241 kharej 203.0.113.1 203.0.113.20 1430 172.16.41.0
    ' _ "$test_dir/edit-b" >/dev/null
    while IFS= read -r line; do
        [[ $line == ExecStart=* ]] || continue
        read -r -a args <<< "${line#ExecStart=}"
        nsenter -t "$backend_ns" -n ip "${args[@]:1}"
    done < "$test_dir/edit-b/gre-tun-241.service"
    ip -o -4 address show dev gre-out-241 | grep -q ' 172.16.41.2/30 ' || { printf 'The custom inner network was not assigned\n' >&2; exit 1; }
    python3 tests/packet_probe.py client 172.16.41.1 28001
    # sysfs shows the namespace it was mounted in; ask ip for this one.
    link() { ip -o link show dev gre-out-241 | awk '{sub(":", "", $1); for (i = 1; i < NF; i++) if ($i == "mtu") print $1, $(i+1)}'; }
    index=$(link); index=${index%% *}
    gtm_link_update 241 203.0.113.20 203.0.113.1 1380 >/dev/null
    [[ $(link) == "$index 1380" ]] || { printf 'The MTU change was not applied live\n' >&2; exit 1; }
    python3 tests/packet_probe.py client 172.16.41.1 28001
    gtm_link_delete 241 >/dev/null
    ! ip link show gre-out-241 >/dev/null 2>&1 || { printf 'The deleted tunnel is still up\n' >&2; exit 1; }
    # Read the whole list: an early awk exit would end the writer with SIGPIPE under pipefail.
    point=$(gtm_gre_history | awk -F'\t' '$4 == "delete" && point == "" {point = $2} END {print point}')
    gtm_gre_restore "$point" >/dev/null
    [[ $(link) == *' 1380' ]] || { printf 'The restored tunnel lost its MTU\n' >&2; exit 1; }
    python3 tests/packet_probe.py client 172.16.41.1 28001
    systemctl disable gre-tun-241
    nsenter -t "$backend_ns" -n ip link del dev gre241
    printf 'PASS: GRE with a custom inner network carries traffic, takes a new MTU live and is restored after deletion.\n'
)
# Real client IP over GRE: the entrance forwards with "preserve" (no SNAT) to
# the far end's inner address, and the far end's return route sends replies
# back through the tunnel. The far end's own default route is made unreachable
# and its reverse-path filter strict, so only the return route can carry the
# reply. GRE over UDP (FOU) is checked the same way where the kernel has it.
(
    GTM_CONFIG_DIR="$test_dir/client-a"; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR; mkdir -p "$GTM_CONFIG_DIR"
    gtm_paths
    GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR
    far="$test_dir/client-b"
    # Runs a unit's ip and modprobe commands (VERB start or stop); a leading "-"
    # ignores a failure, as systemd does. Extra arguments prefix each command.
    unit_run() {
        local file=$1 verb=$2 line command ignore
        local -a args=()
        shift 2
        while IFS= read -r line; do
            case $verb:$line in
                start:ExecStartPre=*|start:ExecStart=*|stop:ExecStop=*|stop:ExecStopPost=*) ;;
                *) continue;;
            esac
            command=${line#*=}; ignore=0
            [[ $command != -* ]] || { ignore=1; command=${command#-}; }
            read -r -a args <<< "$command"
            [[ ${args[0]} == /sbin/ip || ${args[0]} == /sbin/modprobe ]] || return 1
            "$@" "${args[0]##*/}" "${args[@]:1}" 2>/dev/null || ((ignore)) || return 1
        done < "$file"
    }
    systemctl() {
        local verb=$1 unit=${*: -1} file
        unit=${unit%.service}; file="$GTM_SERVICE_DIR/$unit.service"
        case $verb in
            daemon-reload) return 0;;
            is-active) ip link show gre-out-242 >/dev/null 2>&1;;
            enable) unit_run "$file" start;;
            restart) unit_run "$file" stop; unit_run "$file" start;;
            disable) unit_run "$file" stop;;
            *) return 1;;
        esac
    }
    far_engine() {
        nsenter -t "$backend_ns" -n bash -c '
            source ./gre.sh; gtm_paths
            GTM_CONFIG_DIR=$1; GTM_SERVICE_DIR=$1; GTM_RUN_DIR=$1; mkdir -p "$1"
            systemctl() { return 0; }
            shift; "$@"
        ' _ "$far" "$@" >/dev/null
    }
    far_unit() { unit_run "$far/gre-tun-242.service" "$1" nsenter -t "$backend_ns" -n; }
    ask() { nsenter -t "$client_ns" -n python3 tests/packet_probe.py ask 192.0.2.10 28446 "${1:-4}"; }
    gtm_link_create 242 iran 203.0.113.20 203.0.113.1 1400 >/dev/null
    far_engine gtm_link_create 242 kharej 203.0.113.1 203.0.113.20 1400
    far_engine gtm_link_options 242 1 0
    grep -q '^ExecStart=/sbin/ip rule add from 10.0.242.1 lookup 5442 pref 5442$' "$far/gre-tun-242.service" || { printf 'The return route was not written\n' >&2; exit 1; }
    far_unit start
    nsenter -t "$backend_ns" -n sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
    nsenter -t "$backend_ns" -n sysctl -qw net.ipv4.conf.gre242.rp_filter=1
    nsenter -t "$backend_ns" -n ip route replace unreachable default
    nsenter -t "$backend_ns" -n python3 tests/packet_probe.py whoami 28002 & whoami_pid=$!
    trap 'kill "$whoami_pid" 2>/dev/null || :' EXIT
    sleep 0.3
    GTM_RECORDS=($'F000011\tClient IP test\tnftables\ttcp\t192.0.2.10\t28446\tsingle\t1\tpreserve\ttm_in\t10.0.242.1:28002@1\t1')
    gtm_preflight
    gtm_nft_render | nft -f -
    seen=$(ask) || { printf 'No reply through the return route\n' >&2; exit 1; }
    [[ $seen == 192.0.2.2 ]] || { printf 'The far end saw %s instead of the client address\n' "$seen" >&2; exit 1; }
    # Without the return route the reply leaves by the (unreachable) default:
    # the same request fails, so the route above is what carried it.
    nsenter -t "$backend_ns" -n ip rule del pref 5442
    if ask 1.5 >/dev/null 2>&1; then printf 'A reply came back without the return route\n' >&2; exit 1; fi
    nsenter -t "$backend_ns" -n ip rule add from 10.0.242.1 lookup 5442 pref 5442
    printf 'PASS: a forward that keeps the client IP is answered through the GRE return route (strict rp_filter).\n'
    modprobe fou 2>/dev/null || :
    if ip fou add port 5599 ipproto 47 2>/dev/null; then
        ip fou del port 5599
        gtm_link_options 242 0 5542 >/dev/null
        far_unit stop
        far_engine gtm_link_options 242 1 5542
        far_unit start
        ip -d link show dev gre-out-242 | grep -q 'encap fou' || { printf 'The tunnel is not wrapped in UDP\n' >&2; exit 1; }
        seen=$(ask) || { printf 'No reply over GRE in UDP\n' >&2; exit 1; }
        [[ $seen == 192.0.2.2 ]] || { printf 'Over UDP the far end saw %s\n' "$seen" >&2; exit 1; }
        # With protocol 47 dropped on the path, traffic still flows: the tunnel
        # really travels as UDP now.
        nft -f - <<< 'table inet gtm_fou_test { chain out { type filter hook output priority 0; ip protocol gre drop; }; }'
        seen=$(ask) || { printf 'GRE over UDP still needed protocol 47\n' >&2; exit 1; }
        nft delete table inet gtm_fou_test
        printf 'PASS: GRE over UDP (FOU) carries the forward and keeps the client IP.\n'
    else
        printf 'SKIP: this kernel has no FOU support (module fou); GRE over UDP not exercised.\n'
    fi
    kill "$whoami_pid" 2>/dev/null || :
    GTM_RECORDS=()
    gtm_nft_render | nft -f -
    systemctl disable gre-tun-242
    far_unit stop
    nsenter -t "$backend_ns" -n ip route replace default via 203.0.113.1
    nsenter -t "$backend_ns" -n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    ! nsenter -t "$backend_ns" -n ip rule show pref 5442 | grep -q . || { printf 'The return rule outlived the tunnel\n' >&2; exit 1; }
)
printf 'PASS: isolated nftables IPv4/IPv6, idempotence, deletion and available engine checks.\n'
