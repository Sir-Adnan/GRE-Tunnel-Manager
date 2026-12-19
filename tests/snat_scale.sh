#!/usr/bin/env bash
# Optional development benchmark. Run in a disposable Linux VM/container.
# No outside links. Each case starts with empty, private network namespaces.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# == 0 ]]; then
    for mode in random roundrobin source stable rehash partial timed; do
        unshare --net bash "$0" "$mode"
    done
    exit
fi
# Never configure the caller's network, even on a direct single-case invocation.
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/$PPID/ns/net)" ]] || exit 2
[[ -z $(ip -o address show scope global) && -z $(ip route show) ]] || exit 2
source ./gre.sh
gtm_paths
GTM_RUN_DIR=$(mktemp -d)
unshare -n sleep 120 & client=$!
unshare -n sleep 120 & backend=$!
trap 'kill "$client" "$backend" 2>/dev/null || :; rmdir "$GTM_RUN_DIR"' EXIT
sleep .15
ip link add sin type veth peer name user0 netns "$client"
ip link add sout type veth peer name exit0 netns "$backend"
ip addr add 192.0.2.1/24 dev sin
ip link set sin up
ip link set sout up
ip addr add 203.0.113.1/24 dev sout
ip addr add 203.0.113.9/24 dev sout
ip route add 10.0.0.0/8 via 192.0.2.2
sysctl -qw net.ipv4.ip_forward=1
usernet() { nsenter -t "$client" -n "$@"; }
exitnet() { nsenter -t "$backend" -n "$@"; }
usernet ip link set user0 up
usernet ip addr add 192.0.2.2/24 dev user0
usernet ip route add local 10.0.0.0/8 dev lo
exitnet ip link set exit0 up
# Count receipt, suppress ICMP replies. Only the forward direction is measured.
exitnet nft -f - <<'EOF'
table inet sink {
 chain input {
 type filter hook input priority 0;
 udp dport 43582 counter drop
 }
}
EOF
targets=''
for i in {20..27}; do
    exitnet ip addr add "203.0.113.$i/24" dev exit0
    targets+="${targets:+,}203.0.113.$i:43582@1"
done
strategy=$1 version=1
if [[ $1 == rehash ]]; then strategy=source; version=$'6\tstates=aaaaaaaa;roles=pppppppp;ttl=0;seed=4294967295'; fi
if [[ $1 == partial ]]; then strategy=stable; version=$'6\tstates=aaaaaaaa;roles=pppppppp;ttl=0;seed=17;swap=512'; fi
if [[ $1 == timed ]]; then strategy=random; version=$'6\tstates=aaaaaaaa;roles=pppppppp;ttl=1800'; fi
printf -v row 'F000001\tScale\tnftables\tudp\t192.0.2.1\t4902\t%s\t1\tpool:203.0.113.1,203.0.113.9\tsin\t%s\t%s' "$strategy" "$targets" "$version"
GTM_RECORDS=("$row")
gtm_record_validate "${GTM_RECORDS[0]}"
gtm_snat_detect
gtm_nft_render | nft -f -
printf '%s ' "$1"
usernet python3 - <<'PY'
import socket, struct, time
from pathlib import Path

def sample():
    root = Path("/sys/fs/cgroup")
    if not (root/"cpu.stat").is_file() or not (root/"memory.current").is_file():
        return None
    cpu = dict(line.split() for line in (root/"cpu.stat").read_text().splitlines())
    return int(cpu["usage_usec"]), int((root/"memory.current").read_text())

before = sample()
# IP_PKTINFO allows one local socket to select a distinct source per datagram.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("", 23000))
    start = time.monotonic()
    for i in range(100000):
        info = struct.pack("!III", 0, 0x0a000001 + i, 0)
        sock.sendmsg([b"x"*96], [(socket.IPPROTO_IP, 8, info)], 0, ("192.0.2.1", 4902))
print(f"send elapsed {time.monotonic()-start:.3f}s")
after = sample()
if before and after:
    print(f"cgroup delta including sender {(after[0]-before[0])/1e6:.3f} CPU s, {(after[1]-before[1])/2**20:.1f} MiB")
PY
sleep .2
exitnet nft list chain inet sink input | grep 'counter packets 100000 '
conntrack -L -p udp --src-nat 2>/dev/null | awk '{
    for(i=1;i<=NF;i++) if($i~/^dst=203.0.113./) sources[$i]++
} END {for(ip in sources) {print ip,sources[ip]; total+=sources[ip]} if(length(sources)!=2 || total!=100000)exit 1}'

if [[ $1 == timed ]]; then
    # 100k real dynamic keys. Losing one exit keeps every other assignment.
    # No keys are written to disk or printed in the test log.
    name=$(nft -t list table inet gre_manager | awk '$1=="map" && $2~/^mem_F000001_/ {print $2}')
    count_leases() {
        nft -nn -s list map inet gre_manager "$name" |
            awk '{n+=gsub(/ : 203[.]0[.]113[.][0-9]+ [.] 43582/,"&"); down+=gsub(/ : 203[.]0[.]113[.]22 [.] 43582/,"&")} END{print n+0,down+0}'
    }
    counts=$(count_leases)
    read -r total down <<< "$counts"
    ((total == 100000 && down > 0 && down < total))
    (
        trap 'rm -f "$GTM_RUN_DIR/excluded.tsv" "$GTM_RUN_DIR/rules.nft"' EXIT
        printf 'F000001\t%s\t3\n' "$targets" > "$GTM_RUN_DIR/excluded.tsv"
        time gtm_nft_apply "$GTM_RUN_DIR/rules.nft"
        [[ $(count_leases) == "$((total-down)) 0" ]]
        : > "$GTM_RUN_DIR/excluded.tsv"
        gtm_nft_apply "$GTM_RUN_DIR/rules.nft"
        [[ $(count_leases) == "$((total-down)) 0" ]]
    )
    printf 'PASS: %d expired by failover, %d retained across return\n' "$down" "$((total-down))"
fi
