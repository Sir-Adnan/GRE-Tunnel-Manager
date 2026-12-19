#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != isolated ]]; then exec unshare -n bash "$0" isolated; fi
[[ -z $(ip route show) && -z $(ip -o address show scope global) ]] || exit 1
source ./gre.sh
GTM_CONFIG_DIR=$(mktemp -d)
GTM_RUN_DIR=$GTM_CONFIG_DIR
gtm_paths; gtm_guard_paths
gtm_guard_ufw_sync() { :; }
unshare -n sleep 90 & peer=$!
trap 'kill "$peer" || :; rm -f "$GTM_GUARD_FILE"; rmdir "$GTM_CONFIG_DIR"' EXIT
sleep .15
remote() { nsenter -t "$peer" -n "$@"; }
ip link add local0 type veth peer name remote0 netns "$peer"
ip link set local0 up; remote ip link set remote0 up
ip addr add 192.0.2.1/24 dev local0
ip addr add 192.0.2.3/24 dev local0
remote ip addr add 192.0.2.2/24 dev remote0
ip addr add 2001:db8::1/64 dev local0 nodad
remote ip addr add 2001:db8::2/64 dev remote0 nodad
# Datagram ping sockets need no external ping utility.
probe() {
    python3 - "$@" <<'PY'
import socket,struct,sys
address,expected=sys.argv[1:]
v6=":" in address
with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,socket.SOCK_DGRAM,58 if v6 else 1) as s:
    s.settimeout(.5)
    s.sendto(struct.pack("!BBHHH",128 if v6 else 8,0,0,1,1),(address,0))
    try: reply=s.recv(256)[0]==(129 if v6 else 0)
    except TimeoutError: reply=False
    assert reply==(expected=="ok"),(address,expected)
PY
}
check() { remote bash -c "$(declare -f probe); probe $1 $2"; }
sysctl -qw 'net.ipv4.ping_group_range=0 2147483647'
remote sysctl -qw 'net.ipv4.ping_group_range=0 2147483647'
check 192.0.2.1 ok; check 2001:db8::1 ok
printf 'echo\t4\tblock\t0\tlocal0\t192.0.2.1\t-\necho\t6\tallow\t0\t-\t-\t2001:db8:1::/64\n' > "$GTM_GUARD_FILE"
gtm_guard_apply
check 192.0.2.1 blocked; check 192.0.2.3 ok; check 2001:db8::1 blocked
probe 192.0.2.2 ok; probe 2001:db8::2 ok
printf 'echo\t4\tallow\t0\t-\t-\t192.0.2.2\necho\t6\tlimit\t1\t-\t-\t-\n' > "$GTM_GUARD_FILE"
gtm_guard_apply
check 192.0.2.1 ok; check 2001:db8::1 ok; check 2001:db8::1 blocked
rm "$GTM_GUARD_FILE"; gtm_guard_apply
check 2001:db8::1 ok
echo "PASS scoped IPv4/IPv6 echo, outbound replies, trusted monitors, rate and removal"
