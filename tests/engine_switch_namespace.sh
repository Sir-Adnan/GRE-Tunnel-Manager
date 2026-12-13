#!/usr/bin/env bash
# Moves one saved connection through every installed engine with real traffic,
# in a private network namespace. systemctl is replaced by a small runner of
# the generated units; nothing touches the host's services or ruleset.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${GTM_INSIDE_TEST_NS:-0} != 1 ]]; then
    exec unshare -n env GTM_INSIDE_TEST_NS=1 bash "$0"
fi
root=$(mktemp -d)
export GTM_CONFIG_DIR=$root/etc GTM_RUN_DIR=$root/run GTM_SERVICE_DIR=$root/units GTM_RUNTIME=$root/lib/apply.sh GTM_SYSCTL_DIR=$root/sysctl
mkdir -p "$root"/{bin,etc,run,units,lib,sysctl,pids}
cleanup() {
    local status=$? file
    for file in "$root"/pids/*; do [[ ! -f $file ]] || kill "$(<"$file")" 2>/dev/null || true; done
    for file in "${server_pid:-}" "${client_ns:-}" "${backend_ns:-}"; do [[ -z $file ]] || kill "$file" 2>/dev/null || true; done
    ((status == 0)) || tail -n 20 "$root"/*.log >&2 2>/dev/null || true
    [[ $root == /tmp/tmp.* && -d $root ]] || return 1
    find "$root" -mindepth 1 -depth -delete; rmdir "$root"
}
trap cleanup EXIT

cat > "$root/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
root=${0%/bin/systemctl}
args=(); now=0
for a in "$@"; do case $a in --now) now=1;; -*) ;; *) args+=("$a");; esac; done
verb=${args[0]:-}; unit=${args[1]:-}; unit=${unit%.service}; pid=$root/pids/$unit
running() { [[ -f $pid ]] && kill -0 "$(<"$pid")" 2>/dev/null; }
stop() { ! running || { kill "$(<"$pid")"; while running; do sleep 0.05; done; }; rm -f "$pid"; }
start() {
    local command; command=$(sed -n 's/^ExecStart=//p' "$root/units/$unit.service")
    sed -n 's/^ExecStartPre=//p' "$root/units/$unit.service" | while read -r pre; do ${pre#-}; done
    # shellcheck disable=SC2086
    setsid $command >> "$root/$unit.log" 2>&1 < /dev/null &
    echo $! > "$pid"
}
case $verb in
    is-active) running;;
    restart|start) [[ $unit == gtm-* ]] || exit 0; stop; start;;
    reload) kill -USR2 "$(<"$pid")";;
    disable|stop) ((now)) || [[ $verb == stop ]] || exit 0; stop;;
    *) exit 0;;
esac
STUB
chmod +x "$root/bin/systemctl"; export PATH=$root/bin:$PATH

unshare -n sleep infinity & client_ns=$!
unshare -n sleep infinity & backend_ns=$!
sleep 0.2
ip link set lo up
link() { # name, our address, peer namespace, its addresses...
    local name=$1 ours=$2 peer=$3 address; shift 3
    ip link add "$name" type veth peer name "p$name"
    ip link set "p$name" netns "$peer"
    ip addr add "$ours/24" dev "$name"; ip link set "$name" up
    for address in "$@"; do nsenter -t "$peer" -n ip addr add "$address/24" dev "p$name"; done
    nsenter -t "$peer" -n ip link set "p$name" up
    nsenter -t "$peer" -n ip link set lo up
    nsenter -t "$peer" -n ip route add default via "$ours"
}
link in0 192.0.2.10 "$client_ns" 192.0.2.2 192.0.2.3
link out0 203.0.113.1 "$backend_ns" 203.0.113.20 203.0.113.21
sysctl -qw net.ipv4.ip_forward=1
cat > "$root/server.py" <<'PY'
import socket, threading
def serve(ip, port):
    s = socket.create_server((ip, port))
    while True:
        c, _ = s.accept(); c.sendall(f"{ip}:{port}\n".encode()); c.close()
for ip in ("203.0.113.20", "203.0.113.21"):
    for port in (443, 3000, 3001, 3002):
        threading.Thread(target=serve, args=(ip, port)).start()
PY
nsenter -t "$backend_ns" -n python3 "$root/server.py" > "$root/server.log" 2>&1 & server_pid=$!
sleep 0.5

ask() { # port, source address: which destination answers
    nsenter -t "$client_ns" -n python3 - "$1" "${2:-192.0.2.2}" <<'PY'
import socket, sys
c = socket.create_connection(("192.0.2.10", int(sys.argv[1])), 2, (sys.argv[2], 0))
c.settimeout(2); print(c.recv(64).decode().strip())
PY
}
answers() { local i; for i in {1..12}; do ask "$1"; done | sort -u | tr '\n' ' '; }
fail() { printf 'engine switch: %s\n' "$*" >&2; exit 1; }
api() { bash ./gre.sh --api "$@"; }
state() { grep -v '^#' "$GTM_CONFIG_DIR/connections.tsv"; }

pool='203.0.113.20:443@1,203.0.113.21:443@1'
row() { # engine strategy version options
    printf 'F000001\tPool\t%s\ttcp\t192.0.2.10\t28443\t%s\t1\tmasquerade\tany\t%s\t%s' "$1" "$2" "$pool" "$3"
    [[ -z ${4:-} ]] || printf '\t%s' "$4"
    printf '\n'
}
first=$(row nftables roundrobin 1)
printf '%s\n' "F000000${first#F000001}" | api create > "$root/create.log"
[[ $(answers 28443) == '203.0.113.20:443 203.0.113.21:443 ' ]] || fail "nftables does not reach both: $(answers 28443)"

steps=('haproxy leastconn 2 check_mode=tcp;log=off' 'iptables random 1' 'haproxy roundrobin 2 check_mode=tcp;log=off' 'nftables source 1')
if command -v realm >/dev/null; then steps+=('realm roundrobin 3 log=off' 'haproxy roundrobin 2 log=off' 'realm source 3 log=off' 'iptables random 1'); else printf 'realm is not installed: its steps are skipped\n'; fi
for step in "${steps[@]}"; do
    read -r engine strategy version options <<< "$step"
    before=$(state)
    printf '%s\n%s\n' "$before" "$(row "$engine" "$strategy" "$version" "$options")" | api update > "$root/update.log" 2>&1 || { cat "$root/update.log" >&2; fail "update to $engine failed"; }
    [[ $(state | cut -f3) == "$engine" ]] || fail "saved engine is not $engine"
    got=$(answers 28443)
    if [[ $strategy == source ]]; then [[ $got =~ ^203\.0\.113\.2[01]:443\ $ ]] || fail "$engine/$strategy: $got"
    else [[ $got == '203.0.113.20:443 203.0.113.21:443 ' ]] || fail "$engine/$strategy does not reach both: $got"; fi
    # Nothing of the engine before stays behind.
    kernel=$(nft list table inet gre_manager 2>/dev/null | grep -c 'gtm-F000001' || true)
    nat=$(iptables-save -t nat 2>/dev/null | grep -c 'gtm-F000001' || true)
    [[ $engine == nftables || $kernel == 0 ]] || fail "nftables rules stayed after $engine"
    [[ $engine == iptables || $nat == 0 ]] || fail "iptables rules stayed after $engine"
    if [[ $engine == nftables || $engine == iptables ]]; then [[ ! -e $GTM_SERVICE_DIR/gtm-F000001.service && ! -e $root/pids/gtm-F000001 ]] || fail "the relay service stayed after $engine"; fi
    printf 'ok %s (%s): %s\n' "$engine" "$strategy" "$got"
done

# A kernel range moved to a relay: one connection per port, the access list of
# the first on every one of them.
before=$(state)
range=$'F000001\tRange\tnftables\ttcp\t192.0.2.10\t29000-29002\trandom\t1\tmasquerade\tany\t203.0.113.20:3000-3002@1,203.0.113.21:3000-3002@1\t1'
printf '%s\n%s\n' "$before" "$range" | api update > "$root/update.log" 2>&1 || { cat "$root/update.log" >&2; fail 'range update failed'; }
[[ $(answers 29001) == '203.0.113.20:3001 203.0.113.21:3001 ' ]] || fail "range: $(answers 29001)"
printf '# Traffic Manager firewall v1\nprotect\tprivate\t0\nprotect\tsmtp\t0\naccess\tF000001\tallow\t0\t0\t192.0.2.2\n' > "$GTM_CONFIG_DIR/firewall.tsv"
{
    printf '%s\n' "$range"
    for i in 0 1 2; do
        id=F000000; ((i)) || id=F000001
        printf '%s\tRange-%d\thaproxy\ttcp\t192.0.2.10\t%d\troundrobin\t1\tmasquerade\tany\t203.0.113.20:%d@1,203.0.113.21:%d@1\t2\tlog=off\n' "$id" $((29000 + i)) $((29000 + i)) $((3000 + i)) $((3000 + i))
    done
} | api update > "$root/update.log" 2>&1 || { cat "$root/update.log" >&2; fail 'split failed'; }
[[ $(state | cut -f1,3,6 | tr '\t\n' '  ') == 'F000001 haproxy 29000 F000002 haproxy 29001 F000003 haproxy 29002 ' ]] || fail "split: $(state)"
for i in 0 1 2; do
    [[ $(answers $((29000 + i))) == "203.0.113.20:$((3000 + i)) 203.0.113.21:$((3000 + i)) " ]] || fail "split port $((29000 + i))"
    if ask $((29000 + i)) 192.0.2.3 2>/dev/null | grep -q .; then fail "port $((29000 + i)) is open to everyone"; fi
done
printf 'ok a range split into three relays keeps its destinations and access list\n'
