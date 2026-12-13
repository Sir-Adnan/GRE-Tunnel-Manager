#!/usr/bin/env bash
# Edits one reverse tunnel on both of its servers with the real engines and
# real traffic: new ports, transports, engines, a refused edit and a restore.
# The two servers are two private network namespaces; systemctl is replaced by
# a small runner of the generated units, so nothing touches the host.
# Engines that are not installed are skipped (GTM_INSTALL_ENGINES=1 downloads
# the pinned releases first).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${GTM_INSIDE_TEST_NS:-0} != 1 ]]; then
    if [[ ${GTM_INSTALL_ENGINES:-0} == 1 ]]; then ( set +eu; source ./gre.sh; gtm_paths; mkdir -p "$GTM_RUN_DIR"; gtm_install_components backhaul gost rathole frp ) >&2; fi
    exec unshare -n env GTM_INSIDE_TEST_NS=1 bash "$0"
fi
root=$(mktemp -d)
mkdir -p "$root"/{a,b}/{bin,etc,run,units,lib,sysctl,pids,boot}
cleanup() {
    local status=$? file
    for file in "$root"/[ab]/pids/*; do [[ ! -f $file ]] || kill "$(<"$file")" 2>/dev/null || true; done
    for file in "${service_pid:-}" "${busy_pid:-}" "${far_ns:-}"; do [[ -z $file ]] || kill "$file" 2>/dev/null || true; done
    ((status == 0)) || tail -n 20 "$root"/[ab]/*.log >&2 2>/dev/null || true
    [[ $root == /tmp/tmp.* && -d $root ]] || return 1
    find "$root" -mindepth 1 -depth -delete; rmdir "$root"
}
trap cleanup EXIT

cat > "$root/a/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
root=${0%/bin/systemctl}
args=(); now=0
for a in "$@"; do case $a in --now) now=1;; -*) ;; *) args+=("$a");; esac; done
verb=${args[0]:-}; unit=${args[1]:-}; unit=${unit%.service}; pid=$root/pids/$unit
running() { [[ -f $pid ]] && kill -0 "$(<"$pid")" 2>/dev/null; }
stop() { ! running || { kill "$(<"$pid")"; while running; do sleep 0.05; done; }; rm -f "$pid"; }
start() {
    local command; command=$(sed -n 's/^ExecStart=//p' "$root/units/$unit.service")
    # shellcheck disable=SC2086
    setsid $command >> "$root/$unit.log" 2>&1 < /dev/null &
    echo $! > "$pid"
}
case $verb in
    is-active) running;;
    is-enabled) if [[ -f $root/boot/$unit ]]; then echo enabled; else echo disabled; exit 1; fi;;
    enable) : > "$root/boot/$unit"; ((now == 0)) || { stop; start; };;
    disable) rm -f "$root/boot/$unit"; ((now == 0)) || stop;;
    start|restart) stop; start;;
    stop) stop;;
    *) exit 0;;
esac
STUB
chmod +x "$root/a/bin/systemctl"; cp "$root/a/bin/systemctl" "$root/b/bin/systemctl"

# a: the entrance (this namespace); b: the server abroad, with the service.
unshare -n sleep infinity & far_ns=$!
sleep 0.2
ip link set lo up
ip link add near type veth peer name far
ip link set far netns "$far_ns"
ip addr add 192.0.2.10/24 dev near; ip link set near up
nsenter -t "$far_ns" -n sh -c 'ip addr add 192.0.2.20/24 dev far; ip link set far up; ip link set lo up'
cat > "$root/service.py" <<'PY'
import socket
s = socket.create_server(("127.0.0.1", 9443))
while True:
    c, _ = s.accept(); c.sendall(b"service abroad\n"); c.close()
PY
nsenter -t "$far_ns" -n python3 "$root/service.py" & service_pid=$!

fail() { printf 'reverse edit: %s\n' "$*" >&2; exit 1; }
on() { # a|b command...
    local side=$1 enter=(); shift
    [[ $side == a ]] || enter=(nsenter -t "$far_ns" -n)
    "${enter[@]}" env GTM_CONFIG_DIR="$root/$side/etc" GTM_RUN_DIR="$root/$side/run" GTM_SERVICE_DIR="$root/$side/units" \
        GTM_RUNTIME="$root/$side/lib/apply.sh" GTM_SYSCTL_DIR="$root/$side/sysctl" PATH="$root/$side/bin:$PATH" "$@"
}
api() { local side=$1; shift; on "$side" bash ./gre.sh --api "$@"; }
answer() { # public port: what a user gets, within ten seconds
    python3 - "$1" <<'PY'
import socket, sys, time
end = time.time() + 10
while time.time() < end:
    try:
        c = socket.create_connection(("192.0.2.10", int(sys.argv[1])), 1); c.settimeout(1)
        data = c.recv(64)
        if data: print(data.decode().strip()); break
    except OSError: pass
    time.sleep(0.2)
PY
}
works() { [[ $(answer "$1") == 'service abroad' ]] || fail "$2 does not carry traffic"; printf 'ok %s\n' "$2"; }
running() { local units=("$root/$1"/units/gtm-*.service); ((${#units[@]} == 1)) || fail "side $1 has ${#units[@]} units"; basename "${units[0]}" .service; }

token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
line() { # side engine transport control public key
    local role=entrance mux=false group=-; [[ $1 == a ]] || role=destination
    [[ $2 != frp ]] || { mux=true; group=tunnel; }
    printf '%s\tist\t%s\t192.0.2.10\t%d\t%d\t127.0.0.1\t9443\ttcp\t%s\t%s\t%s\t%s\t%s\t-\t0\n' "$2" "$role" "$4" "$5" "$3" "$mux" "$token" "$group" "${6:--}"
}
edit() { # side engine transport control public key
    local id revision; id=$(running "$1")
    # shellcheck disable=SC2016
    revision=$(on "$1" bash -c 'source ./gre.sh; gtm_paths; gtm_reverse_revision "$1"' _ "$id")
    line "$@" | api "$1" reverse-update "$id" "$revision"
}
move() { # engine transport control public label: the edit on both servers
    local key
    edit a "$1" "$2" "$3" "$4" "$([[ $1 != rathole ]] || sed -n 's/^local_private_key = "\(.*\)"$/\1/p' "$root"/a/etc/gtm-rathole-*.toml 2>/dev/null)" > "$root/a/edit.log" 2>&1 ||
        { cat "$root/a/edit.log" >&2; fail "entrance: $5"; }
    key=$(sed -n 's/^Noise public key: //p' "$root/a/edit.log")
    [[ -z $key ]] || noise=$key
    edit b "$1" "$2" "$3" "$4" "$([[ $1/$2 != rathole/noise ]] || printf '%s' "$noise")" > "$root/b/edit.log" 2>&1 ||
        { cat "$root/b/edit.log" >&2; fail "destination: $5"; }
    [[ $(running a) == "gtm-$1-entrance-ist" && $(running b) == "gtm-$1-destination-ist" ]] || fail "wrong units after $5"
    works "$4" "$5"
}
have() { command -v "$1" >/dev/null; }

first=''
for engine in backhaul gost rathole; do ! have "$engine" || { first=$engine; break; }; done
[[ -n $first ]] || { printf 'No reverse engine is installed: skipped\n'; exit 0; }
[[ $first != rathole ]] || { printf 'Only rathole is installed: skipped\n'; exit 0; }
for side in a b; do line "$side" "$first" tcp 7000 8443 | api "$side" reverse-create > "$root/$side/create.log" || fail "create on $side"; done
works 8443 "$first tcp, created"

noise=''
move "$first" "$([[ $first == backhaul ]] && echo wssmux || echo mwss)" 7101 8443 "$first over WebSocket TLS, new control port"
! have gost || move gost grpc 7101 8444 'gost gRPC, new engine and public port'
if have rathole; then
    move rathole noise 7102 8444 'rathole Noise, new engine with a new key'
    kept=$noise
    move rathole noise 7103 8444 'rathole Noise, new control port'
    [[ $noise == "$kept" ]] || fail 'the Noise key changed without need'
fi
! have frps || move frp tcp 7104 8445 'frp TCP, new engine'
move "$first" tcp 7105 8445 "$first tcp again"

# An edit that cannot start leaves the tunnel as it was.
python3 -c 'import socket,time; s=socket.create_server(("192.0.2.10", 8500)); time.sleep(600)' & busy_pid=$!
sleep 0.5
before=$(cat "$root"/a/etc/gtm-*-ist.*)
if edit a "$first" tcp 7105 8500 > "$root/a/edit.log" 2>&1; then fail 'a taken port was accepted'; fi
grep -q 'the previous ones were put back' "$root/a/edit.log" || { cat "$root/a/edit.log" >&2; fail 'no rollback message'; }
[[ $(cat "$root"/a/etc/gtm-*-ist.*) == "$before" ]] || fail 'the configuration changed after a refused edit'
works 8445 'refused edit: the previous tunnel runs again'

# Back to the very first settings, from the copies made on the way.
for side in a b; do
    point=$(find "$root/$side/etc/backups/reverse" -mindepth 1 -maxdepth 1 -name '*-update' -printf '%f\n' | sort | head -n 1)
    current=$(running "$side")
    [[ $current == "gtm-$first-"* ]] || fail "unexpected $current"
    api "$side" reverse-restore "$point" > "$root/$side/restore.log" 2>&1 || { cat "$root/$side/restore.log" >&2; fail "restore on $side"; }
done
works 8443 'restored to the first settings'
[[ $(stat -c %a "$root/a/etc/backups/reverse") == 700 ]] || fail 'copies are readable by others'
[[ -z $(find "$root/a/etc/backups/reverse" -type f ! -perm 600) ]] || fail 'a copied file is readable by others'
# The same changes as the Controller sends them to both servers (pair-*-link):
# each end keeps what it needs to go back, and goes back when asked.
declare -A digest keep
declare -A after
link() { # ACTION [engine transport control public]: both ends, entrance first
    local action=$1 side id input revision out
    shift
    for side in a b; do
        id=$(running "$side"); input=''
        (($# == 0)) || input=$(line "$side" "$1" "$2" "$3" "$4" "$([[ $1/$2 != rathole/noise ]] || { [[ $side == a ]] && printf '%s' "$private" || printf '%s' "$noise"; })")
        revision=$(api "$side" pair-check-link "$action" "$id" <<< "$input" | tail -n 1) || fail "check $action on $side"
        out=$(api "$side" pair-apply-link "$revision" "$action" "$id" <<< "$input" 2> "$root/$side/link.log") || { cat "$root/$side/link.log" >&2; fail "apply $action on $side"; }
        keep[$side]=$(sed -n 's/^keep //p' <<< "$out"); digest[$side]=$(tail -n 1 <<< "$out")
        after[$side]=$id; [[ $action != update ]] || after[$side]=$(running "$side")
    done
}
confirm() { local side; for side in a b; do api "$side" pair-verify-link "$1" "${after[$side]}" "${digest[$side]}" < /dev/null || fail "confirm $1 on $side"; done; }
undo() { local side; for side in a b; do api "$side" pair-undo-link "$1" "${after[$side]}" "${digest[$side]}" "${keep[$side]}" < /dev/null > "$root/$side/link.log" 2>&1 || { cat "$root/$side/link.log" >&2; fail "undo $1 on $side"; }; done; }
silent() { if answer 8443 | grep -q .; then fail "$1 still carries traffic"; fi; printf 'ok %s\n' "$1"; }
token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
if have rathole; then
    keys=$(rathole --genkey); private=$(awk '/^Private Key:/ {getline; print; exit}' <<< "$keys"); noise=$(awk '/^Public Key:/ {getline; print; exit}' <<< "$keys")
    link update rathole noise 7106 8443; confirm update; works 8443 'both ends moved to rathole Noise with new secrets'
    undo update; works 8443 "both ends back to $first"
fi
link update "$first" tcp 7107 8443; confirm update; works 8443 'both ends on a new control port'
link off; confirm off; silent 'the tunnel turned off on both servers'
undo off; works 8443 'both ends on again'
link delete; confirm delete; silent 'the tunnel deleted on both servers'
undo delete; works 8443 'both ends back after a delete'
for side in a b; do api "$side" reverse-delete "$(running "$side")" > /dev/null; done
if answer 8443 | grep -q .; then fail 'the tunnel still answers after delete'; fi
printf 'ok deleted on both servers\n'
