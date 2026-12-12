# GRE tunnel edits, inner networks, before-change snapshots, restore and bulk
# creation. Callers hold the manager lock. Units are rewritten line by line, so
# a tunnel keeps everything an earlier release wrote into it.
GTM_GRE_SNAPSHOTS_MAX=60
GTM_GRE_BATCH_MAX=32

# A private IPv4 /30 network address (10/8, 172.16/12, 192.168/16, 100.64/10).
gtm_gre_inner_valid() {
    local a b c d
    gtm_ipv4 "$1" || return 1
    IFS=. read -r a b c d <<< "$1"
    (( 10#$d % 4 == 0 )) || return 1
    (( 10#$a == 10 || (10#$a == 172 && 10#$b >= 16 && 10#$b <= 31) || (10#$a == 192 && 10#$b == 168) || (10#$a == 100 && 10#$b >= 64 && 10#$b <= 127) ))
}

# The /30 network address of an IPv4 address.
gtm_gre_network() {
    local a b c d
    gtm_ipv4 "$1" || return 1
    IFS=. read -r a b c d <<< "$1"
    printf '%s.%s.%s.%d' "$a" "$b" "$c" "$(( 10#$d & 252 ))"
}

# Sets G_INNER (the /30 network), G_INNER_LOCAL and G_INNER_PEER from an owned
# GRE unit (or a saved copy of one with FILE).
gtm_gre_inner() {
    local file=${2:-$GTM_SERVICE_DIR/gre-tun-$1.service} line pattern='^ExecStart=/sbin/ip addr add ([0-9.]+)/30 dev [^ ]+$' host
    G_INNER=''; G_INNER_LOCAL=''; G_INNER_PEER=''
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ $pattern ]] || continue
        G_INNER_LOCAL=${BASH_REMATCH[1]}; break
    done < "$file"
    G_INNER=$(gtm_gre_network "$G_INNER_LOCAL") || return 1
    host=$(( ${G_INNER_LOCAL##*.} - ${G_INNER##*.} ))
    case $host in
        1) G_INNER_PEER="${G_INNER%.*}.$(( ${G_INNER##*.} + 2 ))";;
        2) G_INNER_PEER="${G_INNER%.*}.$(( ${G_INNER##*.} + 1 ))";;
        *) return 1;;
    esac
}

# Refuses an inner network another managed tunnel (other than TID) or an
# address on this server already uses. Addresses on TID's own interfaces do not
# count: they are the tunnel being replaced. Overwrites G_INNER*.
gtm_gre_inner_free() {
    local inner=$1 tid=$((10#$2)) unit other address device
    for unit in "$GTM_SERVICE_DIR"/gre-tun-*.service; do
        [[ -f $unit && ! -L $unit ]] || continue
        other=${unit##*/gre-tun-}; other=${other%.service}
        [[ $other =~ ^[0-9]{1,3}$ ]] && ((10#$other != 10#$tid)) || continue
        gtm_gre_inner "$other" 2>/dev/null || continue
        [[ $G_INNER != "$inner" ]] || { gtm_error "GRE $((10#$other)) already uses the inner network $inner/30."; return 1; }
    done
    command -v ip >/dev/null 2>&1 || return 0
    while read -r device address; do
        [[ $device != "gre$tid" && $device != "gre-out-$tid" ]] || continue
        address=${address%/*}
        [[ $(gtm_gre_network "$address" 2>/dev/null) != "$inner" ]] || { gtm_error "This server already has $address, inside $inner/30."; return 1; }
    done < <(ip -o -4 address show 2>/dev/null | awk '{sub(/@.*/, "", $2); print $2, $4}')
}

# Interface, role and MTU of an owned unit: sets G_IFACE, G_ROLE and G_MTU
# (empty when the unit sets none).
gtm_gre_shape() {
    local tid=$((10#$1)) file=${2:-$GTM_SERVICE_DIR/gre-tun-$1.service} line pattern='^ExecStart=/sbin/ip link set dev [^ ]+ mtu ([0-9]+)$'
    G_IFACE="gre$tid"; G_ROLE=kharej; G_MTU=''
    if grep -q -- "gre-out-$tid\\b" "$file"; then G_IFACE="gre-out-$tid"; G_ROLE=iran; fi
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ $pattern ]] && G_MTU=${BASH_REMATCH[1]}
    done < "$file"
    return 0
}

gtm_gre_snapshot_dir() { printf '%s/backups/gre' "$GTM_CONFIG_DIR"; }
gtm_gre_snapshot_valid() { [[ $1 =~ ^[0-9]{8}T[0-9]{6}-[0-9]{19}-gre-tun-([1-9][0-9]{0,2})-(update|delete|readdress|restore)\.service$ ]]; }

# Saves the current unit of TID before ACTION changes or removes it. The first
# line keeps its display name, if any; the rest is the unit as it was.
gtm_gre_snapshot() {
    local tid=$((10#$1)) action=$2 unit dir point name tmp file
    local -a points=()
    unit="$GTM_SERVICE_DIR/gre-tun-$tid.service"
    [[ -f $unit && ! -L $unit ]] || return 1
    dir=$(gtm_gre_snapshot_dir)
    mkdir -p "$dir" && chmod 700 "$dir" || return 1
    point=$(gtm_restore_point_path) || return 1
    point=${point##*/}; point=${point%-*.tsv}
    name=$(gtm_metadata_name "gre-tun-$tid")
    tmp=$(mktemp "$dir/.snapshot.XXXXXX") || return 1
    { printf '# GTM display name: %s\n' "${name:--}"; cat "$unit"; } > "$tmp" && chmod 600 "$tmp" &&
        mv "$tmp" "$dir/$point-gre-tun-$tid-$action.service" || { rm -f "$tmp"; return 1; }
    mapfile -t points < <(gtm_gre_snapshots)
    for file in "${points[@]:GTM_GRE_SNAPSHOTS_MAX}"; do rm -f -- "$dir/$file"; done
    return 0
}

# Snapshot names, newest first.
gtm_gre_snapshots() {
    local file dir
    dir=$(gtm_gre_snapshot_dir)
    for file in "$dir"/*.service; do
        [[ -f $file && ! -L $file ]] && gtm_gre_snapshot_valid "${file##*/}" && printf '%s\n' "${file##*/}"
    done | LC_ALL=C sort -r
}

# A snapshot's unit content without its display name line.
gtm_gre_snapshot_unit() { tail -n +2 -- "$1"; }

# Read-only: one row per snapshot, newest first:
# point NAME ID ACTION ROLE REMOTE BIND MTU INNER CURRENT DISPLAY
# CURRENT is same, changed or absent; DISPLAY is - without a display name.
gtm_gre_history() {
    local dir name tid action file unit tmp current display
    dir=$(gtm_gre_snapshot_dir)
    tmp=$(mktemp "$GTM_RUN_DIR/gre-history.XXXXXX") || return 1
    while IFS= read -r name; do
        gtm_gre_snapshot_valid "$name" || continue
        tid=${BASH_REMATCH[1]}; action=${BASH_REMATCH[2]}; file="$dir/$name"
        gtm_gre_snapshot_unit "$file" > "$tmp" || continue
        gtm_gre_endpoints "$tid" "$tmp" 2>/dev/null && gtm_gre_inner "$tid" "$tmp" 2>/dev/null && gtm_gre_shape "$tid" "$tmp" || continue
        display=$(head -n 1 -- "$file"); display=${display#\# GTM display name: }
        gtm_name "$display" || display=-
        unit="$GTM_SERVICE_DIR/gre-tun-$tid.service"
        current=absent
        if [[ -f $unit ]]; then current=changed; ! cmp -s "$tmp" "$unit" || current=same; fi
        printf 'point\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$tid" "$action" "$G_ROLE" "$G_REMOTE" "$G_BIND" "${G_MTU:--}" "$G_INNER" "$current" "$display"
    done < <(gtm_gre_snapshots)
    rm -f "$tmp"
}

# Writes CONTENT as the unit of TID and (re)starts it; restores the previous
# unit, or removes a new one, when it does not come up.
gtm_gre_install_unit() {
    local tid=$1 content=$2 unit original='' existed=0 active=0
    unit="$GTM_SERVICE_DIR/gre-tun-$tid.service"
    if [[ -f $unit ]]; then existed=1; original=$(<"$unit") || return 1; systemctl is-active --quiet "gre-tun-$tid" && active=1; fi
    printf '%s\n' "$content" > "$unit.tmp" && chmod 644 "$unit.tmp" && mv "$unit.tmp" "$unit" || { rm -f "$unit.tmp"; return 1; }
    if gtm_owned_gre "$tid" && systemctl daemon-reload; then
        if ((existed)); then
            ((active == 0)) || systemctl restart "gre-tun-$tid" && return 0
        else
            systemctl enable --now "gre-tun-$tid" && return 0
        fi
    fi
    gtm_error "GRE $tid did not start; the previous state was put back."
    if ((existed)); then
        printf '%s\n' "$original" > "$unit.tmp" && chmod 644 "$unit.tmp" && mv "$unit.tmp" "$unit"
        systemctl daemon-reload; ((active == 0)) || systemctl restart "gre-tun-$tid"
    else
        systemctl disable --now "gre-tun-$tid" >/dev/null 2>&1; rm -f "$unit"; systemctl daemon-reload; gtm_units_reset_stale
    fi
    return 1
}

# Puts a snapshot back: the tunnel is recreated if it was deleted, or its unit
# replaced (and saved first, so the restore can be undone the same way).
gtm_gre_restore() {
    local name=$1 dir file tid tmp content hash display current
    gtm_gre_snapshot_valid "$name" || { gtm_error 'Invalid restore point.'; return 2; }
    tid=$((10#${BASH_REMATCH[1]})); dir=$(gtm_gre_snapshot_dir); file="$dir/$name"
    [[ -f $file && ! -L $file ]] || { gtm_error 'Restore point not found.'; return 1; }
    gtm_need ip && gtm_need systemctl || return 1
    tmp=$(mktemp "$GTM_RUN_DIR/gre-restore.XXXXXX") || return 1
    gtm_gre_snapshot_unit "$file" > "$tmp" && content=$(<"$tmp") || { rm -f "$tmp"; return 1; }
    if ! { gtm_gre_endpoints "$tid" "$tmp" && gtm_gre_inner "$tid" "$tmp" && gtm_gre_shape "$tid" "$tmp"; }; then
        rm -f "$tmp"; gtm_error 'The saved tunnel is not a recognized manager unit.'; return 1
    fi
    current="$GTM_SERVICE_DIR/gre-tun-$tid.service"
    if [[ -f $current ]] && cmp -s "$tmp" "$current"; then rm -f "$tmp"; printf 'GRE %d already matches this restore point.\n' "$tid"; return 0; fi
    rm -f "$tmp"
    gtm_local_address "$G_BIND" || { gtm_error "The local IP $G_BIND is not on this server; restore it or change the address first."; return 1; }
    if [[ -f $current ]]; then
        gtm_owned_gre "$tid" || { gtm_error 'The current unit is not a recognized manager unit; inspect it manually.'; return 1; }
    else
        ! ip link show "$G_IFACE" >/dev/null 2>&1 || { gtm_error "Interface $G_IFACE already exists."; return 1; }
    fi
    gtm_gre_inner_free "$G_INNER" "$tid" || return 1
    if [[ -f $current ]]; then hash=$(sha256sum "$current") && gtm_gre_snapshot "$tid" restore || return 1; fi
    display=$(head -n 1 -- "$file"); display=${display#\# GTM display name: }
    gtm_gre_install_unit "$tid" "$content" || return 1
    if [[ -n ${hash:-} ]]; then gtm_metadata_rebind "gre-tun-$tid" "${hash%% *}" || :; fi
    if gtm_name "$display"; then gtm_metadata_adopt "gre-tun-$tid" "$display" || :; fi
    printf 'GRE %d restored from %s.\n' "$tid" "${name:0:15}"
}

# Changes the endpoints and MTU of one tunnel. An MTU change is applied live;
# new endpoints restart the tunnel. The previous unit is saved for restore.
gtm_link_update() {
    local tid=$1 remote=$2 bind=$3 mtu=$4 unit original updated line maximum=1472 active=0 endpoints=0 resized=0 hash
    local tunnel='^(ExecStart=/sbin/ip( -6)? tunnel add [^ ]+ mode (gre|ip6gre) )remote ([^ ]+) local ([^ ]+)( .*)?$'
    local size='^(ExecStart=/sbin/ip link set dev [^ ]+ mtu )([0-9]+)$'
    gtm_uint "$tid" 1 250 && gtm_ip "$remote" && gtm_ip "$bind" || { gtm_error 'Invalid GRE settings.'; return 2; }
    tid=$((10#$tid)); unit="$GTM_SERVICE_DIR/gre-tun-$tid.service"
    [[ -f $unit && ! -L $unit ]] || { gtm_error 'GRE tunnel not found.'; return 1; }
    gtm_gre_endpoints "$tid" && gtm_gre_shape "$tid" || { gtm_error 'Unrecognized GRE unit; edit it manually.'; return 1; }
    gtm_same_family "$remote" "$G_REMOTE" && gtm_same_family "$bind" "$G_REMOTE" || { gtm_error 'A tunnel keeps its address family (IPv4 or IPv6).'; return 1; }
    [[ $remote != *:* ]] || maximum=1452
    gtm_gre_options "$tid"
    ((G_FOU == 0)) || maximum=$GTM_GRE_FOU_MTU
    gtm_uint "$mtu" 1280 "$maximum" || { gtm_error "MTU must be 1280-$maximum."; return 1; }
    mtu=$((10#$mtu))
    [[ $(gtm_ip_key "$remote") == "$(gtm_ip_key "$G_REMOTE")" && $(gtm_ip_key "$bind") == "$(gtm_ip_key "$G_BIND")" ]] || endpoints=1
    [[ $mtu == "${G_MTU:-}" ]] || resized=1
    ((endpoints || resized)) || { printf 'GRE %d already has these settings.\n' "$tid"; return 0; }
    [[ $(gtm_ip_key "$remote") != "$(gtm_ip_key "$bind")" ]] || { gtm_error 'The peer IP must differ from the local IP.'; return 1; }
    ((endpoints == 0)) || [[ $(gtm_ip_key "$bind") == "$(gtm_ip_key "$G_BIND")" ]] || gtm_local_address "$bind" || { gtm_error "The local IP $bind is not on this server."; return 1; }
    [[ -n $G_MTU || $resized == 0 ]] || { gtm_error 'This tunnel has no MTU line to change; edit it manually.'; return 1; }
    original=$(<"$unit") || return 1
    updated=''
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line =~ $tunnel ]]; then line="${BASH_REMATCH[1]}remote $remote local $bind${BASH_REMATCH[6]}"
        elif [[ $line =~ $size ]]; then line="${BASH_REMATCH[1]}$mtu"; fi
        updated+="$line"$'\n'
    done <<< "$original"
    systemctl is-active --quiet "gre-tun-$tid" && active=1
    hash=$(sha256sum "$unit") && gtm_gre_snapshot "$tid" update || { gtm_error 'The tunnel could not be saved for restore; nothing was changed.'; return 1; }
    printf '%s' "$updated" > "$unit.tmp" && chmod 644 "$unit.tmp" && mv "$unit.tmp" "$unit" || { rm -f "$unit.tmp"; return 1; }
    if gtm_owned_gre "$tid" && systemctl daemon-reload; then
        if ((active == 0)); then :
        elif ((endpoints)); then systemctl restart "gre-tun-$tid" || false
        else ip link set dev "$G_IFACE" mtu "$mtu"; fi
    else false; fi || {
        printf '%s\n' "$original" > "$unit.tmp" && chmod 644 "$unit.tmp" && mv "$unit.tmp" "$unit"
        systemctl daemon-reload; ((active == 0 || endpoints == 0)) || systemctl restart "gre-tun-$tid"
        gtm_error "GRE $tid did not accept the change; the previous settings were put back."
        return 1
    }
    gtm_metadata_rebind "gre-tun-$tid" "${hash%% *}" || printf 'Warning: the display name of GRE %d could not be kept.\n' "$tid" >&2
    printf 'GRE %d updated' "$tid"
    ((resized == 0)) || printf '; MTU %d' "$mtu"
    ((endpoints == 0)) || printf '; %s -> %s (restarted)' "$bind" "$remote"
    ((active)) || printf '; the tunnel is stopped and uses this on its next start'
    printf '.\nChange the other server the same way.\n'
}

# Creates up to GTM_GRE_BATCH_MAX tunnels from rows "ID ROLE REMOTE BIND MTU
# [INNER]" (tab-separated). Every row is checked before the first is created;
# then each is created on its own and reported as "result gre-tun-ID done|failed".
gtm_link_create_many() {
    local line tid role remote bind mtu inner extra result=0 count=0
    local -a rows=()
    local -A seen=()
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -n $line ]] || continue
        ((++count <= GTM_GRE_BATCH_MAX)) || { gtm_error "Create at most $GTM_GRE_BATCH_MAX tunnels at once."; return 2; }
        IFS=$'\t' read -r tid role remote bind mtu inner extra <<< "$line"
        [[ -z ${extra:-} ]] && gtm_uint "$tid" 1 250 && [[ $role == kharej || $role == iran ]] && gtm_ip "$remote" && gtm_ip "$bind" && gtm_uint "$mtu" 1280 1472 || { gtm_error "Invalid row $count."; return 2; }
        [[ -z ${inner:-} ]] || gtm_gre_inner_valid "$inner" || { gtm_error "Invalid inner network in row $count."; return 2; }
        [[ ! ${seen[$((10#$tid))]+set} ]] || { gtm_error "GRE ID $((10#$tid)) appears twice."; return 2; }
        seen[$((10#$tid))]=1
        rows+=("$line")
    done
    ((${#rows[@]})) || { gtm_error 'No tunnels to create.'; return 2; }
    for line in "${rows[@]}"; do
        IFS=$'\t' read -r tid role remote bind mtu inner <<< "$line"
        if gtm_link_create "$tid" "$role" "$remote" "$bind" "$mtu" "${inner:-}" >&2; then
            printf 'result\tgre-tun-%d\tdone\n' "$((10#$tid))"
        else
            printf 'result\tgre-tun-%d\tfailed\n' "$((10#$tid))"; result=1
        fi
    done
    return "$result"
}
