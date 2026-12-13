# Changes to one end of an existing paired tunnel (v1.8.1+): new settings, on,
# off and delete. The Controller sends the same change to both servers; each
# end keeps what it needs to go back until the change is confirmed.
#
#   pair-check-link ACTION ID [...]          prints the revision to apply
#   pair-apply-link REVISION ACTION ID [...] prints "keep STATE", then a digest
#   pair-verify-link ACTION ID DIGEST        nobody touched it since
#   pair-undo-link ACTION ID DIGEST STATE    puts the previous end back
#
# ACTION is update, delete, on or off. An update takes ROLE REMOTE BIND MTU for
# GRE, the reverse-create line on stdin for a reverse tunnel, or nothing to
# change only the display name. STATE is COPY,ACTIVE,BOOT: the copy made before
# the change ("-" when none was needed) and how the service ran.
# Exit 75 refuses before any change; exit 76 means the previous end runs again.

gtm_pair_link_id() { [[ $1 =~ ^gre-tun-([1-9][0-9]{0,2})$ ]] && gtm_uint "${BASH_REMATCH[1]}" 1 250 || gtm_reverse_id "$1"; }

# Digest of everything ID is made of; fails when ID is not a manager unit.
gtm_pair_link_digest() {
    local id=$1 file sum
    [[ -f $GTM_SERVICE_DIR/$id.service && ! -L $GTM_SERVICE_DIR/$id.service ]] || return 1
    if [[ $id == gre-tun-* ]]; then
        gtm_owned_gre "${id#gre-tun-}" || return 1
        GTM_REVERSE_FILES=("$id.service")
    else
        gtm_reverse_files "$id"
        [[ -f $(gtm_reverse_path "${GTM_REVERSE_FILES[1]}") ]] || return 1
    fi
    sum=$(for file in "${GTM_REVERSE_FILES[@]}"; do
        file=$(gtm_reverse_path "$file")
        [[ ! -L $file ]] || exit 1
        [[ ! -f $file ]] || sha256sum "$file" || exit 1
    done | sha256sum) || return 1
    printf '%s' "${sum%% *}"
}

gtm_pair_link_absent() {
    local file
    if [[ $1 == gre-tun-* ]]; then GTM_REVERSE_FILES=("$1.service"); else gtm_reverse_files "$1"; fi
    for file in "${GTM_REVERSE_FILES[@]}"; do
        file=$(gtm_reverse_path "$file")
        [[ ! -e $file && ! -L $file ]] || return 1
    done
}

# What confirm and undo compare after ACTION: the files, and for on and off how
# the service runs. A delete that found nothing proves that nothing is there.
gtm_pair_link_proof() {
    local action=$1 id=$2 digest sum
    case $action in
        delete) gtm_pair_link_absent "$id" || return 1; digest=absent;;
        update) digest=$(gtm_pair_link_digest "$id") || return 1;;
        on|off)
            digest=$(gtm_pair_link_digest "$id") || return 1
            if [[ $action == on ]]; then gtm_reverse_is_active "$id" || return 1
            else ! gtm_reverse_is_active "$id" || return 1; fi;;
        *) return 1;;
    esac
    sum=$(printf '%s %s %s\n' "$action" "$id" "$digest" | sha256sum) || return 1
    printf '%s\n' "${sum%% *}"
}

# The instance ID becomes with LINE. The name and the role stay.
gtm_pair_link_next() {
    local id=$1 line=$2 engine name role rest
    IFS=$'\t' read -r engine name role rest <<< "$line"
    GTM_PAIR_NEXT="gtm-$engine-$role-$name"
    gtm_reverse_id "$GTM_PAIR_NEXT" && [[ ${GTM_PAIR_NEXT#gtm-*-} == "${id#gtm-*-}" ]]
}

# Read-only check of new reverse settings while the tunnel still runs: an
# engine that is missing is installed by the apply step, and the new ports must
# be free unless this tunnel holds them already.
gtm_pair_link_reverse_check() {
    local id=$1 line=$2 engine name role host control public local_ip local_port proto transport rest config link_proto=tcp
    gtm_pair_link_next "$id" "$line" || return 1
    IFS=$'\t' read -r engine name role host control public local_ip local_port proto transport rest <<< "$line"
    if gtm_pair_link_engine_missing "$engine" "$role"; then
        gtm_need curl && [[ $(uname -m) == x86_64 || $(uname -m) == aarch64 ]] || return 1
        # The aarch64 rathole build has neither WebSocket nor TLS.
        [[ $engine != rathole || $transport == noise || $transport == plain || $(uname -m) == x86_64 ]] || return 1
        (gtm_recovery_reverse_parse "$line") || return 1
    else gtm_reverse_precheck "$line" || return 1; fi
    [[ $GTM_PAIR_NEXT == "$id" ]] || gtm_pair_link_absent "$GTM_PAIR_NEXT" || return 1
    [[ $role == entrance ]] || return 0
    gtm_local_address "$host" || return 1
    gtm_reverse_files "$id"; config=$(gtm_reverse_path "${GTM_REVERSE_FILES[1]}")
    case $transport in quic|kcp|udp) link_proto=udp;; esac
    grep -qw -- "$control" "$config" || gtm_port_available "$link_proto" "$host" "$control" || return 1
    grep -qw -- "$public" "$config" || gtm_port_available "$proto" "$host" "$public"
}

gtm_pair_link_engine_missing() {
    local binary=$1
    [[ $1 != frp ]] || { binary=frps; [[ $2 == entrance ]] || binary=frpc; }
    ! command -v "$binary" >/dev/null 2>&1
}

gtm_pair_link_gre_check() {
    local id=$1 role=$2 remote=$3 bind=$4 mtu=$5 maximum=1472 tid=${1#gre-tun-}
    gtm_ip "$remote" && gtm_ip "$bind" && gtm_gre_endpoints "$tid" && gtm_gre_shape "$tid" && [[ $G_ROLE == "$role" ]] || return 1
    gtm_same_family "$remote" "$G_REMOTE" && gtm_same_family "$bind" "$G_REMOTE" && gtm_local_address "$bind" || return 1
    [[ $remote != *:* ]] || maximum=1452
    gtm_gre_options "$tid"
    ((G_FOU == 0)) || maximum=$GTM_GRE_FOU_MTU
    gtm_uint "$mtu" 1280 "$maximum"
}

# Prints the revision: what this end is now. ID may be gone before a delete.
gtm_pair_link_check() {
    local action=$1 id=$2 line=$3 sum
    shift 3
    gtm_need sha256sum && gtm_need systemctl && gtm_pair_link_id "$id" || return 1
    if [[ $action == delete ]] && gtm_pair_link_absent "$id"; then gtm_pair_link_proof delete "$id"; return $?; fi
    sum=$(gtm_pair_link_digest "$id") || return 1
    case $action in
        on|off) (($#==0)) && [[ -z $line ]] || return 1;;
        delete)
            (($#==0)) && [[ -z $line ]] || return 1
            [[ $id != gre-tun-* ]] || gtm_link_remove_guard "${id#gre-tun-}" >&2 || return 1;;
        update)
            if [[ $id == gre-tun-* ]]; then
                [[ -z $line ]] && (($#==0 || $#==4)) || return 1
                (($#==0)) || gtm_pair_link_gre_check "$id" "$@" >&2 || return 1
            else
                (($#==0)) || return 1
                [[ -z $line ]] || gtm_pair_link_reverse_check "$id" "$line" >&2 || return 1
            fi;;
        *) return 1;;
    esac
    printf '%s\n' "$sum"
}

# Newest copy of ID made by ACTION; only meaningful right after making one.
gtm_pair_link_copy() {
    local id=$1 action=$2 point
    if [[ $id == gre-tun-* ]]; then
        point=$(gtm_gre_snapshots | grep -- "-$id-$action\\.service\$" | head -n 1)
    else point=$(gtm_reverse_snapshots | grep -- "-$id-$action\$" | head -n 1); fi
    [[ -n $point ]] && printf '%s' "$point"
}

gtm_pair_link_power() {
    local action=$1 id=$2
    if [[ $action == off ]]; then systemctl disable --now "$id"; return $?; fi
    systemctl enable --now "$id" || return 1
    [[ $id == gre-tun-* ]] || sleep 1
    gtm_reverse_is_active "$id"
}

# Puts the service back to how it ran: ACTIVE and BOOT are 1 or 0.
gtm_pair_link_run() {
    local id=$1 active=$2 boot=$3
    if ((boot)); then systemctl enable "$id"; else systemctl disable "$id"; fi || return 1
    if ((active)); then gtm_reverse_is_active "$id" || systemctl start "$id"
    else ! gtm_reverse_is_active "$id" || systemctl stop "$id"; fi
}

gtm_pair_link_apply() {
    local revision=$1 action=$2 id=$3 line=$4 actual next copy=- active=0 boot=0 tid engine role
    shift 4
    actual=$(gtm_pair_link_check "$action" "$id" "$line" "$@") && [[ $revision =~ ^[a-f0-9]{64}$ && $revision == "$actual" ]] || return 75
    next=$id; tid=${id#gre-tun-}
    if [[ $action == delete ]] && gtm_pair_link_absent "$id"; then
        printf 'keep -,0,0\n'; gtm_pair_link_proof delete "$id"; return $?
    fi
    ! gtm_reverse_is_active "$id" || active=1
    ! gtm_reverse_is_enabled "$id" || boot=1
    case $action in
        on|off) gtm_pair_link_power "$action" "$id" >&2 || { gtm_pair_link_run "$id" "$active" "$boot" >&2 && return 76; return 1; };;
        delete)
            if [[ $id == gre-tun-* ]]; then gtm_link_delete "$tid" >&2; else gtm_reverse_remove "$id" >&2; fi || return 1
            copy=$(gtm_pair_link_copy "$id" delete) || return 1;;
        update)
            if (($#)); then
                gtm_link_update "$tid" "$2" "$3" "$4" >&2 || { [[ $(gtm_pair_link_digest "$id") == "$revision" ]] && return 76; return 1; }
            elif [[ -n $line ]]; then
                IFS=$'\t' read -r engine _ role _ <<< "$line"
                if gtm_pair_link_engine_missing "$engine" "$role"; then gtm_install_components "$engine" >&2 || return 75; fi
                gtm_pair_link_next "$id" "$line"; next=$GTM_PAIR_NEXT
                gtm_reverse_update "$id" "$(gtm_reverse_revision "$id")" "$line" >&2 || {
                    [[ $(gtm_pair_link_digest "$id") == "$revision" ]] && { ((active == 0)) || gtm_reverse_is_active "$id"; } && return 76
                    return 1
                }
            fi
            # Unchanged settings leave the tunnel alone and make no copy.
            if [[ $(gtm_pair_link_digest "$id") != "$revision" ]]; then copy=$(gtm_pair_link_copy "$id" update) || return 1; fi;;
    esac
    printf 'keep %s,%d,%d\n' "$copy" "$active" "$boot"
    gtm_pair_link_proof "$action" "$next"
}

# ID is the instance as ACTION left it; after an engine change the copy names
# the one that comes back.
gtm_pair_link_undo() {
    local action=$1 id=$2 digest=$3 state=$4 copy active boot old
    [[ $state =~ ^([a-zA-Z0-9_.-]{1,160}),([01]),([01])$ ]] || return 1
    copy=${BASH_REMATCH[1]}; active=${BASH_REMATCH[2]}; boot=${BASH_REMATCH[3]}
    [[ $(gtm_pair_link_proof "$action" "$id") == "$digest" ]] || return 1
    case $action in
        on|off) gtm_pair_link_run "$id" "$active" "$boot" >&2; return $?;;
        update|delete) [[ $copy != - ]] || return 0;;
        *) return 1;;
    esac
    if [[ $id == gre-tun-* ]]; then
        gtm_gre_restore "$copy" >&2 && gtm_pair_link_run "$id" "$active" "$boot" >&2
        return $?
    fi
    gtm_reverse_snapshot_valid "$copy" && old=$GTM_REVERSE_OF || return 1
    [[ $action == delete ]] || gtm_reverse_delete "$id" >&2 || return 1
    gtm_reverse_put "$copy" "$old" "$active" "$boot" >&2
}

gtm_pair_link_api() {
    local operation=$1 revision='' action id line='' extra GTM_REVERSE_LINE='' result=1
    shift
    if [[ $operation == pair-apply-link ]]; then revision=${1:-}; shift; fi
    action=${1:-}; id=${2:-}
    (($#>=2)) && shift 2 || return 2
    if [[ $action == update && $id != gre-tun-* && ( $operation == pair-check-link || $operation == pair-apply-link ) ]]; then
        # An empty line changes the display name only.
        if IFS= read -r extra && [[ -n $extra ]]; then gtm_reverse_read <<< "$extra" || return 2; line=$GTM_REVERSE_LINE; fi
    fi
    gtm_prepare && gtm_lock || return 1
    case $operation in
        pair-check-link) gtm_pair_link_check "$action" "$id" "$line" "$@"; result=$?;;
        pair-apply-link) gtm_pair_link_apply "$revision" "$action" "$id" "$line" "$@"; result=$?;;
        pair-verify-link) (($#==1)) && gtm_pair_link_id "$id" && [[ $(gtm_pair_link_proof "$action" "$id") == "$1" ]]; result=$?;;
        pair-undo-link) (($#==2)) && gtm_pair_link_id "$id" && gtm_pair_link_undo "$action" "$id" "$@"; result=$?;;
    esac
    gtm_unlock
    return "$result"
}

# The name both servers show for a paired tunnel; "-" goes back to its own.
gtm_pair_name() {
    local id=$1 name
    IFS= read -r name || return 2
    gtm_pair_link_id "$id" && { [[ $name == - ]] || gtm_name "$name"; } || return 2
    gtm_prepare && gtm_lock || return 1
    gtm_pair_link_digest "$id" >/dev/null && gtm_metadata_forget "$id" && { [[ $name == - ]] || gtm_metadata_adopt "$id" "$name"; }
    local result=$?
    gtm_unlock
    return "$result"
}
