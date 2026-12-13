# Reverse tunnel edits, before-change copies and restore. Callers hold the
# manager lock. An edit replaces the whole instance: its files are copied
# first, the old service is stopped and removed, and the ordinary create path
# makes the new one, so both go through the same checks. If the new settings do
# not start, the copy goes back and the tunnel runs as before. The engine may
# change with an edit; the name and this end's role stay, because the other
# server knows the tunnel by them.
GTM_REVERSE_SNAPSHOTS_MAX=60

gtm_reverse_snapshot_dir() { printf '%s/backups/reverse' "$GTM_CONFIG_DIR"; }
# Sets GTM_REVERSE_OF (the instance) and GTM_REVERSE_ACTION.
gtm_reverse_snapshot_valid() {
    local pattern="^[0-9]{8}T[0-9]{6}-[0-9]{19}-(${GTM_REVERSE_ID})-(update|delete|readdress|restore)$"
    [[ $1 =~ $pattern ]] || return 1
    GTM_REVERSE_OF=${BASH_REMATCH[1]}; GTM_REVERSE_ACTION=${BASH_REMATCH[4]}
}

# Every file an instance can own, by name; units live in GTM_SERVICE_DIR and
# the rest in GTM_CONFIG_DIR.
gtm_reverse_files() {
    local id=$1 gateway
    GTM_REVERSE_FILES=("$id.service")
    case $id in
        gtm-gost-*) GTM_REVERSE_FILES+=("$id.yaml");;
        gtm-backhaul-*|gtm-rathole-*) GTM_REVERSE_FILES+=("$id.toml" "$id.crt" "$id.key" "$id.p12");;
        gtm-frp-entrance-*)
            gateway="gtm-gateway-${id#gtm-frp-entrance-}"
            GTM_REVERSE_FILES+=("$id.toml" "$gateway.conf" "$gateway.service");;
        *) GTM_REVERSE_FILES+=("$id.toml");;
    esac
}
gtm_reverse_path() { if [[ $1 == *.service ]]; then printf '%s/%s' "$GTM_SERVICE_DIR" "$1"; else printf '%s/%s' "$GTM_CONFIG_DIR" "$1"; fi; }

# What an edit must have been based on: the saved configuration, with the WSS
# gateway of an FRP entrance (control.reverseRevision computes the same).
gtm_reverse_revision() {
    local id=$1 file sum
    gtm_reverse_files "$id"
    sum=$(for file in "${GTM_REVERSE_FILES[@]}"; do
        [[ $file == *.toml || $file == *.yaml || $file == *.conf ]] || continue
        file=$(gtm_reverse_path "$file")
        [[ ! -f $file ]] || cat -- "$file" || exit 1
    done | sha256sum) || return 1
    printf '%s' "${sum%% *}"
}

# Copies the instance as it is before ACTION; sets GTM_REVERSE_POINT. The copy
# holds keys and tokens, so it is as private as the configuration directory.
gtm_reverse_snapshot() {
    local id=$1 action=$2 dir point name tmp file source
    local -a points=()
    gtm_reverse_id "$id" && [[ -f $GTM_SERVICE_DIR/$id.service && ! -L $GTM_SERVICE_DIR/$id.service ]] || return 1
    dir=$(gtm_reverse_snapshot_dir)
    mkdir -p "$dir" && chmod 700 "$dir" || return 1
    point=$(gtm_restore_point_path) || return 1
    point=${point##*/}; point=${point%-*.tsv}-$id-$action
    name=$(gtm_metadata_name "$id")
    tmp=$(mktemp -d "$dir/.snapshot.XXXXXX") || return 1
    gtm_reverse_files "$id"
    for file in "${GTM_REVERSE_FILES[@]}"; do
        source=$(gtm_reverse_path "$file")
        [[ -e $source || -L $source ]] || continue
        [[ -f $source && ! -L $source ]] && cp "$source" "$tmp/$file" && chmod 600 "$tmp/$file" || { rm -rf -- "$tmp"; return 1; }
    done
    printf '%s\n' "${name:--}" > "$tmp/name" && mv "$tmp" "$dir/$point" || { rm -rf -- "$tmp"; return 1; }
    GTM_REVERSE_POINT=$point
    mapfile -t points < <(gtm_reverse_snapshots)
    for file in "${points[@]:GTM_REVERSE_SNAPSHOTS_MAX}"; do rm -rf -- "${dir:?}/$file"; done
    return 0
}

# Copy names, newest first.
gtm_reverse_snapshots() {
    local entry dir
    dir=$(gtm_reverse_snapshot_dir)
    for entry in "$dir"/*/; do
        entry=${entry%/}
        [[ -d $entry && ! -L $entry ]] && gtm_reverse_snapshot_valid "${entry##*/}" && printf '%s\n' "${entry##*/}"
    done | LC_ALL=C sort -r
}

gtm_reverse_is_active() { systemctl is-active --quiet "$1"; }
gtm_reverse_is_enabled() { [[ $(systemctl is-enabled "$1" 2>/dev/null) == enabled ]]; }

# Puts the copy POINT back into place. ACTIVE and BOOT are 1 or 0.
gtm_reverse_put() {
    local point=$1 id=$2 active=$3 boot=$4 dir file target name
    dir="$(gtm_reverse_snapshot_dir)/$point"
    gtm_reverse_files "$id"
    for file in "${GTM_REVERSE_FILES[@]}"; do
        target=$(gtm_reverse_path "$file")
        [[ -f $dir/$file && ! -L $dir/$file ]] || { rm -f -- "$target"; continue; }
        cp "$dir/$file" "$target.tmp" && { if [[ $file == *.service ]]; then chmod 644 "$target.tmp"; else chmod 600 "$target.tmp"; fi; } &&
            mv "$target.tmp" "$target" || { rm -f "$target.tmp"; return 1; }
    done
    systemctl daemon-reload || return 1
    IFS= read -r name < "$dir/name" || name=-
    if gtm_name "$name"; then gtm_metadata_adopt "$id" "$name" || :; fi
    if ((boot)); then systemctl enable "$id" || return 1; fi
    ((active)) || return 0
    systemctl start "$id" || return 1
    sleep 1
    gtm_reverse_is_active "$id"
}

# Deletes an instance; a copy for restore comes first.
gtm_reverse_remove() {
    local id=$1
    gtm_reverse_id "$id" && [[ -f $GTM_SERVICE_DIR/$id.service ]] || { gtm_error 'Reverse tunnel not found.'; return 1; }
    gtm_reverse_snapshot "$id" delete || { gtm_error 'The tunnel could not be saved for restore; nothing was deleted.'; return 1; }
    gtm_reverse_delete "$id"
}

# Replaces ID with the settings in LINE (the reverse-create fields) when its
# configuration still is REVISION.
gtm_reverse_update() {
    local id=$1 revision=$2 line=$3 next name engine role rest active=0 boot=0 display file
    gtm_reverse_id "$id" && [[ $revision =~ ^[a-f0-9]{64}$ ]] || { gtm_error 'Invalid reverse tunnel.'; return 2; }
    gtm_reverse_files "$id"; file=$(gtm_reverse_path "${GTM_REVERSE_FILES[1]}")
    [[ -f $GTM_SERVICE_DIR/$id.service && -f $file ]] || { gtm_error 'Reverse tunnel not found.'; return 1; }
    IFS=$'\t' read -r engine name role rest <<< "$line"
    next="gtm-$engine-$role-$name"
    gtm_reverse_id "$next" && [[ ${next#gtm-*-} == "${id#gtm-*-}" ]] || { gtm_error 'A reverse tunnel keeps its name and role.'; return 2; }
    [[ $(gtm_reverse_revision "$id") == "$revision" ]] || { gtm_error 'The tunnel changed meanwhile; open it again.'; return 1; }
    gtm_reverse_precheck "$line" || return 1
    if [[ $next != "$id" ]]; then
        gtm_reverse_files "$next"
        for file in "${GTM_REVERSE_FILES[@]}"; do
            file=$(gtm_reverse_path "$file")
            [[ ! -e $file && ! -L $file ]] || { gtm_error "$next already exists."; return 1; }
        done
    fi
    ! gtm_reverse_is_active "$id" || active=1
    ! gtm_reverse_is_enabled "$id" || boot=1
    display=$(gtm_metadata_name "$id")
    gtm_reverse_snapshot "$id" update || { gtm_error 'The tunnel could not be saved for restore; nothing was changed.'; return 1; }
    if gtm_reverse_delete "$id" && gtm_reverse_make "$line" keep; then
        [[ -z $display ]] || gtm_metadata_adopt "$next" "$display" || printf 'Warning: the display name could not be kept.\n' >&2
        # A tunnel that was off proved its new settings and goes off again.
        ((active)) || systemctl stop "$next" || printf 'Warning: the tunnel was off and could not be stopped again.\n' >&2
        ((boot)) || systemctl disable "$next" || printf 'Warning: start at boot could not be turned off again.\n' >&2
        printf 'Updated %s. Change the other server the same way.\n' "$next"
        return 0
    fi
    if gtm_reverse_put "$GTM_REVERSE_POINT" "$id" "$active" "$boot"; then gtm_error 'The new settings did not start; the previous ones were put back.'
    else gtm_error "The new settings did not start and the previous ones need attention: $id."; fi
    return 1
}

# Refuses what can be known before the running tunnel is stopped: invalid
# fields and a missing engine. An entrance's Noise key may still be missing;
# the create path makes one.
gtm_reverse_precheck() {
    local line=$1 engine name role host control public local_ip local_port proto transport mux token group key cert internal sample
    IFS=$'\t' read -r engine name role host control public local_ip local_port proto transport mux token group key cert internal <<< "$line"
    sample=$line
    if [[ $engine == rathole && $role == entrance && $key == - && $transport != tls && $transport != wss ]]; then
        sample="$engine"$'\t'"$name"$'\t'"$role"$'\t'"$host"$'\t'"$control"$'\t'"$public"$'\t'"$local_ip"$'\t'"$local_port"$'\t'"$proto"$'\t'"$transport"$'\t'"$mux"$'\t'"$token"$'\t'"$group"$'\t'"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="$'\t'"$cert"$'\t'"$internal"
    fi
    (gtm_recovery_reverse_parse "$sample") || { gtm_error 'Invalid reverse tunnel settings.'; return 2; }
    case $engine:$role in
        frp:entrance) gtm_need frps;;
        frp:*) gtm_need frpc;;
        *) gtm_need "$engine";;
    esac || return 1
    [[ $role != entrance ]] || gtm_local_address "$host" || { gtm_error "The address $host is not on this server."; return 1; }
}

# Puts a copy back: a deleted tunnel is made again, an edited one returns to
# its saved settings (and is saved first, so the restore can be undone).
gtm_reverse_restore() {
    local point=$1 dir id file target active=1 boot=1 same=1 current='' config
    gtm_reverse_snapshot_valid "$point" || { gtm_error 'Invalid restore point.'; return 2; }
    id=$GTM_REVERSE_OF; dir="$(gtm_reverse_snapshot_dir)/$point"
    [[ -d $dir && ! -L $dir && -f $dir/$id.service && ! -L $dir/$id.service ]] || { gtm_error 'Restore point not found.'; return 1; }
    gtm_reverse_files "$id"; config=$(gtm_reverse_path "${GTM_REVERSE_FILES[1]}")
    [[ -f $dir/${GTM_REVERSE_FILES[1]} ]] && grep -qF -- " $config" "$dir/$id.service" || { gtm_error 'The saved tunnel is not a recognized manager unit.'; return 1; }
    for file in "${GTM_REVERSE_FILES[@]}"; do
        target=$(gtm_reverse_path "$file")
        if [[ -f $dir/$file ]]; then cmp -s "$dir/$file" "$target" || same=0
        elif [[ -e $target || -L $target ]]; then same=0; fi
    done
    ((same == 0)) || { printf '%s already matches this restore point.\n' "$id"; return 0; }
    if [[ -f $GTM_SERVICE_DIR/$id.service ]]; then
        gtm_reverse_is_active "$id" || active=0
        gtm_reverse_is_enabled "$id" || boot=0
        gtm_reverse_snapshot "$id" restore || return 1
        current=$GTM_REVERSE_POINT
        gtm_reverse_delete "$id" || { gtm_reverse_put "$current" "$id" "$active" "$boot"; return 1; }
    fi
    if gtm_reverse_put "$point" "$id" "$active" "$boot"; then printf '%s restored from %s.\n' "$id" "${point:0:15}"; return 0; fi
    gtm_error 'The saved tunnel did not start.'
    gtm_reverse_delete "$id"
    [[ -z $current ]] || gtm_reverse_put "$current" "$id" "$active" "$boot" || gtm_error "The previous settings need attention: $id."
    return 1
}
