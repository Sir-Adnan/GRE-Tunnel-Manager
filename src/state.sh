# v1 base, v2 HAProxy options, v3 Realm, v4 HAProxy routing, v5 nftables maintenance, v6 nftables policy, v7 named groups.
# id name engine protocol bind port strategy enabled snat interface targets version
gtm_record_validate() {
    local line=$1 fields target count=0 family=4 key bind_key
    local -A seen_targets=()
    [[ $line != *$'\r'* && $line != *$'\n'* ]] || return 1
    fields=${line//[^$'\t']/}
    (( ${#fields} == 11 || ${#fields} == 12 || ${#fields} == 13 )) || return 1
    IFS=$'\t' read -r R_ID R_NAME R_ENGINE R_PROTO R_BIND R_PORT R_STRATEGY R_ENABLED R_SNAT R_IFACE R_TARGETS R_VERSION R_OPTIONS R_ROUTING <<< "$line"
    R_HASH_SEED=0 R_HASH_SWAP=0 R_RESUME='' R_GROUP='' R_DRAIN='' R_STATES='' R_ROLES='' R_STICKY=0 R_CAPACITY=131072
    gtm_haproxy_defaults; gtm_realm_defaults; gtm_routing_defaults
    if (( ${#fields} == 11 )); then [[ $R_VERSION == 1 ]] || return 1
    elif (( ${#fields} == 13 )) && [[ $R_VERSION == 7 && $R_ENGINE == nftables ]]; then
        gtm_group_validate || return 1
    elif (( ${#fields} == 13 )) && [[ $R_VERSION == 4 && $R_ENGINE == haproxy ]]; then
        gtm_haproxy_options_validate "$R_OPTIONS" && gtm_routing_validate "$R_ROUTING" || return 1
    elif (( ${#fields} == 12 )) && [[ $R_VERSION == 2 && $R_ENGINE == haproxy ]]; then gtm_haproxy_options_validate "$R_OPTIONS" || return 1
    elif (( ${#fields} == 12 )) && [[ $R_VERSION == 3 && $R_ENGINE == realm ]]; then gtm_realm_options_validate "$R_OPTIONS" || return 1
    elif (( ${#fields} == 12 )) && [[ $R_VERSION == 5 && $R_ENGINE == nftables && $R_OPTIONS =~ ^states=([ado]{2,32})$ ]]; then
        R_STATES=${BASH_REMATCH[1]}
        [[ $R_STATES == *a* && $R_STATES == *[do]* ]] || return 1
    elif (( ${#fields} == 12 )) && [[ $R_VERSION == 6 && $R_ENGINE == nftables ]]; then
        gtm_nft_policy_validate "$R_OPTIONS" || return 1
    else return 1; fi
    gtm_id "$R_ID" && gtm_name "$R_NAME" && gtm_ip "$R_BIND" && gtm_port_span "$R_PORT" && gtm_iface "$R_IFACE" || return 1
    R_FIRST=$PS_FIRST R_LAST=$PS_LAST
    [[ $R_ENABLED =~ ^[01]$ ]] || return 1
    case $R_SNAT in
        masquerade|preserve) ;;
        pool:*) gtm_pool_validate || return 1 ;;
        *) return 1 ;;
    esac
    [[ $R_ENGINE =~ ^(iptables|nftables|realm|haproxy)$ && $R_PROTO =~ ^(tcp|udp|both)$ ]] || return 1
    # Port ranges are one kernel rule; relays keep one record per port.
    (( R_FIRST == R_LAST )) || [[ $R_ENGINE == iptables || $R_ENGINE == nftables ]] || return 1
    [[ $R_STRATEGY =~ ^(single|random|roundrobin|leastconn|source|stable|stable64|failover)$ ]] || return 1
    [[ $R_ENGINE != haproxy || $R_STRATEGY != failover || $H_CHECK_MODE != off ]] || return 1
    [[ $R_TARGETS != ,* && $R_TARGETS != *, && $R_TARGETS != *,,* ]] || return 1
    [[ $R_BIND == *:* ]] && family=6
    gtm_key_of "$R_BIND" || return 1
    bind_key=$GTM_KEY
    local -a targets
    IFS=, read -r -a targets <<< "$R_TARGETS"
    (( ${#targets[@]} >= 1 && ${#targets[@]} <= 32 )) || return 1
    local sticky_port=''
    for target in "${targets[@]}"; do
        gtm_target "$target" || return 1
        if [[ -n $R_GROUP ]]; then
            (( ! EP_HOST && EP_LAST == EP_PORT )) || return 1
        fi
        if (( R_STICKY && family == 6 )); then
            [[ -z $sticky_port || $sticky_port == "$EP_PORT" ]] || return 1
            sticky_port=$EP_PORT
        fi
        if [[ $R_ENGINE == haproxy && $H_CHECK_MODE == http ]] && ((10#$EP_PORT == 10#$H_CHECK_PORT)); then
            gtm_error 'HTTP readiness needs a port different from every traffic destination port.'; return 1
        fi
        # A range maps one-to-one (same length) or every port to one remote port.
        if (( EP_LAST != EP_PORT )); then
            [[ $R_STATES != *o* && $R_STICKY == 0 ]] || return 1
            (( R_LAST > R_FIRST && EP_LAST - EP_PORT == R_LAST - R_FIRST )) || return 1
            # iptables keeps the original port only; shifted ranges need nftables.
            [[ $R_ENGINE != iptables ]] || (( EP_PORT == R_FIRST )) || return 1
        fi
        if ((EP_HOST)); then
            # Routing rules name destinations by position; names expand to many.
            [[ $R_VERSION != 4 && $R_VERSION != 5 && $R_VERSION != 6 ]] || return 1
            key="$EP_IP:$EP_PORT"
        else
            gtm_key_of "$EP_IP" || return 1
            key="$GTM_KEY:$EP_PORT"
            # A forward back to its own listener loops or hijacks the relay's socket.
            [[ $GTM_KEY != "$bind_key" ]] || (( EP_LAST < R_FIRST || EP_PORT > R_LAST )) || return 1
            if [[ $R_ENGINE == iptables || $R_ENGINE == nftables ]]; then
                # An unspecified kernel bind matches every local address of its family.
                if (( family == 6 )); then [[ $EP_IP == *:* ]] || return 1; else [[ $EP_IP != *:* ]] || return 1; fi
            fi
        fi
        [[ ! ${seen_targets[$key]+set} ]] || return 1
        seen_targets[$key]=1
        ((count+=1))
    done
    if [[ -n $R_GROUP ]]; then
        ((count>=2)) || return 1
        if [[ -n $R_DRAIN ]]; then
            local remaining=${R_STATES:0:R_DRAIN}${R_STATES:R_DRAIN+1}
            ((R_DRAIN<count)) && [[ ${R_STATES:R_DRAIN:1} != o && ( -z $R_STATES || $remaining == *a* ) ]] || return 1
        fi
    fi
    [[ $R_STRATEGY != single || $count == 1 ]] || return 1
    [[ -z $R_STATES || ${#R_STATES} == "$count" ]] || return 1
    if [[ -n $R_RESUME ]]; then
        [[ -z $R_GROUP && $R_PROTO != udp && ${R_STATES:R_RESUME:1} == d ]] || return 1
        gtm_target "${targets[R_RESUME]}" && (( EP_PORT == EP_LAST )) || return 1
    fi
    [[ -z $R_ROLES || ${#R_ROLES} == "$count" ]] || return 1
    [[ $R_STRATEGY != stable64 || $family == 6 ]] || return 1
    case $R_ENGINE in
        iptables) [[ $R_STRATEGY == single || $R_STRATEGY == random ]] || return 1 ;;
        nftables) [[ $R_STRATEGY =~ ^(single|random|roundrobin|source|stable|stable64)$ ]] || return 1 ;;
        realm) [[ $R_STRATEGY == single || $R_STRATEGY == roundrobin || $R_STRATEGY == source ]] && gtm_realm_profile_validate || return 1 ;;
        haproxy) [[ $R_PROTO == tcp && $R_STRATEGY =~ ^(single|roundrobin|leastconn|source|failover)$ ]] || return 1 ;;
    esac
}

gtm_load_records() {
    local source=${1:-$GTM_STATE} line other
    GTM_RECORDS=()
    # Only an absent default state means a new installation. Never reconcile an
    # unreadable file, directory or dangling link as an empty desired state.
    if [[ ! -e $source && ! -L $source && $# == 0 ]]; then return 0; fi
    [[ -f $source && -r $source ]] || { gtm_error "State file is missing, unreadable or not a regular file: $source"; return 1; }
    local -A ids=() listeners=() groups=() members=()
    local -a spans=()
    local port iface id bind_key entry span first last
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == '#'* ]] && continue
        gtm_record_validate "$line" || { gtm_error "Invalid connection record in $source"; return 1; }
        id=$R_ID; iface=$R_IFACE; first=$R_FIRST; last=$R_LAST
        [[ ! ${ids[$id]+set} ]] || { gtm_error "Duplicate ID: $id"; return 1; }; ids[$id]=1
        if [[ -n $R_GROUP ]]; then
            gtm_group_signature
            [[ ! ${groups[$R_GROUP]+set} || ${groups[$R_GROUP]} == "$GTM_GROUP_SIG" ]] || { gtm_error 'Edit shared destinations through Destination groups.'; return 1; }
            groups[$R_GROUP]=$GTM_GROUP_SIG
            members[$R_GROUP]=$(( ${members[$R_GROUP]:-0}+1 ))
            (( members[$R_GROUP] <= 128 )) || return 1
        fi
        GTM_RECORDS+=("$line")
        [[ $R_ENABLED == 1 ]] || continue
        gtm_key_of "$R_BIND" || return 1
        bind_key=$GTM_KEY
        # Single ports are indexed by port and ranges kept apart, so loading stays
        # linear in the number of records plus the ports of range records.
        for span in "${spans[@]}"; do
            read -r port entry <<< "$span"
            (( first > ${entry%%/*} || last < port )) && continue
            gtm_listener_clash "${entry#*/}" || return 1
        done
        for ((port=first; port<=last; port++)); do
            for entry in ${listeners[$port]-}; do gtm_listener_clash "$entry" || return 1; done
        done
        entry="$id/$R_PROTO/$bind_key/$R_ENGINE/$iface"
        if (( first == last )); then listeners[$first]+="${listeners[$first]:+ }$entry"
        else spans+=("$first $last/$entry"); fi
    done < "$source"
}

# Rejects ambiguous listeners across engines, wildcard binds and interfaces.
# Uses the current record's R_PROTO/R_ENGINE, bind_key, iface and id.
gtm_listener_clash() {
    local O_ID O_PROTO O_KEY O_ENGINE O_IFACE
    IFS=/ read -r O_ID O_PROTO O_KEY O_ENGINE O_IFACE <<< "$1"
    [[ $R_PROTO == both || $O_PROTO == both || $R_PROTO == "$O_PROTO" ]] || return 0
    [[ $bind_key == "$O_KEY" ]] || gtm_wildcard_key "$bind_key" || gtm_wildcard_key "$O_KEY" || return 0
    # Relays bind sockets, not entrance interfaces. Only kernel rules can
    # safely distinguish identical listeners on two explicit interfaces.
    if [[ $R_ENGINE =~ ^(iptables|nftables)$ && $O_ENGINE =~ ^(iptables|nftables)$ ]]; then
        # Kernel rules are family-specific: IPv4 and IPv6 listeners never overlap.
        [[ $bind_key == *.* && $O_KEY != *.* || $bind_key != *.* && $O_KEY == *.* ]] && return 0
        [[ $iface == any || $O_IFACE == any || $iface == "$O_IFACE" ]] || return 0
    fi
    gtm_error "Listener conflicts: $id and $O_ID"
}

gtm_new_id() {
    local line id maximum=0 value serial
    if [[ -r $GTM_CONFIG_DIR/id-counter ]]; then
        IFS= read -r serial < "$GTM_CONFIG_DIR/id-counter" || return 1
        gtm_uint "$serial" 0 999999 || { gtm_error 'Invalid ID allocation counter.'; return 1; }
        maximum=$((10#$serial))
    fi
    for line in "${GTM_RECORDS[@]}"; do
        id=${line%%$'\t'*}; value=${id#F}; value=$((10#$value))
        (( value > maximum )) && maximum=$value
    done
    (( maximum < 999999 )) || return 1
    printf 'F%06d' "$((maximum+1))"
}

gtm_write_records() {
    local dest=$1
    { printf '# Traffic Manager records v1/v2/v3/v4/v5/v6/v7\n'; printf '%s\n' "${GTM_RECORDS[@]}"; } > "$dest"
}

gtm_record_emit() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$R_ID" "$R_NAME" "$R_ENGINE" "$R_PROTO" "$R_BIND" "$R_PORT" "$R_STRATEGY" "$R_ENABLED" "$R_SNAT" "$R_IFACE" "$R_TARGETS" "$R_VERSION"
    [[ $R_VERSION == 1 ]] || printf '\t%s' "$R_OPTIONS"
    [[ $R_VERSION != 4 && $R_VERSION != 7 ]] || printf '\t%s' "$R_ROUTING"
    return 0
}

# Succeeds when there is no boot reconciler yet (nothing saved) or it was
# generated by this engine version.
gtm_runner_current() {
    [[ -f $GTM_RUNTIME ]] || return 0
    grep -qxF "declare -- GTM_VERSION=\"$GTM_VERSION\"" "$GTM_RUNTIME"
}

gtm_install_runner() {
    local func tmp
    mkdir -p "${GTM_RUNTIME%/*}" || return 1
    tmp=$(mktemp "${GTM_RUNTIME}.XXXXXX") || return 1
    {
        printf '#!/usr/bin/env bash\n# Generated Traffic Manager kernel reconciler.\n'
        printf 'GTM_CONFIG_DIR=%q\nGTM_RUN_DIR=%q\nGTM_SERVICE_DIR=%q\nGTM_RUNTIME=%q\n' "$GTM_CONFIG_DIR" "$GTM_RUN_DIR" "$GTM_SERVICE_DIR" "$GTM_RUNTIME"
        declare -p GTM_VERSION GTM_SPAN_MAX GTM_DNS_MAX GTM_DNS_UNIT GTM_SYSDNS_UNIT GTM_GUARD_UNIT GTM_GUARD_CIDRS_MAX GTM_GUARD_PRIVATE4 GTM_GUARD_PRIVATE6
        while IFS= read -r func; do declare -f "$func"; done < <(compgen -A function gtm_)
        printf '\ngtm_paths\nif [[ ${1:-} == --dns-refresh ]]; then gtm_dns_refresh > /dev/null; exit $?; fi
if [[ ${1:-} == --firewall-revert ]]; then gtm_prepare && gtm_lock || exit 1; gtm_guard_restore_prev; result=$?; gtm_unlock; exit "$result"; fi\ngtm_prepare && gtm_lock || exit 1\ngtm_kernel_apply\nresult=$?\ngtm_unlock\nexit "$result"\n'
    } > "$tmp"
    bash -n "$tmp" && chmod 700 "$tmp" && mv "$tmp" "$GTM_RUNTIME" || { rm -f "$tmp"; return 1; }
    # The engine runs with umask 077; unit files are 644 like every other unit.
    tmp=$(mktemp "$GTM_SERVICE_DIR/.gre-manager-forwarding.XXXXXX") || return 1
    cat > "$tmp" <<EOF
[Unit]
Description=Traffic Manager owned kernel forwarding rules
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=$GTM_RUNTIME
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$tmp" && mv -f "$tmp" "$GTM_SERVICE_DIR/gre-manager-forwarding.service" || { rm -f "$tmp"; return 1; }
    systemctl daemon-reload && systemctl enable gre-manager-forwarding.service || return 1
}

# Keep the newest automatic forwarding restore points. Only exact generated names
# are considered; cleanup/tuning/legacy backups and manual files are never touched.
# GTM_RESTORE_POINTS=0 keeps every restore point.
gtm_prune_restore_points() {
    local keep=${GTM_RESTORE_POINTS:-100} file index
    local -a points=()
    gtm_uint "$keep" 0 100000 || { gtm_error 'GTM_RESTORE_POINTS must be 0-100000.'; return 1; }
    ((10#$keep > 0)) || return 0
    mapfile -t points < <(gtm_history_points)
    for ((index=10#$keep; index < ${#points[@]}; index++)); do
        rm -f -- "${points[$index]}" || return 1
    done
}

# Caller holds the manager lock. Restore only owned resources on failure.
gtm_restore_point_path() {
    local counter="$GTM_CONFIG_DIR/restore-counter" serial previous=0 tmp stamp
    serial=$(date +%s%N) && [[ $serial =~ ^[0-8][0-9]{18}$ ]] || return 1
    if [[ -e $counter || -L $counter ]]; then
        [[ -f $counter && ! -L $counter ]] && IFS= read -r previous < "$counter" && [[ $previous =~ ^[0-8][0-9]{18}$ ]] || return 1
    fi
    ((10#$serial > 10#$previous)) || serial=$((10#$previous + 1))
    stamp=$(date -u -d "@$((10#$serial / 1000000000))" +%Y%m%dT%H%M%S) || return 1
    tmp=$(mktemp "$counter.XXXXXX") || return 1
    printf '%019d\n' "$((10#$serial))" > "$tmp" && chmod 600 "$tmp" && mv "$tmp" "$counter" || { rm -f "$tmp"; return 1; }
    printf '%s/backups/%s-%019d-%d.tsv\n' "$GTM_CONFIG_DIR" "$stamp" "$((10#$serial))" "$$"
}

gtm_commit() {
    local backup candidate revision recovery=0
    candidate=$(mktemp "$GTM_CONFIG_DIR/state.XXXXXX") || return 1
    gtm_write_records "$candidate" && gtm_load_records "$candidate" || { rm -f "$candidate"; return 1; }
    if ! gtm_preflight; then rm -f "$candidate"; return 1; fi
    backup=$(gtm_restore_point_path) || { rm -f "$candidate"; return 1; }
    if [[ -f $GTM_STATE ]]; then
        cp "$GTM_STATE" "$backup" || { rm -f "$candidate"; return 1; }
    else printf '# Traffic Manager state v1\n' > "$backup" || { rm -f "$candidate"; return 1; }; fi
    chmod 600 "$candidate" "$backup" && mv "$candidate" "$GTM_STATE" || { rm -f "$candidate"; return 1; }
    if gtm_install_runner && gtm_kernel_apply strict && gtm_relays_apply; then
        gtm_dns_timer_sync || printf 'Warning: the domain refresh timer could not be updated.\n' >&2
        printf 'Saved and applied. Restore point: %s\n' "${backup##*/}"
        if [[ ${GTM_COMMIT_RECEIPT:-0} == 1 ]]; then
            revision=$(gtm_recovery_revision) && [[ $revision =~ ^[a-f0-9]{64}$ ]] || { gtm_error 'Saved, but the change receipt could not be read.'; return 1; }
            printf 'receipt\t%s\t%s\n' "${backup##*/}" "$revision"
        fi
        gtm_prune_restore_points || printf 'Warning: old restore points could not be pruned.\n' >&2
        return 0
    fi
    gtm_error 'Apply failed. Restoring the previous managed configuration.'
    candidate=$(mktemp "$GTM_CONFIG_DIR/recover.XXXXXX") || return 1
    cp "$backup" "$candidate" && chmod 600 "$candidate" && mv "$candidate" "$GTM_STATE" || { rm -f "$candidate"; return 1; }
    gtm_load_records || return 1
    gtm_kernel_apply || recovery=1
    gtm_relays_apply || recovery=1
    if ((recovery)); then
        gtm_error "Recovery needs attention. State restored at $GTM_STATE; check journalctl -u gre-manager-forwarding."
    fi
    return 1
}

# A new or re-enabled listener must not take a port a local service already uses.
gtm_listener_check() {
    local protocol=$1 bind=$2 port=$3 flag listing address key wanted filter
    local -a fields=()
    command -v ss >/dev/null 2>&1 || return 0
    wanted=$(gtm_ip_key "$bind") || return 1
    gtm_port_span "$port" || return 1
    filter="( sport = :$PS_FIRST )"
    (( PS_LAST == PS_FIRST )) || filter="( sport >= :$PS_FIRST and sport <= :$PS_LAST )"
    for flag in -t -u; do
        [[ $protocol != tcp || $flag == -t ]] || continue
        [[ $protocol != udp || $flag == -u ]] || continue
        listing=$(ss -H -n -l "$flag" "$filter") || { gtm_error 'Could not inspect local listeners.'; return 1; }
        while read -r -a fields; do
            (( ${#fields[@]} >= 4 )) || continue
            address=${fields[3]%:*}; address=${address#\[}; address=${address%\]}; address=${address%%%*}
            if [[ $address == '*' ]]; then key='*'; else key=$(gtm_ip_key "$address") || { gtm_error 'Unknown local listener address.'; return 1; }; fi
            if [[ $key == "$wanted" || $key == '*' || $wanted == 0.0.0.0 || $key == 0.0.0.0 || $wanted == 00000000000000000000000000000000 || $key == 00000000000000000000000000000000 ]]; then
                gtm_error "A local service already uses the requested address/port: $bind:$port"; return 1
            fi
        done <<< "$listing"
    done
    return 0
}
