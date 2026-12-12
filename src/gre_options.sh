# GRE tunnel options. Both are opt-in and live in the tunnel's own unit as
# /sbin/ip lines, so edits, history, restore and backups carry them:
#   return  Replies from this end's inner addresses leave through the tunnel
#           (source policy routing: preference and table 5200+ID, a default
#           route over the tunnel). With the other server's forward set to keep
#           the client IP, services here see the real client address and still
#           answer through the tunnel instead of their own default route.
#   fou     GRE inside UDP (Foo-over-UDP) on one port per tunnel, for paths that
#           drop or slow IP protocol 47. IPv4 endpoints only; both servers need
#           the same port, and the MTU loses 8 bytes (at most 1464). The unit
#           loads the fou module first: ip fou add does not load it on its own.
# Callers hold the manager lock.
GTM_GRE_FOU_MTU=1464

gtm_gre_table() { printf '%d' "$((5200 + 10#$1))"; }

# Succeeds when LINE is an option line of tunnel TID (any port or address).
gtm_gre_option_line() {
    local tid=$((10#$1)) line=$2 table
    table=$(gtm_gre_table "$tid")
    [[ $line == 'ExecStartPre=-/sbin/modprobe fou' ||
       $line =~ ^ExecStartPre=-/sbin/ip\ fou\ del\ port\ [0-9]{4,5}$ ||
       $line =~ ^ExecStart=/sbin/ip\ fou\ add\ port\ [0-9]{4,5}\ ipproto\ 47$ ||
       $line =~ ^ExecStopPost=-/sbin/ip\ fou\ del\ port\ [0-9]{4,5}$ ||
       $line =~ ^ExecStart=/sbin/ip\ link\ set\ dev\ (gre$tid|gre-out-$tid)\ type\ gre\ encap\ fou\ encap-sport\ auto\ encap-dport\ [0-9]{4,5}$ ]] && return 0
    [[ $line == "ExecStartPre=-/sbin/ip rule del pref $table" || $line == "ExecStartPre=-/sbin/ip -6 rule del pref $table" ||
       $line == "ExecStopPost=-/sbin/ip rule del pref $table" || $line == "ExecStopPost=-/sbin/ip -6 rule del pref $table" ||
       $line == "ExecStart=/sbin/ip route replace default dev gre$tid table $table" ||
       $line == "ExecStart=/sbin/ip route replace default dev gre-out-$tid table $table" ||
       $line == "ExecStart=/sbin/ip -6 route replace default dev gre$tid table $table" ||
       $line == "ExecStart=/sbin/ip -6 route replace default dev gre-out-$tid table $table" ]] && return 0
    [[ $line =~ ^ExecStart=/sbin/ip\ rule\ add\ from\ ([0-9.]+)\ lookup\ $table\ pref\ $table$ ]] && gtm_ipv4 "${BASH_REMATCH[1]}" && return 0
    [[ $line =~ ^ExecStart=/sbin/ip\ -6\ rule\ add\ from\ (fd00:[0-9]{1,3}::[12])\ lookup\ $table\ pref\ $table$ ]]
}

# Sets G_RETURN (0/1) and G_FOU (port, 0 when off) from an owned unit (or a
# saved copy of one with FILE).
gtm_gre_options() {
    local tid=$((10#$1)) file=${2:-$GTM_SERVICE_DIR/gre-tun-$1.service} line table
    table=$(gtm_gre_table "$tid"); G_RETURN=0; G_FOU=0
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^ExecStart=/sbin/ip\ rule\ add\ from\ [0-9.]+\ lookup\ $table\ pref\ $table$ ]] && G_RETURN=1
        [[ $line =~ ^ExecStart=/sbin/ip\ fou\ add\ port\ ([0-9]{4,5})\ ipproto\ 47$ ]] && G_FOU=$((10#${BASH_REMATCH[1]}))
    done < "$file"
    return 0
}

# Prints the unit FILE of TID with its option lines replaced: RETURN (0/1) and
# FOU (port or 0). Everything else stays as written, in order.
gtm_gre_options_render() {
    local tid=$((10#$1)) file=$2 return=$3 fou=$4 line table iface local4 local6='' last_start=-1 last_stop=-1 i=0
    local tunnel='^ExecStart=/sbin/ip( -6)? tunnel add [^ ]+ mode (gre|ip6gre) '
    local -a lines=() pre=() routes=() stops=()
    table=$(gtm_gre_table "$tid")
    gtm_gre_shape "$tid" "$file" && gtm_gre_inner "$tid" "$file" || return 1
    iface=$G_IFACE; local4=$G_INNER_LOCAL
    while IFS= read -r line || [[ -n $line ]]; do
        gtm_gre_option_line "$tid" "$line" && continue
        [[ $line =~ ^ExecStart=/sbin/ip\ -6\ addr\ add\ (fd00:[0-9]{1,3}::[12])/64\ dev\  ]] && local6=${BASH_REMATCH[1]}
        lines+=("$line")
    done < "$file"
    for line in "${lines[@]}"; do
        [[ $line != ExecStart=* ]] || last_start=$i
        [[ $line != ExecStop=* && $line != ExecStopPost=* ]] || last_stop=$i
        ((i+=1))
    done
    ((last_start >= 0 && last_stop >= 0)) || return 1
    if ((fou)); then
        pre+=('ExecStartPre=-/sbin/modprobe fou' "ExecStartPre=-/sbin/ip fou del port $fou")
        stops+=("ExecStopPost=-/sbin/ip fou del port $fou")
    fi
    if ((return)); then
        pre+=("ExecStartPre=-/sbin/ip rule del pref $table")
        stops+=("ExecStopPost=-/sbin/ip rule del pref $table")
        routes+=("ExecStart=/sbin/ip rule add from $local4 lookup $table pref $table"
                 "ExecStart=/sbin/ip route replace default dev $iface table $table")
        if [[ -n $local6 ]]; then
            pre+=("ExecStartPre=-/sbin/ip -6 rule del pref $table")
            stops+=("ExecStopPost=-/sbin/ip -6 rule del pref $table")
            routes+=("ExecStart=/sbin/ip -6 rule add from $local6 lookup $table pref $table"
                     "ExecStart=/sbin/ip -6 route replace default dev $iface table $table")
        fi
    fi
    i=0
    for line in "${lines[@]}"; do
        if [[ $line =~ $tunnel ]]; then
            ((${#pre[@]} == 0)) || printf '%s\n' "${pre[@]}"
            ((fou == 0)) || printf 'ExecStart=/sbin/ip fou add port %d ipproto 47\n' "$fou"
            printf '%s\n' "$line"
            ((fou == 0)) || printf 'ExecStart=/sbin/ip link set dev %s type gre encap fou encap-sport auto encap-dport %d\n' "$iface" "$fou"
        else
            printf '%s\n' "$line"
        fi
        if ((i == last_start && ${#routes[@]})); then printf '%s\n' "${routes[@]}"; fi
        if ((i == last_stop && ${#stops[@]})); then printf '%s\n' "${stops[@]}"; fi
        ((i+=1))
    done
}

# Succeeds when no other managed tunnel (than TID) uses FOU port PORT.
gtm_gre_fou_free() {
    local port=$1 tid=$((10#$2)) unit other
    for unit in "$GTM_SERVICE_DIR"/gre-tun-*.service; do
        [[ -f $unit && ! -L $unit ]] || continue
        other=${unit##*/gre-tun-}; other=${other%.service}
        [[ $other =~ ^[0-9]{1,3}$ ]] && ((10#$other != tid)) || continue
        gtm_gre_options "$other" "$unit"
        ((G_FOU != port)) || { gtm_error "GRE $((10#$other)) already uses UDP port $port."; return 1; }
    done
}

# Sets the options of one tunnel: RETURN (0/1) and FOU (UDP port, 0 for plain
# GRE). The previous unit is saved for restore; a running tunnel restarts
# (a few seconds without traffic) and the old unit comes back if it fails.
gtm_link_options() {
    local tid=$1 return=$2 fou=$3 unit content hash table active=0
    gtm_uint "$tid" 1 250 && [[ $return =~ ^[01]$ ]] && { [[ $fou == 0 ]] || gtm_uint "$fou" 1024 65535; } || { gtm_error 'Invalid GRE options.'; return 2; }
    tid=$((10#$tid)); fou=$((10#$fou)); unit="$GTM_SERVICE_DIR/gre-tun-$tid.service"; table=$(gtm_gre_table "$tid")
    [[ -f $unit && ! -L $unit ]] || { gtm_error 'GRE tunnel not found.'; return 1; }
    gtm_gre_endpoints "$tid" && gtm_gre_shape "$tid" && gtm_gre_inner "$tid" && gtm_gre_options "$tid" || { gtm_error 'Unrecognized GRE unit; edit it manually.'; return 1; }
    if ((fou)); then
        [[ $G_REMOTE != *:* ]] || { gtm_error 'GRE over UDP needs IPv4 endpoints.'; return 1; }
        [[ -n $G_MTU ]] && ((G_MTU <= GTM_GRE_FOU_MTU)) || { gtm_error "GRE over UDP needs an MTU of $GTM_GRE_FOU_MTU or less; lower the MTU first."; return 1; }
        gtm_gre_fou_free "$fou" "$tid" || return 1
        { modprobe fou 2>/dev/null; ip fou show >/dev/null 2>&1; } || { gtm_error 'This kernel has no GRE over UDP support (module fou).'; return 1; }
    fi
    if ((return == G_RETURN && fou == G_FOU)); then printf 'GRE %d already has these options.\n' "$tid"; return 0; fi
    gtm_need ip && gtm_need systemctl || return 1
    content=$(gtm_gre_options_render "$tid" "$unit" "$return" "$fou") || { gtm_error 'Unrecognized GRE unit; edit it manually.'; return 1; }
    systemctl is-active --quiet "gre-tun-$tid" && active=1
    hash=$(sha256sum "$unit") && gtm_gre_snapshot "$tid" update || { gtm_error 'The tunnel could not be saved for restore; nothing was changed.'; return 1; }
    gtm_gre_install_unit "$tid" "$content" || return 1
    # A restart runs the new unit's stop commands, so remove what the old
    # options left behind explicitly (each is owned by this tunnel's ID).
    if ((G_RETURN && !return)); then
        ip rule del pref "$table" 2>/dev/null || :
        ip -6 rule del pref "$table" 2>/dev/null || :
    fi
    if ((G_FOU && G_FOU != fou)); then ip fou del port "$G_FOU" 2>/dev/null || :; fi
    gtm_metadata_rebind "gre-tun-$tid" "${hash%% *}" || printf 'Warning: the display name of GRE %d could not be kept.\n' "$tid" >&2
    printf 'GRE %d updated' "$tid"
    if ((return)); then printf '; replies from %s return through the tunnel' "$G_INNER_LOCAL"; else printf '; replies use the normal routes'; fi
    if ((fou)); then printf '; GRE over UDP port %d (allow UDP %d on both servers)' "$fou" "$fou"; else printf '; plain GRE (protocol 47)'; fi
    ((active)) || printf '; the tunnel is stopped and uses this on its next start'
    printf '.\n'
    ((fou == G_FOU)) || printf 'Set the same transport on the other server.\n'
}
