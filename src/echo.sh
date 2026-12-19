# Optional local Echo Request filters. No sysctl writes and no forwarding hooks.
# echo FAMILY MODE RATE INTERFACE DESTINATION TRUSTED (dash = omitted).
gtm_echo_valid() {
    local line=$1 tag family mode rate iface dest sources rest cidr
    local -a list
    IFS=$'\t' read -r tag family mode rate iface dest sources rest <<< "$line"
    [[ $tag == echo && $family =~ ^[46]$ && -z $rest && $line != *$'\t\t'* && $line != *$'\t' ]] || return 1
    [[ $iface == - ]] || { gtm_iface "$iface" && [[ $iface != any && $iface != lo ]]; } || return 1
    if [[ $dest != - ]]; then
        [[ $dest != */* && $dest != 0.0.0.0 && $dest != :: ]] && gtm_guard_cidr "$dest" && [[ $GTM_CIDR_FAMILY == "$family" ]] || return 1
    fi
    case $mode in
        block) [[ $rate == 0 && $sources == - ]] ;;
        limit) [[ $sources == - && $rate =~ ^[1-9][0-9]{0,3}$ ]] && gtm_uint "$rate" 1 1000 ;;
        allow)
            [[ -n $sources && $rate == 0 && $sources != ,* && $sources != *, && $sources != *,,* ]] || return 1
            IFS=, read -r -a list <<< "$sources"
            ((${#list[@]} <= GTM_GUARD_CIDRS_MAX)) || return 1
            for cidr in "${list[@]}"; do
                gtm_guard_cidr "$cidr" && [[ $GTM_CIDR_FAMILY == "$family" ]] || return 1
            done ;;
        *) return 1 ;;
    esac
}

gtm_echo_emit() {
    local family
    for family in 4 6; do
        if [[ -n ${GTM_GUARD_ECHO[$family]:-} ]]; then printf '%s\n' "${GTM_GUARD_ECHO[$family]}"; fi
    done
}

gtm_echo_render() {
    local family mode rate iface dest sources match ip type request
    printf 'add chain inet gtm_guard echo_input { type filter hook input priority -10; policy accept; }\n'
    for family in 4 6; do
        [[ -n ${GTM_GUARD_ECHO[$family]:-} ]] || continue
        IFS=$'\t' read -r _ _ mode rate iface dest sources <<< "${GTM_GUARD_ECHO[$family]}"
        ip=ip type=ipv4_addr request='icmp type echo-request'
        if [[ $family == 6 ]]; then ip=ip6 type=ipv6_addr request='icmpv6 type echo-request'; fi
        match='iifname != "lo"'
        if [[ $iface != - ]]; then match="iifname \"$iface\""; fi
        if [[ $dest != - ]]; then match+=" $ip daddr $dest"; fi
        match+=" $request"
        case $mode in
            allow)
                printf 'add set inet gtm_guard echo%s { type %s; flags interval; auto-merge; elements = { %s }; }\n' "$family" "$type" "${sources//,/, }"
                match+=" $ip saddr != @echo$family" ;;
            limit) match+=" limit rate over $rate/second burst $rate packets" ;;
        esac
        printf 'add rule inet gtm_guard echo_input %s counter drop comment "gtm-echo%s"\n' "$match" "$family"
    done
}

gtm_echo_status() {
    local family file value
    if command -v ip >/dev/null; then
        ip -o link show 2>/dev/null | awk -F ': ' '{split($2,dev,"@"); if (dev[1]!="lo" && dev[1] ~ /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/) printf "echo-iface\t%s\n",dev[1]}' || :
    fi
    for family in 4 6; do
        file=/proc/sys/net/ipv4/icmp_echo_ignore_all
        if [[ $family == 6 ]]; then file=/proc/sys/net/ipv6/icmp/echo_ignore_all; fi
        if [[ -r $file ]] && read -r value < "$file" && [[ $value =~ ^[01]$ ]]; then
            printf 'echo-ignore\t%s\t%s\n' "$family" "$value"
        fi
    done
}
