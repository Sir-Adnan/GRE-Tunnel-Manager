# Owned chains only. Never flush a host's ruleset or unrelated chains.
gtm_kernel_dependencies() {
    local line
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 ]] || continue
        case $R_ENGINE in
            iptables) gtm_need iptables && gtm_need iptables-restore || return 1
                [[ $R_BIND != *:* ]] || { gtm_need ip6tables && gtm_need ip6tables-restore || return 1; } ;;
            nftables) gtm_need nft || return 1 ;;
        esac
    done
}

# An additional IP with its own gateway uses source policy routing ("from X lookup
# N"). Forwarded replies are routed before un-DNAT restores X as their source, so
# they miss that rule and leave through the main gateway. Flows entering on such
# an address get a connection mark (mask 0xf000000), and owned fwmark rules at
# preference 31001-31015 route their replies through the same table.
# Sets GTM_RT_ADDRS ("family|address|mark|table|interface") and GTM_RT_RULES
# ("family|preference|mark|table"). Route lookups send no packets.
gtm_return_routes_detect() {
    local family probe address iface line table index=0
    local -a found=() names=()
    local -A marks=() seen=()
    GTM_RT_ADDRS=(); GTM_RT_RULES=()
    command -v ip >/dev/null 2>&1 || return 0
    for family in 4 6; do
        probe=1.1.1.1; [[ $family == 4 ]] || probe=2606:4700:4700::1111
        while read -r iface address; do
            address=${address%/*}
            line=$(ip -o -"$family" route get "$probe" from "$address" 2>/dev/null) || continue
            [[ $line =~ \ table\ ([A-Za-z0-9_.-]+)( |$) ]] || continue
            table=${BASH_REMATCH[1]}
            [[ $table != main && $table != local && $table != 254 && $table != 255 ]] || continue
            found+=("$family|$address|$table|$iface")
            [[ ${seen[$table]+set} ]] || { seen[$table]=1; names+=("$table"); }
        done < <(ip -o -"$family" address show scope global 2>/dev/null | awk '{print $2, $4}')
    done
    ((${#found[@]})) || return 0
    # Sorted table names keep marks stable across applies.
    while IFS= read -r table; do
        ((index < 15)) || { gtm_error "More than 15 source routing tables; return routing skips table $table."; continue; }
        index=$((index + 1)); marks[$table]=$(printf '0x%x' "$((index << 24))")
    done < <(printf '%s\n' "${names[@]}" | LC_ALL=C sort -u)
    seen=()
    for line in "${found[@]}"; do
        IFS='|' read -r family address table iface <<< "$line"
        [[ ${marks[$table]+set} ]] || continue
        GTM_RT_ADDRS+=("$family|$address|${marks[$table]}|$table|$iface")
        [[ ${seen[$family|$table]+set} ]] && continue
        seen[$family|$table]=1
        GTM_RT_RULES+=("$family|$((31000 + (${marks[$table]} >> 24)))|${marks[$table]}|$table")
    done
}

# Prints "address mark" for the current record's marked entrance addresses.
gtm_return_marks() {
    local wanted=$1 entry family address mark key=''
    gtm_wildcard "$R_BIND" || { gtm_key_of "$R_BIND" && key=$GTM_KEY; } || return 1
    for entry in ${GTM_RT_ADDRS[@]+"${GTM_RT_ADDRS[@]}"}; do
        IFS='|' read -r family address mark _ <<< "$entry"
        [[ $family == "$wanted" ]] || continue
        if [[ -n $key ]]; then gtm_key_of "$address" && [[ $GTM_KEY == "$key" ]] || continue; fi
        printf '%s %s\n' "$address" "$mark"
    done
}

# Prints each distinct reply mark of one family.
gtm_return_family_marks() {
    local entry family mark
    for entry in ${GTM_RT_RULES[@]+"${GTM_RT_RULES[@]}"}; do
        IFS='|' read -r family _ mark _ <<< "$entry"
        [[ -z $1 || $family == "$1" ]] && printf '%s\n' "$mark"
    done | LC_ALL=C sort -u
}

# Kernel masquerade takes the first primary address of the egress interface and
# ignores the route's preferred source. With several global IPv4 addresses on
# that interface (an additional IP, or an old address kept after an IP change)
# the destination can see, and answer, an address that is not routed back here.
# When the egress interface has more than one global IPv4 address, forwards
# that masquerade use SNAT to the route's preferred source instead; with a
# single address masquerade stays (it follows DHCP changes by itself).
# Sets GTM_SNAT_SRC[target]=source. Route lookups send no packets.
gtm_snat_detect() {
    local line target route iface src mode=${1:-strict} i
    local -a targets=()
    local -A counts=() pool_routes=() pool_devices=()
    declare -gA GTM_SNAT_SRC=()
    for line in ${GTM_RECORDS[@]+"${GTM_RECORDS[@]}"}; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 && $R_SNAT != preserve && $R_BIND != *:* ]] || continue
        [[ $R_ENGINE == iptables || $R_ENGINE == nftables ]] || continue
        gtm_resolve_targets 2>/dev/null || continue
        if [[ $R_SNAT == pool:* ]]; then
            # Pool availability participates in address drift detection, even
            # on a host with no DNS records or pinned masquerade addresses.
            if gtm_pool_check; then
                GTM_SNAT_SRC[pool:$R_ID]=ready
            elif [[ $mode == strict ]]; then
                gtm_error "SNAT pool requires local IPv4 addresses on the outgoing interface of every destination ($R_ID)."
                return 1
            else
                GTM_SNAT_SRC[pool:$R_ID]=missing
            fi
            continue
        fi
        IFS=, read -r -a targets <<< "$R_TARGETS"
        for target in "${targets[@]}"; do
            gtm_target "$target" || return 1
            [[ ! ${GTM_SNAT_SRC[$EP_IP]+set} ]] || continue
            route=$(ip -o -4 route get "$EP_IP" 2>/dev/null) || continue
            [[ $route != local\ * && $route =~ \ dev\ ([^ ]+) ]] || continue
            iface=${BASH_REMATCH[1]}
            [[ $route =~ \ src\ ([0-9.]+) ]] || continue
            src=${BASH_REMATCH[1]}
            gtm_ipv4 "$src" || continue
            [[ ${counts[$iface]+set} ]] || counts[$iface]=$(ip -o -4 address show dev "$iface" scope global 2>/dev/null | grep -c .)
            ((counts[$iface] > 1)) && GTM_SNAT_SRC[$EP_IP]=$src
        done
    done
    # Both callers give reconciliation a private copy. Keep the ID for
    # guard ownership, but render no listener, accept or SNAT for this row.
    if [[ $mode == reconcile ]]; then
        for i in "${!GTM_RECORDS[@]}"; do
            line=${GTM_RECORDS[i]}
            [[ ${GTM_SNAT_SRC[pool:${line%%$'\t'*}]-} == missing ]] || continue
            gtm_record_validate "$line" || return 1
            printf 'Warning: SNAT pool unavailable for %s. Skipping this listener until its egress addresses return.\n' "$R_ID" >&2
            R_ENABLED=0
            GTM_RECORDS[i]=$(gtm_record_emit) || return 1
        done
    fi
    return 0
}

# Prints the pinned source of one target, or nothing for masquerade. Offline
# renders (configuration preview) never detect, so they keep masquerade.
gtm_snat_source() {
    gtm_snat_known || return 0
    printf '%s' "${GTM_SNAT_SRC[$1]-}"
}

# Succeeds once detection declared the map (safe under "set -u").
gtm_snat_known() { [[ $(declare -p GTM_SNAT_SRC 2>/dev/null) == 'declare -A'* ]]; }

# The pinned sources as sorted "target<TAB>source" lines.
gtm_snat_list() {
    local key
    gtm_snat_known || return 0
    for key in "${!GTM_SNAT_SRC[@]}"; do printf '%s\t%s\n' "$key" "${GTM_SNAT_SRC[$key]}"; done | LC_ALL=C sort
}

gtm_snat_file() { printf '%s/snat-sources.tsv' "$GTM_RUN_DIR"; }

# Records the sources the last successful apply used.
gtm_snat_save() {
    local file tmp
    file=$(gtm_snat_file)
    [[ ! -L $file ]] || return 1
    tmp=$(mktemp "$file.XXXXXX") || return 1
    gtm_snat_list > "$tmp" && chmod 600 "$tmp" && mv "$tmp" "$file" || { rm -f "$tmp"; return 1; }
}

# Succeeds when the host's addresses changed so that applied sources are stale
# (an IP change, an added or removed additional IP). Caller loaded records.
gtm_snat_drift() {
    local file saved='' current
    file=$(gtm_snat_file)
    [[ -f $file && ! -L $file ]] && saved=$(< "$file")
    gtm_snat_detect drift || return 1
    current=$(gtm_snat_list)
    [[ $current != "$saved" ]]
}

# Reconcile owned fwmark rules only; foreign rules are never touched.
gtm_return_rules_apply() {
    local family line entry pref mark table
    local -A wanted=()
    for entry in ${GTM_RT_RULES[@]+"${GTM_RT_RULES[@]}"}; do wanted[$entry]=1; done
    command -v ip >/dev/null 2>&1 || { ((${#wanted[@]} == 0)) && return 0; gtm_error 'ip is required for return routing.'; return 1; }
    for family in 4 6; do
        while IFS= read -r line; do
            [[ $line =~ ^(310(0[1-9]|1[0-5])):[[:space:]]+from\ all\ fwmark\ (0x[0-9a-f]+)/0xf000000\ lookup\ ([A-Za-z0-9_.-]+)[[:space:]]*$ ]] || continue
            pref=${BASH_REMATCH[1]}; mark=${BASH_REMATCH[3]}; table=${BASH_REMATCH[4]}
            entry="$family|$pref|$mark|$table"
            if [[ ${wanted[$entry]+set} ]]; then unset 'wanted[$entry]'; continue; fi
            ip -"$family" rule del pref "$pref" fwmark "$mark/0xf000000" lookup "$table" || return 1
        done < <(ip -"$family" rule show 2>/dev/null)
    done
    for entry in "${!wanted[@]}"; do
        IFS='|' read -r family pref mark table <<< "$entry"
        ip -"$family" rule add pref "$pref" fwmark "$mark/0xf000000" lookup "$table" || { gtm_error "Could not add the return route for table $table."; return 1; }
    done
}

# An unspecified bind (0.0.0.0 / ::) matches every address assigned to this host,
# including additional IPs. Explicit binds keep their exact destination match.
# Sets GTM_IPT_ENTRANCE / GTM_IPT_ORIGIN for the current record.
gtm_iptables_scope() {
    if gtm_wildcard "$R_BIND"; then
        GTM_IPT_ENTRANCE='-m addrtype --dst-type LOCAL'; GTM_IPT_ORIGIN=''
    else
        GTM_IPT_ENTRANCE="-d $R_BIND"; GTM_IPT_ORIGIN="--ctorigdst $R_BIND "
    fi
}

# Runtime-only destination exclusions written by the panel's health failover.
# The file lives in the run directory, which is cleared at boot, so every
# administratively active destination returns at boot. Translate old positions
# by endpoint before intersecting with the saved maintenance policy.
gtm_exclusions_file() { printf '%s/excluded.tsv' "$GTM_RUN_DIR"; }

# Translate the runtime file's old positions by endpoint, including port range.
# A weight edit or reordering must neither revive a failed destination nor
# transfer its exclusion to the endpoint that replaced it.
gtm_excluded_positions() {
    local saved=$1 list=$2 current=$3 item index
    local -a old=() positions=() targets=() result=()
    local -A excluded=()
    [[ $list =~ ^[0-9]{1,2}(,[0-9]{1,2}){0,31}$ ]] || return 0
    IFS=, read -r -a old <<< "$saved"
    IFS=, read -r -a positions <<< "$list"
    for index in "${positions[@]}"; do
        index=$((10#$index))
        ((index > 0 && index <= ${#old[@]})) || return 0
        item=${old[index-1]}
        gtm_target "$item" && gtm_key_of "$EP_IP" || return 0
        excluded["$GTM_KEY/$EP_PORT/$EP_LAST"]=1
    done
    ((${#positions[@]} < ${#old[@]})) || return 0
    IFS=, read -r -a targets <<< "$current"
    for index in "${!targets[@]}"; do
        gtm_target "${targets[index]}" && gtm_key_of "$EP_IP" || return 0
        [[ ! ${excluded["$GTM_KEY/$EP_PORT/$EP_LAST"]+set} ]] || result+=("$((index+1))")
    done
    ((${#result[@]} < ${#targets[@]})) || return 0
    local IFS=,
    printf '%s' "${result[*]}"
}

# Sets GTM_ACTIVE to the 0-based indexes of the current record's destinations
# that receive new flows.
gtm_active_targets() {
    local count=$1 id saved list index file
    local -a parts=() eligible=()
    local -A skip=()
    GTM_ACTIVE=()
    file=$(gtm_exclusions_file)
    if [[ -f $file && ! -L $file ]]; then
        while IFS=$'\t' read -r id saved list; do
            [[ $id == "$R_ID" ]] || continue
            list=$(gtm_excluded_positions "$saved" "$list" "$R_TARGETS")
            IFS=, read -r -a parts <<< "$list"
            for index in "${parts[@]}"; do [[ $index =~ ^[0-9]{1,2}$ ]] && skip[$((10#$index))]=1; done
        done < "$file"
    fi
    for ((index=1; index<=count; index++)); do
        [[ -z $R_STATES || ${R_STATES:index-1:1} == a ]] || continue
        eligible+=("$((index-1))")
        [[ ${skip[$index]+set} ]] || GTM_ACTIVE+=("$((index-1))")
    done
    ((${#GTM_ACTIVE[@]})) || GTM_ACTIVE=("${eligible[@]}")
    if [[ $R_ROLES == *b* ]]; then
        local -a primaries=()
        for index in "${GTM_ACTIVE[@]}"; do
            [[ ${R_ROLES:index:1} != p ]] || primaries+=("$index")
        done
        if ((${#primaries[@]})); then GTM_ACTIVE=("${primaries[@]}"); fi
    fi
}

# Docker and UFW set the iptables FORWARD policy to DROP. nftables evaluates
# every base chain on a hook, so an accept in our table cannot override that
# drop and nftables forwards silently stop. The filter table therefore also
# accepts the owned DNAT flows of nftables records (scoped exactly like the
# iptables engine's accepts); nat and mangle stay iptables-engine only.
# Succeeds when the family's owned iptables chains must be rendered.
gtm_iptables_wanted() {
    local family=$1 tool=iptables
    [[ $family == 4 ]] || tool=ip6tables
    command -v "$tool" >/dev/null 2>&1 && command -v "$tool-restore" >/dev/null 2>&1 || return 1
    # Chains left by an earlier apply are cleared after the last record goes.
    "$tool" -w 5 -t nat -S GTM_PRE >/dev/null 2>&1 && return 0
    gtm_kernel_family_used "$family"
}

# Succeeds while an enabled kernel forward (iptables or nftables) uses the
# family (4 or 6).
gtm_kernel_family_used() {
    local family=$1 line
    for line in ${GTM_RECORDS[@]+"${GTM_RECORDS[@]}"}; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 && ( $R_ENGINE == iptables || $R_ENGINE == nftables ) ]] || continue
        if [[ $family == 4 ]]; then [[ $R_BIND != *:* ]] || continue; else [[ $R_BIND == *:* ]] || continue; fi
        return 0
    done
    return 1
}

# Both iptables backends can be active at once: UFW (or an older Docker) may
# keep its FORWARD DROP policy in iptables-legacy while "iptables" is the
# nf_tables variant, or the reverse. Packets pass both, so the owned FORWARD
# accept belongs in every backend that drops. Prints "command policy" per
# backend, the default "iptables" first, then the other backend while its
# FORWARD policy is DROP or it still holds owned chains. Legacy tables are
# detected through /proc, so probing never loads the legacy modules.
gtm_forward_guards() {
    local family=$1 tool=iptables other tables_file=${GTM_PROC_NET:-/proc/net}/ip_tables_names policy
    [[ $family == 4 ]] || { tool=ip6tables; tables_file=${GTM_PROC_NET:-/proc/net}/ip6_tables_names; }
    command -v "$tool" >/dev/null 2>&1 && command -v "$tool-restore" >/dev/null 2>&1 || return 0
    policy=$("$tool" -w 5 -S FORWARD 2>/dev/null | awk '$1 == "-P" {print $3; exit}')
    printf '%s %s\n' "$tool" "${policy:--}"
    if "$tool" -V 2>/dev/null | grep -q nf_tables; then
        other=$tool-legacy
        grep -qx filter "$tables_file" 2>/dev/null || return 0
    else
        other=$tool-nft
    fi
    command -v "$other" >/dev/null 2>&1 && command -v "$other-restore" >/dev/null 2>&1 || return 0
    policy=$("$other" -w 5 -S FORWARD 2>/dev/null | awk '$1 == "-P" {print $3; exit}')
    if [[ $policy == DROP ]] || "$other" -w 5 -S GTM_FWD >/dev/null 2>&1; then printf '%s %s\n' "$other" "${policy:--}"; fi
    return 0
}

# Succeeds when a backend that drops forwarded packets lost the owned accept
# (a firewall reload flushed FORWARD) while kernel forwards need it.
gtm_forward_guard_missing() {
    local family tool policy
    for family in 4 6; do
        gtm_kernel_family_used "$family" || continue
        while read -r tool policy; do
            [[ $policy == DROP ]] || continue
            "$tool" -w 5 -C FORWARD -j GTM_FWD 2>/dev/null || return 0
        done < <(gtm_forward_guards "$family")
    done
    return 1
}

# Prints the backends whose FORWARD policy drops packets of a family that
# kernel forwards use. The refresh timer watches their accept while any exist.
gtm_forward_guard_drops() {
    local family
    for family in 4 6; do
        gtm_kernel_family_used "$family" || continue
        gtm_forward_guards "$family" | awk '$2 == "DROP" {print $1}'
    done
}

# Connection tracking marks a TCP segment INVALID when it falls outside the
# window it expects, which happens on lossy or reordering paths (a long
# international link, a GRE underlay). Such a segment is not NATed: it reaches
# this server's own stack, which has no socket for it and answers with a reset.
# A reset from the entrance address (or the tunnel address) to a destination
# closes a live flow the client still considers open, so it stalls until the
# client reconnects. Dropping these segments lets TCP retransmit instead. The
# rules match only owned listeners and the replies of owned destinations, and
# drop nothing that conntrack considers valid.

# Prints the INVALID drops of the current record: "entrance" once per record
# (client segments to the listener), "reply" per target (destination segments).
gtm_nft_invalid() {
    case $1 in
        entrance)
            printf 'add rule inet gre_manager gtm_invalid %s' "$2"
            [[ $R_IFACE == any ]] || printf ' iifname "%s"' "$R_IFACE"
            printf ' tcp dport %s ct state invalid counter drop comment "gtm-%s"\n' "$listen" "$R_ID" ;;
        reply)
            printf 'add rule inet gre_manager gtm_invalid meta l4proto tcp %s saddr %s tcp sport %s ct state invalid counter drop comment "gtm-%s"\n' "$2" "$EP_IP" "$3" "$R_ID" ;;
    esac
}

# The iptables form of gtm_nft_invalid, in mangle PREROUTING (GTM_INV).
gtm_iptables_invalid() {
    if (($1 == 0)); then
        printf -- '-A GTM_INV %s' "$GTM_IPT_ENTRANCE"
        [[ $R_IFACE == any ]] || printf ' -i %s' "$R_IFACE"
        printf ' -p tcp --dport %s -m conntrack --ctstate INVALID -m comment --comment gtm-%s -j DROP\n' "$listen" "$R_ID"
    fi
    printf -- '-A GTM_INV -p tcp -s %s --sport %s -m conntrack --ctstate INVALID -m comment --comment gtm-%s -j DROP\n' "$EP_IP" "$remote" "$R_ID"
}

gtm_iptables_render() {
    local family=$1 table=$2 line proto target total remaining probability index address mark position listen remote source
    local -a targets protocols
    local -A active=()
    printf '*%s\n' "$table"
    case $table in
        nat) printf ':GTM_PRE - [0:0]\n:GTM_POST - [0:0]\n-F GTM_PRE\n-F GTM_POST\n' ;;
        filter) printf ':GTM_FWD - [0:0]\n-F GTM_FWD\n' ;;
        mangle) printf ':GTM_MSS - [0:0]\n-F GTM_MSS\n:GTM_INV - [0:0]\n-F GTM_INV\n:GTM_RTM - [0:0]\n-F GTM_RTM\n'
            # Replies of marked flows take their entrance address's routing table.
            while read -r mark; do
                printf -- '-A GTM_RTM -m conntrack --ctdir REPLY -m connmark --mark %s/0xf000000 -m comment --comment gtm-return -j MARK --set-xmark %s/0xf000000\n' "$mark" "$mark"
            done < <(gtm_return_family_marks "$family") ;;
    esac
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 ]] || continue
        case $R_ENGINE in
            iptables) ;;
            nftables) [[ $table == filter ]] || continue ;;
            *) continue ;;
        esac
        if [[ $family == 4 ]]; then [[ $R_BIND != *:* ]] || continue; else [[ $R_BIND == *:* ]] || continue; fi
        gtm_resolve_targets || continue
        listen=$(gtm_span_text "$R_FIRST" "$R_LAST" :)
        IFS=, read -r -a targets <<< "$R_TARGETS"
        protocols=("$R_PROTO"); [[ $R_PROTO == both ]] && protocols=(tcp udp)
        gtm_iptables_scope || return 1
        # Excluded destinations get no new flows; their accept, NAT and MSS
        # rules stay so established flows continue if the destination answers.
        gtm_active_targets "${#targets[@]}"
        active=(); total=0
        for index in "${GTM_ACTIVE[@]}"; do active[$index]=1; gtm_target "${targets[$index]}" || return 1; ((total+=EP_WEIGHT)); done
        for proto in "${protocols[@]}"; do
            remaining=$total; index=0; position=0
            for target in "${targets[@]}"; do
                gtm_target "$target" || return 1
                remote=$(gtm_span_text "$EP_PORT" "$EP_LAST" :)
                if [[ $table == nat ]]; then
                    if ((index == 0)); then
                        while read -r address mark; do
                            printf -- '-A GTM_PRE -d %s' "$address"
                            [[ $R_IFACE == any ]] || printf ' -i %s' "$R_IFACE"
                            printf ' -p %s --dport %s -m comment --comment gtm-%s -j CONNMARK --set-xmark %s/0xf000000\n' "$proto" "$listen" "$R_ID" "$mark"
                        done < <(gtm_return_marks "$family")
                    fi
                    if [[ ${active[$index]+set} ]]; then
                        printf -- '-A GTM_PRE %s' "$GTM_IPT_ENTRANCE"
                        [[ $R_IFACE == any ]] || printf ' -i %s' "$R_IFACE"
                        printf ' -p %s --dport %s -m comment --comment gtm-%s' "$proto" "$listen" "$R_ID"
                        if (( position < ${#GTM_ACTIVE[@]}-1 )); then
                            probability=$(awk -v weight="$EP_WEIGHT" -v rest="$remaining" 'BEGIN {printf "%.10f", weight/rest}')
                            printf ' -m statistic --mode random --probability %s' "$probability"
                        fi
                        # A one-to-one range keeps each original port (validation
                        # allows only same-port ranges for iptables).
                        if (( EP_LAST > EP_PORT )); then printf ' -j DNAT --to-destination %s\n' "$EP_IP"
                        else printf ' -j DNAT --to-destination %s\n' "$(gtm_address "$EP_IP" "$EP_PORT")"; fi
                        ((remaining-=EP_WEIGHT)); ((position+=1))
                    fi
                    if [[ $R_SNAT == masquerade ]]; then
                        printf -- '-A GTM_POST -p %s -d %s --dport %s -m conntrack --ctstate DNAT --ctdir ORIGINAL %s--ctorigdstport %s -m comment --comment gtm-%s' "$proto" "$EP_IP" "$remote" "$GTM_IPT_ORIGIN" "$listen" "$R_ID"
                        source=$(gtm_snat_source "$EP_IP")
                        if [[ -n $source ]]; then printf ' -j SNAT --to-source %s\n' "$source"; else printf ' -j MASQUERADE\n'; fi
                    fi
                elif [[ $table == filter ]]; then
                    printf -- '-A GTM_FWD -p %s -d %s --dport %s -m conntrack --ctstate DNAT --ctdir ORIGINAL %s--ctorigdstport %s -m comment --comment gtm-%s -j ACCEPT\n' "$proto" "$EP_IP" "$remote" "$GTM_IPT_ORIGIN" "$listen" "$R_ID"
                    printf -- '-A GTM_FWD -p %s -s %s --sport %s -m conntrack --ctstate ESTABLISHED --ctdir REPLY %s--ctorigdstport %s -m comment --comment gtm-%s -j ACCEPT\n' "$proto" "$EP_IP" "$remote" "$GTM_IPT_ORIGIN" "$listen" "$R_ID"
                elif [[ $proto == tcp ]]; then
                    printf -- '-A GTM_MSS -p tcp -d %s --dport %s --tcp-flags SYN,RST SYN -m conntrack --ctstate DNAT --ctdir ORIGINAL %s--ctorigdstport %s -j TCPMSS --clamp-mss-to-pmtu\n' "$EP_IP" "$remote" "$GTM_IPT_ORIGIN" "$listen"
                    gtm_iptables_invalid "$index"
                fi
                ((index+=1))
            done
        done
    done
    printf 'COMMIT\n'
}

gtm_iptables_apply() {
    local family=$1 tool=iptables guard
    [[ $family == 6 ]] && tool=ip6tables
    command -v "$tool" >/dev/null 2>&1 || return 0
    gtm_iptables_load "$tool" "$family" nat filter mangle || return 1
    # The other backend gets the forward accept only. A failure there leaves
    # every other rule in place and is reported (diagnosis shows the policy).
    while read -r guard _; do
        [[ $guard != "$tool" ]] || continue
        gtm_iptables_load "$guard" "$family" filter || gtm_error "Could not add the forward accept to $guard; its FORWARD DROP policy may block forwards."
    done < <(gtm_forward_guards "$family")
    return 0
}

# Loads the owned chains of the given tables through one iptables command
# ("iptables", "iptables-legacy", ...) and hooks them first in their chains.
gtm_iptables_load() {
    local tool=$1 family=$2 file table chain hook
    local -a hooks
    shift 2
    file=$(mktemp "$GTM_RUN_DIR/iptables.XXXXXX") || return 1
    for table in "$@"; do
        gtm_iptables_render "$family" "$table" > "$file" || { rm -f "$file"; return 1; }
        "$tool-restore" -w 5 --noflush --test < "$file" && "$tool-restore" -w 5 --noflush < "$file" || { rm -f "$file"; return 1; }
    done
    rm -f "$file"
    for table in "$@"; do
        case $table in nat) hooks=(PREROUTING:GTM_PRE POSTROUTING:GTM_POST);; filter) hooks=(FORWARD:GTM_FWD);; mangle) hooks=(FORWARD:GTM_MSS PREROUTING:GTM_RTM PREROUTING:GTM_INV);; esac
        for hook in "${hooks[@]}"; do
            chain=${hook#*:}; hook=${hook%%:*}
            "$tool" -w 5 -t "$table" -C "$hook" -j "$chain" 2>/dev/null || "$tool" -w 5 -t "$table" -I "$hook" 1 -j "$chain" || return 1
        done
    done
}

# Prints the DNAT statement for the current target (EP_*) of record R_*:
# a single port, every port to one remote port, the same ports, or a shifted
# one-to-one range through an anonymous port map.
gtm_nft_dnat() {
    local family=$1 proto=$2 port sep='' address=$EP_IP
    if (( EP_LAST == EP_PORT )); then printf 'dnat %s to %s' "$family" "$(gtm_address "$EP_IP" "$EP_PORT")"; return; fi
    if (( EP_PORT == R_FIRST )); then printf 'dnat %s to %s' "$family" "$address"; return; fi
    printf 'dnat %s to %s dport map { ' "$family" "$proto"
    for ((port=R_FIRST; port<=R_LAST; port++)); do
        printf '%s%d : %s . %d' "$sep" "$port" "$address" "$((EP_PORT + port - R_FIRST))"; sep=', '
    done
    printf ' }'
}

# An operator pause blocks even previously established DNAT in this forward.
# Use both conntrack tuples so a different listener or backend port is untouched.
gtm_nft_pause() {
    local family=$1 proto=$2 listen=$3 origin=$4 direction iface
    for direction in original reply; do
        iface=''
        if [[ $R_IFACE != any ]]; then
            iface="iifname \"$R_IFACE\" "
            [[ $direction == original ]] || iface="oifname \"$R_IFACE\" "
        fi
        printf 'add rule inet gre_manager forward %smeta l4proto %s ct status dnat ct direction %s %sct original proto-dst %s ct reply %s saddr %s ct reply proto-src %s counter drop comment "gtm-%s"\n' \
            "$iface" "$proto" "$direction" "$origin" "$listen" "$family" "$EP_IP" "$EP_PORT" "$R_ID"
    done
}

gtm_nft_render() {
    local map buckets=4096
    local line family number proto target index total offset end entrance origin address mark listen remote source created=0
    local -a targets protocols
    local sticky_map='' stale
    local -A stale_maps=() clean_maps=()
    declare -gA GTM_PRUNE_MAPS=()
    gtm_nft_begin "${1:-offline}" || return 1
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENGINE == nftables && $R_ENABLED == 1 ]] || continue
        gtm_resolve_targets || continue
        listen=$(gtm_span_text "$R_FIRST" "$R_LAST")
        if ((created == 0)); then
            created=1
            printf 'add table inet gre_manager\n'
            printf 'add chain inet gre_manager pre { type nat hook prerouting priority -105; policy accept; }\n'
            printf 'add chain inet gre_manager post { type nat hook postrouting priority 95; policy accept; }\n'
            printf 'add chain inet gre_manager forward { type filter hook forward priority -5; policy accept; }\n'
            # Avoid reserved parser tokens; some releases reject quoted names too.
            printf 'add chain inet gre_manager gtm_mss { type filter hook forward priority -150; policy accept; }\n'
            # Out-of-window segments of owned TCP flows; see gtm_nft_invalid.
            printf 'add chain inet gre_manager gtm_invalid { type filter hook prerouting priority -150; policy accept; }\n'
            # Replies of marked flows take their entrance address's routing table.
            while read -r mark; do
                ((created == 2)) || { created=2; printf 'add chain inet gre_manager rtmark { type filter hook prerouting priority -150; policy accept; }\n'; }
                printf 'add rule inet gre_manager rtmark ct direction reply ct mark and 0xf000000 == %s meta mark set meta mark and 0xf0ffffff or %s comment "gtm-return"\n' "$mark" "$mark"
            done < <(gtm_return_family_marks '')
        fi
        family=ip number=4; [[ $R_BIND == *:* ]] && { family=ip6; number=6; }
        # Unspecified binds match every local address (additional IPs included).
        if gtm_wildcard "$R_BIND"; then
            entrance='meta nfproto ipv4 fib daddr type local'; origin=''
            [[ $family == ip ]] || entrance='meta nfproto ipv6 fib daddr type local'
        else
            entrance="$family daddr $R_BIND"; origin="ct original $family daddr $R_BIND "
        fi
        IFS=, read -r -a targets <<< "$R_TARGETS"
        # Excluded destinations keep their chain (and their established flows)
        # but leave the distribution map until the panel restores them.
        gtm_active_targets "${#targets[@]}"
        if (( R_STICKY )); then gtm_sticky_map "$family" || return 1; fi
        map=''
        if [[ $R_STRATEGY == stable || $R_STRATEGY == stable64 ]] && (( ${#GTM_ACTIVE[@]} > 1 )); then
            map=$(gtm_affinity_map "$buckets") && [[ -n $map ]] || return 1
        fi
        total=0; for index in "${GTM_ACTIVE[@]}"; do gtm_target "${targets[$index]}" || return 1; ((total+=EP_WEIGHT)); done
        protocols=("$R_PROTO"); [[ $R_PROTO == both ]] && protocols=(tcp udp)
        for proto in "${protocols[@]}"; do
            if (( ${#targets[@]} > 1 )); then
                index=0
                for target in "${targets[@]}"; do
                    gtm_target "$target" || return 1
                    if (( R_STICKY )); then
                        gtm_sticky_choice "$family" "$proto" "$index" || return 1
                        ((index+=1))
                        continue
                    fi
                    # The counter sees each flow's first packet only (NAT hook),
                    # so it counts new connections per destination since apply.
                    printf 'add chain inet gre_manager b_%s_%s_%d\n' "$R_ID" "$proto" "$index"
                    printf 'add rule inet gre_manager b_%s_%s_%d meta l4proto %s counter ' "$R_ID" "$proto" "$index" "$proto"
                    gtm_nft_dnat "$family" "$proto"; printf '\n'
                    ((index+=1))
                done
            fi
            if (( R_STICKY )); then gtm_sticky_lookup "$family" "$proto" || return 1; fi
            while read -r address mark; do
                printf 'add rule inet gre_manager pre %s daddr %s' "$family" "$address"
                [[ $R_IFACE == any ]] || printf ' iifname "%s"' "$R_IFACE"
                printf ' %s dport %s ct mark set ct mark and 0xf0ffffff or %s comment "gtm-%s"\n' "$proto" "$listen" "$mark" "$R_ID"
            done < <(gtm_return_marks "$number")
            printf 'add rule inet gre_manager pre %s' "$entrance"
            [[ $R_IFACE == any ]] || printf ' iifname "%s"' "$R_IFACE"
            printf ' %s dport %s counter ' "$proto" "$listen"
            if (( R_STICKY )); then
                printf 'jump pick_%s_%s comment "gtm-%s"\n' "$R_ID" "$proto" "$R_ID"
                printf 'add rule inet gre_manager pick_%s_%s ' "$R_ID" "$proto"
            fi
            if (( ${#targets[@]} == 1 )); then
                gtm_target "${targets[0]}" || return 1
                gtm_nft_dnat "$family" "$proto"
            elif [[ -n $map ]]; then
                gtm_affinity_rule "$family" "$proto" "$buckets" "$map" || return 1
            elif (( ${#GTM_ACTIVE[@]} == 1 )) && [[ $R_STRATEGY == stable || $R_STRATEGY == stable64 ]]; then
                printf 'jump b_%s_%s_%d' "$R_ID" "$proto" "${GTM_ACTIVE[0]}"
            else
                case $R_STRATEGY in
                    source) printf 'jhash %s saddr mod %d seed %s vmap { ' "$family" "$total" "$R_HASH_SEED";;
                    roundrobin) printf 'numgen inc mod %d vmap { ' "$total";;
                    *) printf 'numgen random mod %d vmap { ' "$total";;
                esac
                offset=0
                for index in "${GTM_ACTIVE[@]}"; do
                    gtm_target "${targets[$index]}" || return 1; (( offset > 0 )) && printf ', '
                    end=$((offset+EP_WEIGHT-1)); if (( offset == end )); then printf '%d' "$offset"; else printf '%d-%d' "$offset" "$end"; fi
                    printf ' : jump b_%s_%s_%d' "$R_ID" "$proto" "$index"; offset=$((end+1))
                done
                printf ' }'
            fi
            printf ' comment "gtm-%s"\n' "$R_ID"
            [[ $proto != tcp ]] || gtm_nft_invalid entrance "$entrance"
            for index in "${!targets[@]}"; do
                gtm_target "${targets[index]}" || return 1
                if (( R_STICKY )); then
                    remote=$(gtm_span_text "$EP_PORT" "$EP_LAST")
                    printf 'add rule inet gre_manager post meta l4proto %s %s daddr %s %s dport %s ct status dnat %sct original proto-dst %s counter comment "flow-%s-%s-%d"\n' "$proto" "$family" "$EP_IP" "$proto" "$remote" "$origin" "$listen" "$R_ID" "$proto" "$index"
                fi
                if [[ ${R_STATES:index:1} == o ]]; then
                    gtm_nft_pause "$family" "$proto" "$listen" "$origin"
                    continue
                fi
                remote=$(gtm_span_text "$EP_PORT" "$EP_LAST")
                if [[ $proto == tcp ]]; then
                    # Match only owned DNAT flows and reduce (never increase) an
                    # existing MSS using the outgoing route's advertised MSS.
                    printf 'add rule inet gre_manager gtm_mss meta l4proto tcp %s daddr %s tcp dport %s ct status dnat ct direction original %sct original proto-dst %s tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu counter comment "gtm-%s"\n' "$family" "$EP_IP" "$remote" "$origin" "$listen" "$R_ID"
                    gtm_nft_invalid reply "$family" "$remote"
                fi
                if [[ $R_SNAT != preserve ]]; then
                    printf 'add rule inet gre_manager post '
                    [[ $R_IFACE == any ]] || printf 'iifname "%s" ' "$R_IFACE"
                    printf 'meta l4proto %s %s daddr %s %s dport %s ct status dnat %sct original proto-dst %s counter ' "$proto" "$family" "$EP_IP" "$proto" "$remote" "$origin" "$listen"
                    if [[ $R_SNAT == pool:* ]]; then
                        gtm_pool_render
                    else
                        source=$(gtm_snat_source "$EP_IP")
                        if [[ -n $source ]]; then printf 'snat ip to %s' "$source"; else printf 'masquerade'; fi
                    fi
                    printf ' comment "gtm-%s"\n' "$R_ID"
                fi
                printf 'add rule inet gre_manager forward meta l4proto %s %s daddr %s %s dport %s ct status dnat %sct original proto-dst %s counter accept comment "gtm-%s"\n' "$proto" "$family" "$EP_IP" "$proto" "$remote" "$origin" "$listen" "$R_ID"
                printf 'add rule inet gre_manager forward meta l4proto %s %s saddr %s %s sport %s ct state established ct direction reply %sct original proto-dst %s counter accept comment "gtm-%s"\n' "$proto" "$family" "$EP_IP" "$proto" "$remote" "$origin" "$listen" "$R_ID"
            done
        done
    done
    for stale in "${!stale_maps[@]}"; do printf 'delete map inet gre_manager %s\n' "$stale"; done
}

# Deletes only the tracked flows that one kernel forward DNATed to its own
# targets: original destination port (and address unless the bind is a
# wildcard) plus the target as reply source. Other host flows are untouched.
# An optional comma-separated list of 1-based destination positions limits the
# reset to those destinations (health failover clears flows of a dead one).
# Prints the original destination ports inside the current range record that
# have tracked flows answered by the current destination (EP_IP).
gtm_flows_ports() {
    local family=$1 proto=$2 line
    local -A seen=()
    while IFS= read -r line; do
        [[ $line =~ dport=([0-9]+) ]] || continue
        (( BASH_REMATCH[1] >= R_FIRST && BASH_REMATCH[1] <= R_LAST )) || continue
        [[ ${seen[${BASH_REMATCH[1]}]+set} ]] && continue
        seen[${BASH_REMATCH[1]}]=1; printf '%d\n' "${BASH_REMATCH[1]}"
    done < <(conntrack -L -f "$family" -p "$proto" --reply-src "$EP_IP" 2>/dev/null)
}

# Browser action. Target 0 means every current literal destination. Keep
# bounded to a single listener port. Never silently broaden a bad selection.
gtm_pool_reset() {
    local id=$1 revision=$2 index=$3 filter=$4
    gtm_id "$id" && [[ $revision =~ ^[a-f0-9]{64}$ && $index =~ ^([0-9]|[12][0-9]|3[0-2])$ && $filter =~ ^(tcp|udp|both)$ ]] || return 2
    [[ $index != 0 ]] || index=''
    gtm_flows_reset "$id" "$index" "$revision" "$filter"
}

gtm_flows_reset() {
    local id=$1 only=${2:-} line proto target family output count total=0 matched=0 index port
    local -a targets protocols args
    local revision=${3:-} filter=${4:-} digest
    gtm_id "$id" || { gtm_error 'Invalid connection ID.'; return 2; }
    [[ -z $only || $only =~ ^[0-9]{1,2}(,[0-9]{1,2}){0,31}$ ]] || { gtm_error 'Invalid destination list.'; return 2; }
    gtm_need conntrack || { printf 'Install conntrack (package conntrack) to reset tracked flows.\n' >&2; return 1; }
    gtm_load_records || return 1
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ID == "$id" ]] || continue
        matched=1
        [[ $R_ENGINE == nftables || $R_ENGINE == iptables ]] || { gtm_error 'Only kernel forwards keep conntrack mappings.'; return 1; }
        [[ $R_ENABLED == 1 ]] || { gtm_error 'Connection is disabled.'; return 1; }
        family=ipv4; [[ $R_BIND == *:* ]] && family=ipv6
        protocols=("$R_PROTO"); [[ $R_PROTO == both ]] && protocols=(tcp udp)
        if [[ -n $revision ]]; then
            digest=$(printf '%s' "$line" | sha256sum) || return 1
            [[ ${digest:0:64} == "$revision" && $R_FIRST == "$R_LAST" ]] || { gtm_error 'Connection changed or unsupported listener range.'; return 1; }
            [[ $R_PROTO == both || $filter == "$R_PROTO" ]] || return 2
            if [[ $filter != both ]]; then protocols=("$filter"); fi
            IFS=, read -r -a targets <<< "$R_TARGETS"
            (( ${only:-0} <= ${#targets[@]} )) || return 2
            for target in "${targets[@]}"; do gtm_target "$target" && (( ! EP_HOST )) || return 2; done
        fi
        gtm_resolve_targets || { gtm_error 'No resolved destination.'; return 1; }
        IFS=, read -r -a targets <<< "$R_TARGETS"
        for proto in "${protocols[@]}"; do
            index=0
            for target in "${targets[@]}"; do
                ((index+=1))
                [[ -z $only || ,$only, == *",$index,"* ]] || continue
                gtm_target "$target" || return 1
                local -a ports=("$R_FIRST")
                # conntrack filters one original port; a range record clears the
                # ports that currently have flows to this destination.
                (( R_LAST == R_FIRST )) || mapfile -t ports < <(gtm_flows_ports "$family" "$proto")
                for port in "${ports[@]}"; do
                    args=(-D -f "$family" -p "$proto" --orig-port-dst "$port" --reply-src "$EP_IP")
                    if (( EP_LAST > EP_PORT )); then
                        args+=(--reply-port-src "$((EP_PORT + port - R_FIRST))")
                    else
                        args+=(--reply-port-src "$EP_PORT")
                    fi
                    gtm_wildcard "$R_BIND" || args+=(--orig-dst "$R_BIND")
                    [[ -z $revision ]] || args+=(--dst-nat)
                    # conntrack exits non-zero when nothing matched; the count is authoritative.
                    output=$(LC_ALL=C conntrack "${args[@]}" 2>&1 >/dev/null) || true
                    if [[ $output =~ ([0-9]+)\ flow\ entries\ have\ been\ deleted ]]; then
                        count=${BASH_REMATCH[1]}; total=$((total + count))
                    else
                        gtm_error "Cleared $total before conntrack failed: ${output:0:200}"; return 1
                    fi
                done
            done
        done
        break
    done
    ((matched)) || { gtm_error 'Connection not found.'; return 1; }
    printf 'Cleared %d tracked flow(s) for %s; TCP clients must reconnect.\n' "$total" "$id"
    if [[ ${GTM_FAILOVER_RECEIPT:-0} == 1 ]]; then printf 'flow-reset\t%d\n' "$total"; fi
}

# Health failover: replaces one forward's runtime exclusion list ("-" clears it),
# reapplies owned kernel rules and clears tracked flows of newly excluded
# destinations so their clients reconnect to a live one. Caller locks.
gtm_forward_exclude() {
    local id=$1 list=$2 line matched=0 count index saved='' previous='' file tmp previous_targets previous_list
    local qualifier='' expected=${3:-} normalized='' target rollback GTM_FAILOVER_RECEIPT=1
    local -a parts=() sorted=() fresh=()
    local -A seen=() before=()
    gtm_id "$id" && [[ $list == - || $list =~ ^[0-9]{1,2}(,[0-9]{1,2}){0,31}$ ]] || { gtm_error 'Invalid failover request.'; return 2; }
    gtm_load_records || return 1
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ID == "$id" ]] && { matched=1; break; }
    done
    ((matched)) || { gtm_error 'Connection not found.'; return 1; }
    [[ ( $R_ENGINE == nftables || $R_ENGINE == iptables ) && $R_ENABLED == 1 ]] || { gtm_error 'Failover applies to enabled kernel forwards.'; return 1; }
    # Positions refer to the resolved destinations (a DNS name may be several).
    gtm_resolve_targets || { gtm_error 'No resolved destination.'; return 1; }
    saved=$R_TARGETS
    [[ -z $R_STATES ]] || qualifier=" active"
    IFS=, read -r -a parts <<< "$saved"; count=${#parts[@]}
    if [[ -n $expected ]]; then
        for target in "${parts[@]}"; do
            gtm_target "$target" || return 1
            normalized+="${normalized:+,}${target%@*}@$EP_WEIGHT"
        done
        [[ -z $R_STATES ]] || normalized+="|$R_STATES"
        [[ $expected == "$normalized" ]] || { gtm_error 'Destinations changed since the probe. Waiting for a fresh check.'; return 1; }
    fi
    parts=()
    if [[ $list != - ]]; then
        IFS=, read -r -a parts <<< "$list"
        for index in "${parts[@]}"; do
            index=$((10#$index))
            ((index >= 1 && index <= count)) || { gtm_error 'Destination is not part of this connection.'; return 2; }
            [[ -z $R_STATES || ${R_STATES:index-1:1} == a ]] || { gtm_error 'Destination is under maintenance.'; return 1; }
            [[ ${seen[$index]+set} ]] || { seen[$index]=1; sorted+=("$index"); }
        done
        if [[ -n $R_STATES ]]; then
            local active_states=${R_STATES//[do]/}
            count=${#active_states}
        fi
        ((${#sorted[@]} < count)) || { gtm_error 'At least one destination must keep receiving traffic.'; return 1; }
        mapfile -t sorted < <(printf '%s\n' "${sorted[@]}" | sort -n)
    fi
    file=$(gtm_exclusions_file)
    [[ ! -L $file ]] || return 1
    tmp=$(mktemp "$GTM_RUN_DIR/excluded.XXXXXX") || return 1
    if [[ -f $file ]]; then
        while IFS=$'\t' read -r line previous_targets previous_list; do
            if [[ $line == "$id" ]]; then
                previous=$(gtm_excluded_positions "$previous_targets" "$previous_list" "$saved")
                continue
            fi
            gtm_id "$line" || { rm -f "$tmp"; return 1; }
            printf '%s\t%s\t%s\n' "$line" "$previous_targets" "$previous_list" || { rm -f "$tmp"; return 1; }
        done < "$file" > "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    ((${#sorted[@]} == 0)) || printf '%s\t%s\t%s\n' "$id" "$saved" "$(IFS=,; printf '%s' "${sorted[*]}")" >> "$tmp" || { rm -f "$tmp"; return 1; }
    rollback=$(mktemp "$GTM_RUN_DIR/excluded.rollback.XXXXXX") || { rm -f "$tmp"; return 1; }
    if [[ -f $file ]] && ! cat "$file" > "$rollback"; then rm -f "$tmp" "$rollback"; return 1; fi
    chmod 600 "$tmp" && mv "$tmp" "$file" || { rm -f "$tmp" "$rollback"; return 1; }
    if ! gtm_kernel_apply reconcile; then
        mv "$rollback" "$file" && gtm_kernel_apply || gtm_error 'Failover rollback needs attention.'
        return 1
    fi
    rm -f "$rollback"
    IFS=, read -r -a parts <<< "$previous"
    for index in "${parts[@]}"; do before[$index]=1; done
    for index in "${sorted[@]}"; do [[ ${before[$index]+set} ]] || fresh+=("$index"); done
    if ((${#sorted[@]} == 0)); then
        printf 'All%s destinations of %s receive new flows again.\n' "$qualifier" "$id"
    else
        printf 'Destinations %s of %s receive no new flows until they recover.\n' "$(IFS=,; printf '%s' "${sorted[*]}")" "$id"
    fi
    ((${#fresh[@]})) || return 0
    if command -v conntrack >/dev/null 2>&1; then
        gtm_flows_reset "$id" "$(IFS=,; printf '%s' "${fresh[*]}")" || printf 'Some stale mappings may remain until expiry.\nflow-reset\tpartial\n'
    else
        printf 'Install conntrack to clear stale mappings for failed destinations.\nflow-reset\tmissing\n'
    fi
    return 0
}

gtm_kernel_apply() {
    local line v4=0 v6=0 ipt4=0 ipt6=0 nft=0 file
    local -a GTM_RECORDS=()
    gtm_load_records && gtm_kernel_dependencies || return 1
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 && ( $R_ENGINE == iptables || $R_ENGINE == nftables ) ]] || continue
        if [[ $R_BIND == *:* ]]; then v6=1; [[ $R_ENGINE == iptables ]] && ipt6=1
        else v4=1; [[ $R_ENGINE == iptables ]] && ipt4=1; fi
        [[ $R_ENGINE == nftables ]] && nft=1
    done
    GTM_RT_ADDRS=(); GTM_RT_RULES=()
    declare -gA GTM_SNAT_SRC=()
    if (( v4 || v6 )); then gtm_return_routes_detect && gtm_snat_detect "${1:-reconcile}" || return 1; fi
    # iptables records, the forward guard of nftables records, and clearing
    # previously owned chains after disabling/deleting records.
    if (( ipt4 )) || gtm_iptables_wanted 4; then gtm_iptables_apply 4 || return 1; fi
    if (( ipt6 )) || gtm_iptables_wanted 6; then gtm_iptables_apply 6 || return 1; fi
    if (( nft )) || { command -v nft >/dev/null && nft -t list table inet gre_manager >/dev/null 2>&1; }; then
        file=$(mktemp "$GTM_RUN_DIR/nft.XXXXXX") || return 1
        gtm_nft_apply "$file" || { rm -f "$file"; return 1; }
        rm -f "$file"
    fi
    # Firewall guard rules and UFW openings follow the records (deleted
    # connections lose theirs). A failure there is reported, never blocking
    # forwarding.
    gtm_guard_apply || gtm_error 'Firewall settings were not fully applied; open Firewall in the panel.'
    gtm_return_rules_apply || return 1
    gtm_snat_save || gtm_error 'Could not record the applied source addresses.'
    (( v4 == 0 )) || sysctl -w net.ipv4.ip_forward=1 || return 1
    # Do not silently disable RA on an IPv6 host. Require the operator's routing setup.
    if (( v6 )) && [[ $(sysctl -n net.ipv6.conf.all.forwarding) != 1 ]]; then
        gtm_error 'Enable IPv6 forwarding and preserve Router Advertisements where required, then apply again.'; return 1
    fi
}
