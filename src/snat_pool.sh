# Field nine is either an existing policy or a closed list of local IPv4s.
gtm_pool_validate() {
    local ip list=${R_SNAT#pool:}
    local -a sources
    local -A seen=()
    [[ $R_ENGINE == nftables && $R_BIND != *:* && $list != *, ]] || return 1
    IFS=, read -r -a sources <<< "$list"
    (( ${#sources[@]} >= 2 && ${#sources[@]} <= 16 )) || return 1
    for ip in "${sources[@]}"; do
        gtm_ipv4 "$ip" || return 1
        [[ ! ${seen[$ip]+set} && $ip != 127.* ]] && (( ${ip%%.*} > 0 && ${ip%%.*} < 224 )) || return 1
        seen[$ip]=1
    done
}

# This check belongs to preflight and apply, never to offline parsing or
# disabled restores. A route lookup sends no traffic. Cache within one pass.
gtm_pool_check() {
    local target route iface ip addresses
    local -a sources targets
    IFS=, read -r -a sources <<< "${R_SNAT#pool:}"
    IFS=, read -r -a targets <<< "$R_TARGETS"
    for target in "${targets[@]}"; do
        gtm_target "$target" || return 1
        if [[ ! ${pool_routes[$EP_IP]+set} ]]; then
            route=$(ip -o -4 route get "$EP_IP") || return 1
            [[ $route != local\ * && $route =~ \ dev\ ([^ ]+) ]] || return 1
            pool_routes[$EP_IP]=${BASH_REMATCH[1]}
        fi
        iface=${pool_routes[$EP_IP]}
        if [[ ! ${pool_devices[$iface]+set} ]]; then
            addresses=$(ip -o -4 address show dev "$iface" scope global) || return 1
            pool_devices[$iface]=$addresses
        fi
        for ip in "${sources[@]}"; do
            [[ ${pool_devices[$iface]} == *" inet $ip/"* ]] || return 1
        done
    done
}

# One expression per destination/protocol. Only the first packet selects a
# source. Existing tuples remain owned by the kernel's connection tracker.
gtm_pool_render() {
    local -a sources
    local i
    IFS=, read -r -a sources <<< "${R_SNAT#pool:}"
    printf 'snat ip to numgen inc mod %s map { ' "${#sources[@]}"
    for i in "${!sources[@]}"; do
        (( i == 0 )) || printf ', '
        printf '%d : %s' "$i" "${sources[$i]}"
    done
    printf ' }'
}
