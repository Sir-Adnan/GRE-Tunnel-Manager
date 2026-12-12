# Closed paired-create boundary. Every check, compare and mutation runs under
# the existing manager lock. Fingerprints never contain native config text.
gtm_pair_service() {
    [[ $1 =~ ^gre-tun-([1-9][0-9]{0,2})$ ]] && gtm_uint "${BASH_REMATCH[1]}" 1 250 && return 0
    [[ $1 =~ ^gtm-(frp|backhaul|gost|rathole)-(entrance|destination)-[a-zA-Z0-9_-]{1,32}$ ]]
}

# Every file a paired reverse instance owns, in a fixed order: unit,
# configuration, then the certificate files Backhaul WSS or rathole TLS make.
gtm_pair_files() {
    local id=$1 config="$GTM_CONFIG_DIR/$1.toml"
    [[ $id != gtm-gost-* ]] || config="$GTM_CONFIG_DIR/$id.yaml"
    GTM_PAIR_FILES=("$GTM_SERVICE_DIR/$id.service" "$config")
    GTM_PAIR_EXTRAS=()
    case $id in gtm-backhaul-*|gtm-rathole-*) GTM_PAIR_EXTRAS=("$GTM_CONFIG_DIR/$id.crt" "$GTM_CONFIG_DIR/$id.key" "$GTM_CONFIG_DIR/$id.p12");; esac
}

# These paired presets never create keepalives or WSS gateways. Existing or
# subsequently introduced siblings must not be removed by legacy delete helpers.
gtm_pair_auxiliary_absent() {
    local id=$1 auxiliary='' config=''
    case $id in
        gre-tun-*) auxiliary="gre-keepalive-${id#gre-tun-}";;
        gtm-frp-entrance-*) auxiliary="gtm-gateway-${id#gtm-frp-entrance-}"; config="$GTM_CONFIG_DIR/$auxiliary.conf";;
        *) return 0;;
    esac
    [[ ! -e $GTM_SERVICE_DIR/$auxiliary.service && ! -L $GTM_SERVICE_DIR/$auxiliary.service ]] || return 1
    [[ -z $config || ( ! -e $config && ! -L $config ) ]]
}

gtm_pair_fingerprint() {
    local id=$1 file parts sum
    gtm_pair_service "$id" || return 1
    gtm_pair_auxiliary_absent "$id" || return 1
    file="$GTM_SERVICE_DIR/$id.service"
    [[ -f $file && ! -L $file ]] || return 1
    if [[ $id == gre-tun-* ]]; then
        gtm_owned_gre "${id#gre-tun-}" || return 1
        parts=$(sha256sum "$file") || return 1
    else
        local extra
        local -a present=()
        gtm_pair_files "$id"
        [[ -f ${GTM_PAIR_FILES[1]} && ! -L ${GTM_PAIR_FILES[1]} ]] || return 1
        for extra in "${GTM_PAIR_EXTRAS[@]}"; do
            [[ ! -L $extra ]] || return 1
            [[ ! -e $extra ]] || present+=("$extra")
        done
        parts=$(sha256sum "${GTM_PAIR_FILES[@]}" "${present[@]}") || return 1
    fi
    sum=$(printf '%s\n' "$parts" | sha256sum) || return 1
    printf '%s\n' "${sum%% *}"
}

gtm_pair_revision() {
    local id=$1
    gtm_pair_service "$id" || return 1
    gtm_pair_auxiliary_absent "$id" || return 1
    local file
    if [[ $id == gre-tun-* ]]; then GTM_PAIR_FILES=("$GTM_SERVICE_DIR/$id.service" "$GTM_CONFIG_DIR/$id.toml"); GTM_PAIR_EXTRAS=()
    else gtm_pair_files "$id"; fi
    for file in "${GTM_PAIR_FILES[@]}" "${GTM_PAIR_EXTRAS[@]}"; do [[ ! -e $file && ! -L $file ]] || return 1; done
    gtm_load_records || return 1
    { printf '%s\n' "$id"; ((${#GTM_RECORDS[@]}==0)) || printf '%s\n' "${GTM_RECORDS[@]}"; } | sha256sum | cut -d' ' -f1
}

gtm_pair_gre_check() {
    local tid=$1 role=$2 remote=$3 bind=$4 mtu=$5 iface maximum=1472
    gtm_uint "$tid" 1 250 && [[ $role == kharej || $role == iran ]] && gtm_ip "$remote" && gtm_ip "$bind" || return 1
    if [[ $remote == *:* ]]; then maximum=1452; [[ $bind == *:* ]] || return 1
    else [[ $bind != *:* ]] || return 1; fi
    gtm_uint "$mtu" 1280 "$maximum" && gtm_local_address "$bind" && gtm_need ip && gtm_need systemctl && gtm_need sha256sum || return 1
    tid=$((10#$tid)); iface="gre$tid"; [[ $role != iran ]] || iface="gre-out-$tid"
    ! ip link show "$iface" >/dev/null 2>&1 || return 1
    # No default/policy-route changes. Refuse assigned internal address conflicts;
    # GRE still creates its normal connected routes, protected by a root lease.
    ! ip -o addr show | awk '{print $4}' | grep -Eq "^(10\.0\.$tid\.|fd00:$tid:)" || return 1
    gtm_pair_revision "gre-tun-$tid"
}

# Paired MTU change (v1.8.0+). The digest covers the unit and the MTU the next
# step expects, so applying, confirming and undoing each prove that nobody
# changed the tunnel in between. pair-check-mtu ID NEW OLD needs MTU OLD now;
# NEW may equal OLD when only the other end changes.
gtm_pair_mtu_digest() {
    local tid=$1 mtu=$2 file sum
    file="$GTM_SERVICE_DIR/gre-tun-$tid.service"
    [[ -f $file && ! -L $file ]] && gtm_owned_gre "$tid" || return 1
    sum=$({ sha256sum "$file" | cut -d' ' -f1; printf 'mtu %s\n' "$mtu"; } | sha256sum) || return 1
    printf '%s\n' "${sum%% *}"
}

gtm_pair_mtu_check() {
    local tid=$1 mtu=$2 old=$3 maximum=1472
    gtm_uint "$tid" 1 250 && gtm_uint "$old" 1280 1472 && gtm_need sha256sum || return 1
    tid=$((10#$tid))
    gtm_gre_endpoints "$tid" 2>/dev/null && gtm_gre_shape "$tid" || return 1
    [[ $G_REMOTE != *:* ]] || maximum=1452
    gtm_uint "$mtu" 1280 "$maximum" && ((G_MTU == 10#$old)) || return 1
    gtm_pair_mtu_digest "$tid" "$((10#$mtu))"
}

gtm_pair_mtu_apply() {
    local revision=$1 tid=$2 mtu=$3 old=$4 actual
    actual=$(gtm_pair_mtu_check "$tid" "$mtu" "$old") && [[ $revision =~ ^[a-f0-9]{64}$ && $revision == "$actual" ]] || return 75
    tid=$((10#$tid))
    gtm_gre_endpoints "$tid" || return 1
    ((10#$mtu == 10#$old)) || gtm_link_update "$tid" "$G_REMOTE" "$G_BIND" "$((10#$mtu))" >&2 || return 1
    gtm_pair_mtu_digest "$tid" "$((10#$old))"
}

gtm_pair_frp_check() {
    local bin tmp id="gtm-frp-$P_ROLE-$P_NAME"
    gtm_frp_validate && gtm_need sha256sum || return 1
    if [[ $P_ROLE == entrance ]]; then
        gtm_local_address "$P_HOST" && gtm_port_available tcp "$P_HOST" "$P_CONTROL" && gtm_port_available "$P_PROTO" "$P_HOST" "$P_PUBLIC" || return 1
        [[ $P_TRANSPORT != quic && $P_TRANSPORT != kcp ]] || gtm_port_available udp "$P_HOST" "$P_CONTROL" || return 1
        bin=$(command -v frps) || return 1
    else bin=$(command -v frpc) || return 1; fi
    tmp=$(mktemp "$GTM_RUN_DIR/pair-frp.XXXXXX") || return 1
    if ! { gtm_frp_render > "$tmp" && "$bin" verify -c "$tmp" >&2; }; then rm -f "$tmp"; return 1; fi
    rm -f "$tmp"
    gtm_pair_revision "$id"
}

# Paired Backhaul, GOST and rathole (v1.8.0+) use the same closed TSV layout.
# Their keys and certificates come from the Controller, never from paths.
gtm_pair_reverse_parse() {
    local line extra fields engine name role host control public local_ip local_port proto transport mux token group key cert internal
    IFS= read -r line || return 1
    [[ $line != *$'\r'* && ${#line} -le 4096 ]] || return 1
    IFS= read -r extra && return 1
    fields=${line//[^$'\t']/}; ((${#fields}==15)) || return 1
    IFS=$'\t' read -r engine name role host control public local_ip local_port proto transport mux token group key cert internal <<< "$line"
    [[ $engine =~ ^(backhaul|gost|rathole)$ && $name =~ ^[a-zA-Z0-9_-]{1,32}$ && $role =~ ^(entrance|destination)$ && $internal == 0 ]] || return 1
    [[ $key != - ]] || key=''; [[ $cert != - ]] || cert=''
    P_ENGINE=$engine; P_ROLE=$role; P_NAME=$name
    case $engine in
        backhaul)
            [[ -z $key && -z $cert ]] || return 1
            BH_NAME=$name; BH_ROLE=$role; BH_HOST=$host; BH_CONTROL=$control; BH_PUBLIC=$public
            BH_LOCAL_IP=$local_ip; BH_LOCAL_PORT=$local_port; BH_PROTO=$proto; BH_TRANSPORT=$transport; BH_TOKEN=$token
            gtm_backhaul_validate;;
        gost)
            [[ -z $key && -z $cert ]] || return 1
            GT_NAME=$name; GT_ROLE=$role; GT_HOST=$host; GT_CONTROL=$control; GT_PUBLIC=$public
            GT_LOCAL_IP=$local_ip; GT_LOCAL_PORT=$local_port; GT_PROTO=$proto; GT_TRANSPORT=$transport; GT_TOKEN=$token
            gtm_gost_validate;;
        rathole)
            RATH_NAME=$name; RATH_ROLE=$role; RATH_HOST=$host; RATH_CONTROL=$control; RATH_PUBLIC=$public
            RATH_LOCAL_IP=$local_ip; RATH_LOCAL_PORT=$local_port; RATH_PROTO=$proto; RATH_TOKEN=$token; RATH_TRANSPORT=$transport
            RATH_KEY=$key; RATH_CERT=''; RATH_TLS_KEY=''
            if [[ $transport == tls || $transport == wss ]]; then RATH_KEY=''; RATH_CERT=$cert; RATH_TLS_KEY=$key
            else [[ -z $cert ]] || return 1; fi
            # The Controller makes the Noise pair: the entrance gets the private key.
            [[ $transport != noise ]] || gtm_rathole_key "$RATH_KEY" || return 1
            gtm_rathole_validate;;
    esac
}

# A missing engine is installed by the apply step (the pinned, checksum-checked
# release, as the panel's own install does); a different installed version
# is never replaced here.
gtm_pair_engine_missing() { ! command -v "$P_ENGINE" >/dev/null 2>&1; }

# Read-only: what creating this end would need, then the pair revision.
gtm_pair_reverse_check() {
    local id="gtm-$P_ENGINE-$P_ROLE-$P_NAME" tmp missing=0
    gtm_need sha256sum || return 1
    if gtm_pair_engine_missing; then
        missing=1
        gtm_need curl && gtm_need sha256sum && [[ $(uname -m) == x86_64 || $(uname -m) == aarch64 ]] || return 1
        # The aarch64 rathole build has neither WebSocket nor TLS.
        [[ $P_ENGINE != rathole || $RATH_TRANSPORT == noise || $RATH_TRANSPORT == plain || $(uname -m) == x86_64 ]] || return 1
    fi
    tmp=$(mktemp "$GTM_RUN_DIR/pair-reverse.XXXXXX") || return 1
    case $P_ENGINE in
        backhaul)
            { ((missing)) || gtm_backhaul_binary; } && gtm_backhaul_render > "$tmp" || { rm -f "$tmp"; return 1; }
            if [[ $BH_ROLE == entrance ]]; then
                gtm_local_address "$BH_HOST" && gtm_port_available "$([[ $BH_TRANSPORT == udp ]] && echo udp || echo tcp)" "$BH_HOST" "$BH_CONTROL" &&
                    gtm_port_available "$BH_PROTO" "$BH_HOST" "$BH_PUBLIC" || { rm -f "$tmp"; return 1; }
                ! gtm_backhaul_tls || gtm_need openssl || { rm -f "$tmp"; return 1; }
            fi;;
        gost)
            { ((missing)) || gtm_gost_binary; } && gtm_gost_render > "$tmp" || { rm -f "$tmp"; return 1; }
            if [[ $GT_ROLE == entrance ]]; then
                gtm_local_address "$GT_HOST" && gtm_port_available "$(gtm_gost_control_protocol)" "$GT_HOST" "$GT_CONTROL" &&
                    gtm_port_available "$GT_PROTO" "$GT_HOST" "$GT_PUBLIC" || { rm -f "$tmp"; return 1; }
            fi;;
        rathole)
            GTM_RATHOLE_INSTALLED=$((1 - missing)) gtm_rathole_preflight && gtm_rathole_render > "$tmp" || { rm -f "$tmp"; return 1; }
            ! gtm_rathole_tls || gtm_need openssl || { rm -f "$tmp"; return 1; };;
        *) rm -f "$tmp"; return 1;;
    esac
    rm -f "$tmp"
    gtm_pair_revision "$id"
}

gtm_pair_reverse_create() {
    case $P_ENGINE in
        backhaul) gtm_backhaul_create;;
        gost) gtm_gost_create;;
        rathole) gtm_rathole_create;;
        *) return 1;;
    esac
}

gtm_pair_api() {
    # Exit 75 is reserved for refusal BEFORE any network mutation. Once create
    # begins, failures use normal failure codes and require receipt inspection.
    local operation=$1 revision='' actual id result=1
    shift
    gtm_prepare && gtm_lock || return 1
    case $operation in
        pair-check-gre|pair-apply-gre)
            if [[ $operation == pair-apply-gre ]]; then revision=${1:-}; shift; result=75; fi
            if (($#==5)); then
                actual=$(gtm_pair_gre_check "$@") || { gtm_unlock; [[ $operation != pair-apply-gre ]] || return 75; return 1; }
                if [[ $operation == pair-check-gre ]]; then printf '%s\n' "$actual"; result=0
                elif [[ $revision =~ ^[a-f0-9]{64}$ && $revision == "$actual" ]]; then
                    id="gre-tun-$((10#$1))"
                    gtm_link_create "$@" >&2 && gtm_pair_fingerprint "$id"; result=$?
                fi
            fi;;
        pair-check-frp|pair-apply-frp)
            if [[ $operation == pair-apply-frp ]]; then revision=${1:-}; shift; result=75; fi
            if (($#==0)) && gtm_pair_frp_parse; then
                actual=$(gtm_pair_frp_check) || { unset P_TOKEN; gtm_unlock; [[ $operation != pair-apply-frp ]] || return 75; return 1; }
                if [[ $operation == pair-check-frp ]]; then printf '%s\n' "$actual"; result=0
                elif [[ $revision =~ ^[a-f0-9]{64}$ && $revision == "$actual" ]]; then
                    id="gtm-frp-$P_ROLE-$P_NAME"
                    gtm_frp_create >&2 && gtm_pair_fingerprint "$id"; result=$?
                fi
                unset P_TOKEN
            fi;;
        pair-check-reverse|pair-apply-reverse)
            if [[ $operation == pair-apply-reverse ]]; then revision=${1:-}; shift; result=75; fi
            if (($#==0)) && gtm_pair_reverse_parse; then
                actual=$(gtm_pair_reverse_check) || { unset BH_TOKEN GT_TOKEN RATH_TOKEN RATH_KEY RATH_TLS_KEY; gtm_unlock; [[ $operation != pair-apply-reverse ]] || return 75; return 1; }
                if [[ $operation == pair-check-reverse ]]; then printf '%s\n' "$actual"; result=0
                elif [[ $revision =~ ^[a-f0-9]{64}$ && $revision == "$actual" ]]; then
                    id="gtm-$P_ENGINE-$P_ROLE-$P_NAME"
                    if gtm_pair_engine_missing && ! gtm_install_components "$P_ENGINE" >&2; then
                        unset BH_TOKEN GT_TOKEN RATH_TOKEN RATH_KEY RATH_TLS_KEY; gtm_unlock; return 75
                    fi
                    gtm_pair_reverse_create >&2 && gtm_pair_fingerprint "$id"; result=$?
                fi
            fi
            unset BH_TOKEN GT_TOKEN RATH_TOKEN RATH_KEY RATH_TLS_KEY;;
        pair-check-mtu) if (($#==3)); then gtm_pair_mtu_check "$@"; result=$?; fi;;
        pair-apply-mtu) result=75; if (($#==4)); then gtm_pair_mtu_apply "$@"; result=$?; fi;;
        pair-verify|pair-delete)
            if (($#==2)) && gtm_pair_service "$1" && [[ $2 =~ ^[a-f0-9]{64}$ ]]; then
                id=$1; actual=$(gtm_pair_fingerprint "$id") || { gtm_unlock; return 1; }
                if [[ $actual == "$2" ]]; then
                    if [[ $operation == pair-verify ]]; then result=0
                    elif [[ $id == gre-tun-* ]]; then
                        gtm_link_delete "${id#gre-tun-}"; result=$?
                    else gtm_reverse_delete "$id"; result=$?; fi
                fi
            fi;;
    esac
    gtm_unlock
    return "$result"
}
