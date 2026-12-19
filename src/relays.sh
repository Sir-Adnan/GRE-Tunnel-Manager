# Optional, explicitly selected services. The manager itself is not resident.
gtm_install_component() {
    local component=$1 mode=${2:-install} arch archive url sha tmp member candidate_version
    [[ $mode == install || $mode == update ]] || return 1
    if [[ $mode == install ]]; then case $component in
        iptables|nftables) gtm_install_components "$component"; return $? ;;
        haproxy) command -v haproxy >/dev/null 2>&1 && command -v socat >/dev/null 2>&1 && return 0 ;;
        realm)
            if command -v realm >/dev/null 2>&1; then
                local installed_version
                installed_version=$(realm --version 2>/dev/null) || { gtm_error 'The installed realm command is not a supported network relay. No binary was replaced.'; return 1; }
                [[ $installed_version =~ ^[Rr]ealm[[:space:]]+2\. ]] || { gtm_error 'Expected Realm relay 2.x; check the existing realm command before continuing.'; return 1; }
                return 0
            fi ;;
        frp) command -v frpc >/dev/null 2>&1 && command -v frps >/dev/null 2>&1 && return 0 ;;
        rathole) if command -v rathole >/dev/null 2>&1; then gtm_rathole_binary; return $?; fi ;;
        backhaul) if command -v backhaul >/dev/null 2>&1; then gtm_backhaul_binary; return $?; fi ;;
        gost) if command -v gost >/dev/null 2>&1; then gtm_gost_binary; return $?; fi ;;
        *) return 1 ;;
    esac; fi
    gtm_root || return 1
    printf '\nInstall optional component: %s\n' "$component"
    gtm_confirm || return 1
    if [[ $component == rathole ]]; then gtm_rathole_download; return $?; fi
    if [[ $component == backhaul ]]; then gtm_backhaul_download; return $?; fi
    if [[ $component == gost ]]; then gtm_gost_download; return $?; fi
    case $component in
        iptables|nftables|haproxy)
            gtm_need apt-get || return 1
            local -a packages=("$component")
            [[ $component != haproxy ]] || packages+=(socat)
            gtm_install_packages "${packages[@]}" || return 1
            # HAProxy uses per-connection units, not the distribution's default unit.
            return 0 ;;
    esac
    gtm_need curl && gtm_need tar && gtm_need sha256sum && gtm_need install || return 1
    arch=$(uname -m)
    case $component:$arch in
        realm:x86_64) archive=realm-x86_64-unknown-linux-musl.tar.gz; sha=b1cc335547bea8bb2a88178bef12ec7f2363e36200e7ea1d4e1e67627929bf65 ;;
        realm:aarch64) archive=realm-aarch64-unknown-linux-musl.tar.gz; sha=f4c0318dd86854da483dcb7645b4f39cae2cc3f91c688fef969d53220b949488 ;;
        frp:x86_64) archive=frp_0.72.1_linux_amd64.tar.gz; sha=2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394 ;;
        frp:aarch64) archive=frp_0.72.1_linux_arm64.tar.gz; sha=3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d ;;
        *) gtm_error "Unsupported binary architecture: $arch"; return 1 ;;
    esac
    if [[ $component == realm ]]; then url="https://github.com/zhboner/realm/releases/download/v2.9.6/$archive"
    else url="https://github.com/fatedier/frp/releases/download/v0.72.1/$archive"; fi
    tmp=$(gtm_download_dir "$component") || return 1
    if ! curl --proto '=https' --tlsv1.2 -fL --connect-timeout 15 --max-time 180 "$url" -o "$tmp/archive.tar.gz"; then rm -rf "$tmp"; return 1; fi
    if ! printf '%s  %s\n' "$sha" "$tmp/archive.tar.gz" | sha256sum -c -; then rm -rf "$tmp"; return 1; fi
    tar -xzf "$tmp/archive.tar.gz" -C "$tmp" || { rm -rf "$tmp"; return 1; }
    if [[ $component == realm ]]; then
        candidate_version=$("$tmp/realm" --version) && [[ $candidate_version =~ ^[Rr]ealm[[:space:]]+2\.9\.6([[:space:]]|$) ]] && gtm_component_publish "$tmp" realm || { rm -rf "$tmp"; return 1; }
    else
        member=${archive%.tar.gz}
        [[ $("$tmp/$member/frpc" --version) == 0.72.1 && $("$tmp/$member/frps" --version) == 0.72.1 ]] && gtm_component_publish "$tmp/$member" frpc frps || { rm -rf "$tmp"; return 1; }
    fi
    rm -rf "$tmp"
}

# Installs several components with one package-list refresh: the packaged
# engines in a single apt-get run, then the downloaded binaries.
gtm_install_components() {
    local component tracking=0
    local -a packages=() rest=()
    for component in "$@"; do
        case $component in
            iptables) tracking=1; command -v iptables >/dev/null 2>&1 || packages+=(iptables) ;;
            nftables) tracking=1; command -v nft >/dev/null 2>&1 || packages+=(nftables) ;;
            conntrack) tracking=1 ;;
            haproxy) command -v haproxy >/dev/null 2>&1 && command -v socat >/dev/null 2>&1 || packages+=(haproxy socat) ;;
            rathole) command -v unzip >/dev/null 2>&1 || packages+=(unzip); rest+=(rathole) ;;
            *) rest+=("$component") ;;
        esac
    done
    if ((tracking)) && ! command -v conntrack >/dev/null 2>&1; then packages+=(conntrack); fi
    if ((${#packages[@]})); then
        gtm_root && gtm_need apt-get || return 1
        printf '\nInstall optional components: %s\n' "${packages[*]}"
        gtm_install_packages "${packages[@]}" || return 1
    fi
    for component in ${rest[@]+"${rest[@]}"}; do gtm_install_component "$component" || return 1; done
}

# Do not start distribution services just because optional binaries are installed.
# An existing local policy is respected. This temporary policy is removed on exit.
gtm_install_packages() (
    local owned=0 policy=/usr/sbin/policy-rc.d package had_haproxy=0
    command -v haproxy >/dev/null 2>&1 && had_haproxy=1
    if [[ ! -e $policy && ! -L $policy ]]; then
        if (set -o noclobber; printf '#!/bin/sh\n# GTM temporary install policy\nexit 101\n' > "$policy") 2>/dev/null; then
            owned=1; chmod 755 "$policy" || exit 1
        fi
    fi
    trap 'if ((owned)); then rm -f "$policy"; fi' EXIT
    # No question may wait on a terminal no one watches (debconf, or the
    # service list of needrestart on Ubuntu).
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
    if [[ ${GTM_PACKAGE_REFRESH:-1} != 0 ]]; then apt-get update || exit 1; fi
    apt-get install -y --no-install-recommends "$@" || exit 1
    if ((had_haproxy==0)); then
        for package in "$@"; do
            [[ $package != haproxy ]] || systemctl disable --now haproxy.service || exit 1
        done
    fi
)

gtm_realm_render() {
    local target remote index=0 weights='' algorithm=roundrobin
    local -a targets
    IFS=, read -r -a targets <<< "$R_TARGETS"
    [[ $R_STRATEGY == source ]] && algorithm=iphash
    printf '[log]\nlevel = "%s"\noutput = "stdout"\n\n[network]\nno_tcp = %s\nuse_udp = %s\n' "$M_LOG" "$([[ $R_PROTO == udp ]] && echo true || echo false)" "$([[ $R_PROTO == tcp ]] && echo false || echo true)"
    printf 'tcp_timeout = %d\nudp_timeout = %d\ntcp_keepalive = %d\n' "$((10#$M_TCP_TIMEOUT))" "$((10#$M_UDP_TIMEOUT))" "$((10#$M_KEEPALIVE))"
    if [[ $R_VERSION == 3 ]]; then
        printf 'tcp_keepalive_probe = %d\nsend_proxy = %s\nsend_proxy_version = %d\naccept_proxy = %s\naccept_proxy_timeout = %d\n' "$((10#$M_PROBES))" "$M_SEND_PROXY" "$M_PROXY_VERSION" "$M_ACCEPT_PROXY" "$((10#$M_ACCEPT_TIMEOUT))"
    fi
    [[ $M_SEND_MPTCP != true ]] || printf 'send_mptcp = true\n'
    [[ $M_ACCEPT_MPTCP != true ]] || printf 'accept_mptcp = true\n'
    [[ $M_IPV6_ONLY != true ]] || printf 'ipv6_only = true\n'
    printf '\n[[endpoints]]\nlisten = "%s"\n' "$(gtm_address "$R_BIND" "$((10#$R_PORT))")"
    [[ $M_LISTEN_TRANSPORT != ws ]] || printf 'listen_transport = "ws;host=%s;path=%s"\n' "$M_WS_HOST" "$M_WS_PATH"
    [[ $M_REMOTE_TRANSPORT != ws ]] || printf 'remote_transport = "ws;host=%s;path=%s"\n' "$M_WS_HOST" "$M_WS_PATH"
    for target in "${targets[@]}"; do
        gtm_target "$target" || return 1; remote=$(gtm_address "$EP_IP" "$EP_PORT")
        if (( index == 0 )); then printf 'remote = "%s"\n' "$remote"
        else (( index == 1 )) && printf 'extra_remotes = ['; (( index > 1 )) && printf ', '; printf '"%s"' "$remote"; fi
        weights+="${weights:+, }$EP_WEIGHT"; ((index+=1))
    done
    if (( index > 1 )); then printf ']\nbalance = "%s: %s"\n' "$algorithm" "$weights"; fi
}

gtm_relay_unit() {
    local bin=$1 config=$2 id=$3
    cat <<EOF
[Unit]
Description=Traffic Manager $id
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
ExecStart=$bin -c $config
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
RestrictSUIDSGID=yes
[Install]
WantedBy=multi-user.target
EOF
}

# Realm has no readiness protocol. Wait for its TCP listener, and fail fast if
# the service exits or enters an auto-restart loop. UDP-only endpoints and hosts
# without ss keep the previous one-second settle check.
gtm_realm_wait() {
    local id=$1 protocol=$2 port=$3 tries=50
    if [[ $protocol == udp ]] || ! command -v ss >/dev/null 2>&1; then
        sleep 1; systemctl is-active --quiet "gtm-$id"; return
    fi
    while ((tries-- > 0)); do
        systemctl is-active --quiet "gtm-$id" || return 1
        [[ -z $(ss -H -n -l -t "( sport = :$((10#$port)) )" 2>/dev/null) ]] || return 0
        sleep 0.1
    done
    return 1
}

# FRP WSS entrance gateway: HAProxy master-worker tied to its FRP entrance unit.
# Shared by terminal setup, the API and recovery so the unit text stays identical.
gtm_wss_gateway_unit() {
    local bin=$1 config=$2 name=$3 id=$4
    gtm_relay_unit "$bin" "$config" "$name" | sed "s|^ExecStart=.*|ExecStart=$bin -Ws -f $config|; /After=network-online.target/a PartOf=$id.service\nAfter=$id.service"
}

gtm_relays_apply() {
    local line config unit bin old file changed=0 result=0 unit_tmp previous action item id engine protocol port
    local -A wanted=()
    local -a pending=()
    mkdir -p "$GTM_CONFIG_DIR/generated" || return 1
    # Pass 1 renders/checks every relay and publishes only changed files, so
    # systemd is reloaded once for the whole batch instead of once per relay.
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ENABLED == 1 && ( $R_ENGINE == realm || $R_ENGINE == haproxy ) ]] || continue
        gtm_need "$R_ENGINE" || return 1
        wanted[$R_ID]=1
        # A domain that has not resolved yet keeps the relay's current files.
        gtm_resolve_targets || continue
        config="$GTM_CONFIG_DIR/generated/$R_ID.conf"; unit="$GTM_SERVICE_DIR/gtm-$R_ID.service"
        file=$(mktemp "$GTM_RUN_DIR/relay.XXXXXX") || return 1
        if [[ $R_ENGINE == haproxy ]]; then
            gtm_haproxy_render > "$file" && haproxy -c -f "$file" || { rm -f "$file"; return 1; }
        else gtm_realm_render > "$file" || { rm -f "$file"; return 1; }; fi
        bin=$(command -v "$R_ENGINE")
        unit_tmp=$(mktemp "$GTM_RUN_DIR/unit.XXXXXX") || { rm -f "$file"; return 1; }
        if [[ $R_ENGINE == haproxy ]]; then
            gtm_haproxy_unit "$bin" "$config" "$R_ID" > "$unit_tmp" || { rm -f "$file" "$unit_tmp"; return 1; }
        else gtm_relay_unit "$bin" "$config" "$R_ID" > "$unit_tmp" || { rm -f "$file" "$unit_tmp"; return 1; }; fi
        action=restart; previous=''
        if cmp -s "$unit_tmp" "$unit" && systemctl is-active --quiet "gtm-$R_ID"; then
            if cmp -s "$file" "$config"; then rm -f "$file" "$unit_tmp"; continue; fi
            if [[ $R_ENGINE == haproxy ]]; then previous=$(gtm_haproxy_pid "$R_ID" 2>/dev/null) || previous=''; [[ -z $previous ]] || action=reload; fi
        fi
        chmod 600 "$file" "$unit_tmp" && mv "$file" "$config" && mv "$unit_tmp" "$unit" || { rm -f "$file" "$unit_tmp"; return 1; }
        pending+=("$R_ID/$R_ENGINE/$action/${previous:--}/$R_PROTO/$R_PORT")
    done
    # Pass 2 starts or reloads changed relays after a single daemon reload.
    if ((${#pending[@]})); then systemctl daemon-reload || return 1; fi
    for item in "${pending[@]}"; do
        IFS=/ read -r id engine action previous protocol port <<< "$item"
        [[ $previous != - ]] || previous=''
        systemctl enable "gtm-$id" && systemctl "$action" "gtm-$id" || return 1
        if [[ $engine == haproxy ]]; then gtm_haproxy_wait "$id" "$previous" || { journalctl -u "gtm-$id" -n 15 --no-pager; return 1; }
        else gtm_realm_wait "$id" "$protocol" "$port" || { journalctl -u "gtm-$id" -n 15 --no-pager; return 1; }; fi
        systemctl is-active --quiet "gtm-$id" || { journalctl -u "gtm-$id" -n 15 --no-pager; return 1; }
    done
    # Stop only names from our closed ID namespace. FRP has a separate namespace.
    for old in "$GTM_SERVICE_DIR"/gtm-F??????.service; do
        [[ -f $old ]] || continue
        old=${old##*/}; old=${old#gtm-}; old=${old%.service}
        gtm_id "$old" || continue
        [[ ${wanted[$old]+set} ]] && continue
        systemctl disable --now "gtm-$old" || return 1
        rm -f "$GTM_SERVICE_DIR/gtm-$old.service" "$GTM_CONFIG_DIR/generated/$old.conf" || return 1
        rm -f "$GTM_RUN_DIR/haproxy/$old.sock" || return 1
        changed=1
    done
    if ((changed)); then systemctl daemon-reload || return 1; gtm_units_reset_stale; fi
    return "$result"
}
