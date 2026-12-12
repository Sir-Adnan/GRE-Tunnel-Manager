# Optional Backhaul reverse connections (github.com/Musixal/Backhaul, AGPL-3.0;
# the official binary runs unmodified). The entrance is Backhaul's server: it
# listens for the control link and the public port, and holds the target that
# the destination (Backhaul's client) dials. BH_* settings are validated data;
# configurations are never sourced.
#
# Measured on the Iran-Europe routes: plain TCP and TCP mux carry the most per
# CPU, WebSocket and WSS look like web traffic, and UDP is only for paths that
# pass it. UDP over a TCP link (accept_udp) works with the tcp transport only.
GTM_BACKHAUL_VERSION=0.7.2
GTM_BACKHAUL_TRANSPORTS='tcp|tcpmux|ws|wsmux|wss|wssmux|udp'

gtm_backhaul_binary() {
    local version
    command -v backhaul >/dev/null 2>&1 || return 1
    version=$(backhaul -v 2>/dev/null) || return 1
    [[ $version == "v$GTM_BACKHAUL_VERSION" || $version == "$GTM_BACKHAUL_VERSION" ]] || {
        gtm_error "This adapter is tested with Backhaul $GTM_BACKHAUL_VERSION. Existing binaries are kept."; return 1;
    }
}

gtm_backhaul_download() {
    local archive sha tmp
    gtm_need curl && gtm_need tar && gtm_need sha256sum && gtm_need install || return 1
    case $(uname -m) in
        x86_64) archive=backhaul_linux_amd64.tar.gz; sha=57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc ;;
        aarch64) archive=backhaul_linux_arm64.tar.gz; sha=9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6 ;;
        *) gtm_error 'The Backhaul installer supports x86_64 and aarch64 Linux.'; return 1 ;;
    esac
    tmp=$(gtm_download_dir backhaul) || return 1
    if ! { curl --proto '=https' --tlsv1.2 -fL --connect-timeout 15 --max-time 180 "https://github.com/Musixal/Backhaul/releases/download/v$GTM_BACKHAUL_VERSION/$archive" -o "$tmp/archive.tar.gz" &&
        printf '%s  %s\n' "$sha" "$tmp/archive.tar.gz" | sha256sum -c - &&
        tar -xzf "$tmp/archive.tar.gz" -C "$tmp" backhaul && [[ -f $tmp/backhaul && ! -L $tmp/backhaul ]] && chmod 700 "$tmp/backhaul" &&
        [[ $("$tmp/backhaul" -v) == "v$GTM_BACKHAUL_VERSION" ]] && gtm_component_publish "$tmp" backhaul; }; then
        rm -rf "$tmp"; return 1
    fi
    rm -rf "$tmp"
    gtm_backhaul_binary
}

# Transport and service protocol go together: udp carries UDP only, tcp can
# add UDP over the TCP link ("both"), the others carry TCP.
gtm_backhaul_validate() {
    [[ $BH_ROLE =~ ^(entrance|destination)$ && $BH_NAME =~ ^[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    [[ $BH_TRANSPORT =~ ^($GTM_BACKHAUL_TRANSPORTS)$ ]] || return 1
    case $BH_TRANSPORT:$BH_PROTO in udp:udp|tcp:tcp|tcp:both) ;; udp:*|*:udp|*:both) return 1;; *:tcp) ;; *) return 1;; esac
    gtm_ip "$BH_HOST" && gtm_port "$BH_CONTROL" || return 1
    [[ $BH_TOKEN =~ ^[a-zA-Z0-9_-]{24,128}$ ]] || return 1
    [[ $BH_ROLE == entrance ]] || return 0
    gtm_port "$BH_PUBLIC" && gtm_port "$BH_LOCAL_PORT" || return 1
    ((10#$BH_CONTROL != 10#$BH_PUBLIC)) || return 1
    # Backhaul 0.7.2 cannot parse an IPv6 target in its port map.
    gtm_ipv4 "$BH_LOCAL_IP" || return 1
}

gtm_backhaul_tls() { [[ $BH_ROLE == entrance && $BH_TRANSPORT == wss* ]]; }

# Tuned values from the field tests; skip_optz keeps Backhaul from changing
# host-wide sysctls, which belong to Optimization.
gtm_backhaul_render() {
    gtm_backhaul_validate || return 1
    local id="gtm-backhaul-$BH_ROLE-$BH_NAME" address
    address=$(gtm_address "$BH_HOST" "$((10#$BH_CONTROL))")
    if [[ $BH_ROLE == entrance ]]; then
        printf '[server]\nbind_addr = "%s"\ntransport = "%s"\n' "$address" "$BH_TRANSPORT"
        printf 'accept_udp = %s\n' "$([[ $BH_PROTO == both ]] && echo true || echo false)"
        printf 'token = "%s"\nkeepalive_period = 75\nnodelay = true\nheartbeat = 40\nchannel_size = 2048\nmux_con = 8\n' "$BH_TOKEN"
    else
        printf '[client]\nremote_addr = "%s"\ntransport = "%s"\n' "$address" "$BH_TRANSPORT"
        printf 'token = "%s"\nconnection_pool = 8\naggressive_pool = false\nkeepalive_period = 75\ndial_timeout = 10\nretry_interval = 3\nnodelay = true\n' "$BH_TOKEN"
    fi
    printf 'mux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 65536\n'
    printf 'sniffer = false\nweb_port = 0\nskip_optz = true\nlog_level = "warn"\n'
    [[ $BH_ROLE == entrance ]] || return 0
    if gtm_backhaul_tls; then printf 'tls_cert = "%s"\ntls_key = "%s"\n' "$GTM_CONFIG_DIR/$id.crt" "$GTM_CONFIG_DIR/$id.key"; fi
    printf 'ports = ["%s=%s"]\n' "$(gtm_address "$BH_HOST" "$((10#$BH_PUBLIC))")" "$(gtm_address "$BH_LOCAL_IP" "$((10#$BH_LOCAL_PORT))")"
}

# WSS needs a certificate on the entrance only; the client does not verify it,
# so a local self-signed pair is enough and is regenerated on recovery.
gtm_backhaul_certificate() {
    local certificate=$1 key=$2
    gtm_need openssl || return 1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj '/CN=gtm-backhaul' -keyout "$key" -out "$certificate" >/dev/null 2>&1 &&
        chmod 600 "$key" "$certificate"
}

gtm_backhaul_unit() {
    local bin=$1 config=$2
    cat <<EOF
[Unit]
Description=Traffic Manager backhaul reverse connection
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

# The shared lock is held by the caller. Existing instances are never overwritten.
gtm_backhaul_create() {
    local id="gtm-backhaul-$BH_ROLE-$BH_NAME" config unit tmp bin control=tcp public=$BH_PROTO
    config="$GTM_CONFIG_DIR/$id.toml"; unit="$GTM_SERVICE_DIR/$id.service"
    [[ ! -e $config && ! -L $config && ! -e $unit && ! -L $unit && ! -e $GTM_CONFIG_DIR/$id.crt && ! -e $GTM_CONFIG_DIR/$id.key ]] ||
        { gtm_error 'Name already exists. Choose another name or remove that instance.'; return 1; }
    gtm_backhaul_validate && gtm_backhaul_binary || return 1
    if [[ $BH_ROLE == entrance ]]; then
        [[ $BH_TRANSPORT != udp ]] || control=udp
        gtm_local_address "$BH_HOST" && gtm_port_available "$control" "$BH_HOST" "$BH_CONTROL" &&
            gtm_port_available "$public" "$BH_HOST" "$BH_PUBLIC" || return 1
    fi
    tmp=$(mktemp "$GTM_RUN_DIR/backhaul-config.XXXXXX") || return 1
    bin=$(command -v backhaul)
    if ! { { ! gtm_backhaul_tls || gtm_backhaul_certificate "$GTM_CONFIG_DIR/$id.crt" "$GTM_CONFIG_DIR/$id.key"; } &&
        gtm_backhaul_render > "$tmp" && chmod 600 "$tmp" && mv "$tmp" "$config" && gtm_backhaul_unit "$bin" "$config" > "$unit" &&
        systemctl daemon-reload && systemctl enable --now "$id"; }; then
        rm -f "$tmp"
        gtm_backhaul_cleanup "$id" || return 1
        return 1
    fi
    sleep 1
    if ! systemctl is-active --quiet "$id"; then
        journalctl -u "$id" -n 15 --no-pager
        gtm_backhaul_cleanup "$id" || return 1
        return 1
    fi
    printf 'Created %s. A running process does not prove the peer is connected.\n' "$id"
}

gtm_backhaul_cleanup() {
    local id=$1
    [[ $id =~ ^gtm-backhaul-(entrance|destination)-[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    systemctl disable --now "$id" || { gtm_error 'Could not stop service. Config and unit were kept for recovery.'; return 1; }
    rm -f "$GTM_SERVICE_DIR/$id.service" "$GTM_CONFIG_DIR/$id.toml" "$GTM_CONFIG_DIR/$id.crt" "$GTM_CONFIG_DIR/$id.key" || return 1
    systemctl daemon-reload || return 1
    gtm_units_reset_stale
}
