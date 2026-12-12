# Optional reverse connections. The default transport is authenticated Noise NK.
# "plain" is unencrypted TCP for payloads that are already encrypted end to end;
# it needs no key and costs about half the CPU of Noise. "websocket" is plain
# WebSocket (no TLS, no key) for paths that only pass HTTP-looking traffic; the
# official x86_64 build has it, the aarch64 build ("embedded") does not.
# "tls" and "wss" (WebSocket over TLS) are x86_64 only as well and verify the
# entrance certificate: the panel's hub makes one per tunnel and sends it to
# both servers as base64 DER (RATH_CERT), with the key for the entrance
# (RATH_TLS_KEY). The certificate names the tunnel, not an address, so moving
# an IP keeps it valid. RATH_* settings are validated data; configurations are
# never sourced.
gtm_rathole_key() { [[ $1 =~ ^[a-zA-Z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }
gtm_rathole_der() { ((${#1} >= 40 && ${#1} <= 3000)) && [[ $1 =~ ^[A-Za-z0-9+/]+={0,2}$ ]]; }
gtm_rathole_tls() { [[ $RATH_TRANSPORT == tls || $RATH_TRANSPORT == wss ]]; }
# The name the certificate is issued for (control.RatholeHostname).
gtm_rathole_hostname() { local host=${RATH_NAME,,}; printf '%s\n' "${host//_/-}"; }

gtm_rathole_binary() {
    local version
    command -v rathole >/dev/null 2>&1 || return 1
    version=$(rathole --version 2>/dev/null) || return 1
    # Official 0.5.0 archives print a multiline build report, whereas local
    # builds can use clap's short version line.
    if [[ $version == rathole* && $(awk '$1 == "Build" && $2 == "Version:" {print $3; exit}' <<< "$version") == 0.5.0 ]]; then return 0; fi
    [[ $version == 'rathole 0.5.0' || $version == 'rathole v0.5.0' ]] || {
        gtm_error 'This adapter is tested with rathole 0.5.0. Existing binaries are kept.'; return 1;
    }
}

# Reports whether the installed build was compiled with a cargo feature.
gtm_rathole_feature() {
    local features
    features=$(rathole --version 2>/dev/null | awk -F': *' '$1 == "cargo Features" {print $2; exit}')
    [[ ,$features, == *",$1,"* ]]
}

gtm_rathole_download() {
    local archive sha tmp
    gtm_need curl && gtm_need sha256sum && gtm_need install || return 1
    # unzip is small and often missing on minimal images; apt provides it.
    command -v unzip >/dev/null 2>&1 || { gtm_need apt-get && gtm_install_packages unzip; } || return 1
    case $(uname -m) in
        x86_64) archive=rathole-x86_64-unknown-linux-gnu.zip; sha=3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e ;;
        aarch64) archive=rathole-aarch64-unknown-linux-musl.zip; sha=fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564 ;;
        *) gtm_error 'The rathole installer supports x86_64 and aarch64 Linux.'; return 1 ;;
    esac
    tmp=$(gtm_download_dir rathole) || return 1
    if ! { curl --proto '=https' --tlsv1.2 -fL --connect-timeout 15 --max-time 180 "https://github.com/rathole-org/rathole/releases/download/v0.5.0/$archive" -o "$tmp/archive.zip" &&
        printf '%s  %s\n' "$sha" "$tmp/archive.zip" | sha256sum -c - &&
        unzip -p "$tmp/archive.zip" rathole > "$tmp/rathole" && chmod 700 "$tmp/rathole" &&
        "$tmp/rathole" --version >/dev/null && gtm_component_publish "$tmp" rathole; }; then
        rm -rf "$tmp"; return 1
    fi
    rm -rf "$tmp"
    gtm_rathole_binary
}

gtm_rathole_validate() {
    [[ $RATH_ROLE =~ ^(entrance|destination)$ && $RATH_NAME =~ ^[a-zA-Z0-9_-]{1,32}$ && $RATH_PROTO =~ ^(tcp|udp|both)$ ]] || return 1
    # Older callers send "tcp" or "-" for the Noise preset.
    case ${RATH_TRANSPORT:-noise} in noise|tcp|-) RATH_TRANSPORT=noise;; plain|websocket|tls|wss) ;; *) return 1;; esac
    gtm_ip "$RATH_HOST" && gtm_ip "$RATH_LOCAL_IP" && gtm_port "$RATH_CONTROL" && gtm_port "$RATH_PUBLIC" && gtm_port "$RATH_LOCAL_PORT" || return 1
    ((10#$RATH_CONTROL != 10#$RATH_PUBLIC)) || return 1
    [[ $RATH_TOKEN =~ ^[a-zA-Z0-9_-]{24,128}$ ]] || return 1
    [[ $RATH_TRANSPORT != noise ]] || gtm_rathole_key "$RATH_KEY" || return 1
    if gtm_rathole_tls; then
        gtm_rathole_der "${RATH_CERT:-}" || return 1
        if [[ $RATH_ROLE == entrance ]]; then gtm_rathole_der "${RATH_TLS_KEY:-}" || return 1
        else [[ -z ${RATH_TLS_KEY:-} ]] || return 1; fi
    fi
    if [[ $RATH_ROLE == destination ]]; then
        # Reject client loops back into the remote control or public listener.
        if [[ $(gtm_ip_key "$RATH_HOST") == "$(gtm_ip_key "$RATH_LOCAL_IP")" ]]; then
            ((10#$RATH_LOCAL_PORT != 10#$RATH_CONTROL && 10#$RATH_LOCAL_PORT != 10#$RATH_PUBLIC)) || return 1
        fi
    fi
}

gtm_rathole_render() {
    gtm_rathole_validate || return 1
    local role=client proto
    local -a protocols=("$RATH_PROTO")
    [[ $RATH_PROTO != both ]] || protocols=(tcp udp)
    [[ $RATH_ROLE != entrance ]] || role=server
    printf '[%s]\n' "$role"
    if [[ $role == server ]]; then printf 'bind_addr = "%s"\n' "$(gtm_address "$RATH_HOST" "$((10#$RATH_CONTROL))")"
    else printf 'remote_addr = "%s"\nretry_interval = 3\n' "$(gtm_address "$RATH_HOST" "$((10#$RATH_CONTROL))")"; fi
    local type=$RATH_TRANSPORT id="gtm-rathole-$RATH_ROLE-$RATH_NAME"
    case $type in plain) type=tcp;; wss) type=websocket;; esac
    printf '\n[%s.transport]\ntype = "%s"\n\n[%s.transport.tcp]\nnodelay = true\nkeepalive_secs = 20\nkeepalive_interval = 8\n' "$role" "$type" "$role"
    [[ $type != websocket ]] || printf '\n[%s.transport.websocket]\ntls = %s\n' "$role" "$([[ $RATH_TRANSPORT == wss ]] && echo true || echo false)"
    if gtm_rathole_tls; then
        printf '\n[%s.transport.tls]\n' "$role"
        # The PKCS #12 password is the shared token: both live in this mode-600 file.
        if [[ $role == server ]]; then printf 'pkcs12 = "%s"\npkcs12_password = "%s"\n' "$GTM_CONFIG_DIR/$id.p12" "$RATH_TOKEN"
        else printf 'trusted_root = "%s"\nhostname = "%s"\n' "$GTM_CONFIG_DIR/$id.crt" "$(gtm_rathole_hostname)"; fi
    fi
    if [[ $type == noise ]]; then
        printf '\n[%s.transport.noise]\npattern = "Noise_NK_25519_ChaChaPoly_BLAKE2s"\n' "$role"
        if [[ $role == server ]]; then printf 'local_private_key = "%s"\n' "$RATH_KEY"
        else printf 'remote_public_key = "%s"\n' "$RATH_KEY"; fi
    fi
    for proto in "${protocols[@]}"; do
        printf '\n[%s.services."%s_%s"]\ntype = "%s"\ntoken = "%s"\n' "$role" "$RATH_NAME" "$proto" "$proto" "$RATH_TOKEN"
        if [[ $role == server ]]; then printf 'bind_addr = "%s"\n' "$(gtm_address "$RATH_HOST" "$((10#$RATH_PUBLIC))")"
        else printf 'local_addr = "%s"\n' "$(gtm_address "$RATH_LOCAL_IP" "$((10#$RATH_LOCAL_PORT))")"; fi
    done
}

gtm_rathole_unit() {
    local bin=$1 config=$2
    cat <<EOF
[Unit]
Description=Traffic Manager rathole reverse connection
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
ExecStart=$bin $config
Environment=RUST_LOG=warn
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

# Files a rathole instance owns besides its unit and configuration.
gtm_rathole_extras() { GTM_RATHOLE_EXTRAS=("$GTM_CONFIG_DIR/$1.crt" "$GTM_CONFIG_DIR/$1.key" "$GTM_CONFIG_DIR/$1.p12"); }

# Writes the TLS files of instance ID into DIR: the certificate (PEM) on both
# ends, and the key and PKCS #12 identity on the entrance, all mode 600.
gtm_rathole_tls_files() (
    local dir=$1 id=$2
    umask 077
    gtm_need openssl && gtm_need base64 || exit 1
    base64 -d <<< "$RATH_CERT" | openssl x509 -inform DER -out "$dir/$id.crt" 2>/dev/null || exit 1
    [[ $RATH_ROLE == entrance ]] || exit 0
    base64 -d <<< "$RATH_TLS_KEY" | openssl pkey -inform DER -out "$dir/$id.key" 2>/dev/null || exit 1
    # PBES2 (AES-256, SHA-256) reads in OpenSSL 1.1.1 and 3 alike.
    GTM_P12_PASS=$RATH_TOKEN openssl pkcs12 -export -inkey "$dir/$id.key" -in "$dir/$id.crt" -out "$dir/$id.p12" \
        -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg sha256 -passout env:GTM_P12_PASS 2>/dev/null
)

# Checks that the installed build carries the transport (both features are
# missing from the aarch64 build).
gtm_rathole_transport_supported() {
    local feature
    local -a features=()
    [[ $RATH_TRANSPORT != websocket && $RATH_TRANSPORT != wss ]] || features+=(websocket)
    ! gtm_rathole_tls || features+=(tls)
    for feature in "${features[@]}"; do
        gtm_rathole_feature "$feature" || {
            gtm_error 'This server'"'"'s rathole build has no '"$([[ $feature == tls ]] && echo TLS || echo WebSocket)"' (the aarch64 build has Noise and plain TCP only). Use Noise or plain TCP, or Backhaul or GOST.'; return 1;
        }
    done
}

# Read-only checks a create would make; paired setup runs them before changing anything.
gtm_rathole_preflight() {
    local id="gtm-rathole-$RATH_ROLE-$RATH_NAME" file
    gtm_rathole_extras "$id"
    for file in "$GTM_CONFIG_DIR/$id.toml" "$GTM_SERVICE_DIR/$id.service" "${GTM_RATHOLE_EXTRAS[@]}"; do
        [[ ! -e $file && ! -L $file ]] || { gtm_error 'Name already exists. Choose another name or remove that instance.'; return 1; }
    done
    gtm_rathole_validate || return 1
    # Paired setup checks before installing a missing build (GTM_RATHOLE_INSTALLED=0).
    if [[ ${GTM_RATHOLE_INSTALLED:-1} == 1 ]]; then gtm_rathole_binary && gtm_rathole_transport_supported || return 1; fi
    if [[ $RATH_ROLE == entrance ]]; then
        gtm_local_address "$RATH_HOST" && gtm_port_available tcp "$RATH_HOST" "$RATH_CONTROL" &&
            gtm_port_available "$RATH_PROTO" "$RATH_HOST" "$RATH_PUBLIC" || return 1
    fi
}

# The shared lock is held by the caller. Existing instances are never overwritten.
gtm_rathole_create() {
    local id="gtm-rathole-$RATH_ROLE-$RATH_NAME" config unit tmp bin
    config="$GTM_CONFIG_DIR/$id.toml"; unit="$GTM_SERVICE_DIR/$id.service"
    gtm_rathole_preflight || return 1
    tmp=$(mktemp "$GTM_RUN_DIR/rathole-config.XXXXXX") || return 1
    bin=$(command -v rathole)
    if ! { { ! gtm_rathole_tls || gtm_rathole_tls_files "$GTM_CONFIG_DIR" "$id"; } &&
        gtm_rathole_render > "$tmp" && chmod 600 "$tmp" && mv "$tmp" "$config" && gtm_rathole_unit "$bin" "$config" > "$unit" &&
        systemctl daemon-reload && systemctl enable --now "$id"; }; then
        rm -f "$tmp"
        gtm_rathole_cleanup "$id" || return 1
        return 1
    fi
    sleep 1
    if ! systemctl is-active --quiet "$id"; then
        journalctl -u "$id" -n 15 --no-pager
        gtm_rathole_cleanup "$id" || return 1
        return 1
    fi
    printf 'Created %s. A running process does not prove the peer is connected.\n' "$id"
}

gtm_rathole_cleanup() {
    local id=$1
    [[ $id =~ ^gtm-rathole-(entrance|destination)-[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    systemctl disable --now "$id" || { gtm_error 'Could not stop service. Config and unit were kept for recovery.'; return 1; }
    gtm_rathole_extras "$id"
    rm -f "$GTM_SERVICE_DIR/$id.service" "$GTM_CONFIG_DIR/$id.toml" "${GTM_RATHOLE_EXTRAS[@]}" || return 1
    systemctl daemon-reload || return 1
    gtm_units_reset_stale
}
