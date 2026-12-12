# Optional GOST v3 reverse connections (github.com/go-gost/gost, MIT). The
# entrance runs a relay service with BIND enabled; the destination dials it
# through the chosen transport and asks it to listen on the public port
# (remote port forwarding, rtcp/rudp), then sends that traffic to its target.
# GT_* settings are validated data; configurations are never sourced.
#
# Without a certificate GOST serves a generated self-signed one and the client
# does not verify it, so TLS transports need no files: the shared token (relay
# authentication) is what keeps other clients out.
GTM_GOST_VERSION=3.3.3
GTM_GOST_TRANSPORTS='tcp|tls|mtls|ws|mws|wss|mwss|grpc|h2|kcp|quic'

gtm_gost_binary() {
    local version
    command -v gost >/dev/null 2>&1 || return 1
    version=$(gost -V 2>/dev/null) || return 1
    [[ $version =~ ^gost\ v?([0-9.]+)\  && ${BASH_REMATCH[1]} == "$GTM_GOST_VERSION" ]] || {
        gtm_error "This adapter is tested with GOST $GTM_GOST_VERSION. Existing binaries are kept."; return 1;
    }
}

gtm_gost_download() {
    local archive sha tmp
    gtm_need curl && gtm_need tar && gtm_need sha256sum && gtm_need install || return 1
    case $(uname -m) in
        x86_64) archive=gost_${GTM_GOST_VERSION}_linux_amd64.tar.gz; sha=f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666 ;;
        aarch64) archive=gost_${GTM_GOST_VERSION}_linux_arm64.tar.gz; sha=4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab ;;
        *) gtm_error 'The GOST installer supports x86_64 and aarch64 Linux.'; return 1 ;;
    esac
    tmp=$(gtm_download_dir gost) || return 1
    if ! { curl --proto '=https' --tlsv1.2 -fL --connect-timeout 15 --max-time 180 "https://github.com/go-gost/gost/releases/download/v$GTM_GOST_VERSION/$archive" -o "$tmp/archive.tar.gz" &&
        printf '%s  %s\n' "$sha" "$tmp/archive.tar.gz" | sha256sum -c - &&
        tar -xzf "$tmp/archive.tar.gz" -C "$tmp" gost && [[ -f $tmp/gost && ! -L $tmp/gost ]] && chmod 700 "$tmp/gost" &&
        [[ $("$tmp/gost" -V) == "gost $GTM_GOST_VERSION "* ]] && gtm_component_publish "$tmp" gost; }; then
        rm -rf "$tmp"; return 1
    fi
    rm -rf "$tmp"
    gtm_gost_binary
}

# kcp and quic run over UDP; every other transport is a TCP stream. UDP
# services ride the relay as UDP-over-TCP on any of them.
gtm_gost_control_protocol() { [[ $GT_TRANSPORT =~ ^(kcp|quic)$ ]] && echo udp || echo tcp; }

gtm_gost_validate() {
    [[ $GT_ROLE =~ ^(entrance|destination)$ && $GT_NAME =~ ^[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    [[ $GT_TRANSPORT =~ ^($GTM_GOST_TRANSPORTS)$ && $GT_PROTO =~ ^(tcp|udp|both)$ ]] || return 1
    gtm_ip "$GT_HOST" && gtm_port "$GT_CONTROL" && gtm_port "$GT_PUBLIC" || return 1
    [[ $GT_TOKEN =~ ^[a-zA-Z0-9_-]{24,128}$ ]] || return 1
    ((10#$GT_CONTROL != 10#$GT_PUBLIC)) || return 1
    [[ $GT_ROLE == entrance ]] || { gtm_ip "$GT_LOCAL_IP" && gtm_port "$GT_LOCAL_PORT"; }
}

# The entrance's bypass list blocks relay CONNECT to anything but its own
# public address, so the token does not turn the entrance into an open proxy.
# GOST 3.3.3 does not apply it to BIND: a token holder can open other ports on
# the entrance, as with any relay that allows binding. The target is dialed by
# the destination (no chain on the handler). GOST also checks UDP clients of a
# bound port against that list, so services that carry UDP omit it and rely on
# the token alone.
gtm_gost_render() {
    gtm_gost_validate || return 1
    local control public kind
    control=$(gtm_address "$GT_HOST" "$((10#$GT_CONTROL))")
    public=$(gtm_address "$GT_HOST" "$((10#$GT_PUBLIC))")
    # GOST ignores comments; these keep the entrance's public listener readable
    # for inventory, backup and IP moves when no bypass list names it.
    [[ $GT_ROLE != entrance ]] || printf '# public: "%s"\n# protocol: %s\n' "$public" "$GT_PROTO"
    printf 'services:\n'
    if [[ $GT_ROLE == entrance ]]; then
        printf -- '- name: gtm-relay\n  addr: "%s"\n' "$control"
        [[ $GT_PROTO != tcp ]] || printf '  bypass: gtm-connect\n'
        printf '  handler:\n    type: relay\n'
        printf '    auth:\n      username: gtm\n      password: "%s"\n    metadata:\n      bind: true\n' "$GT_TOKEN"
        printf '  listener:\n    type: %s\n' "$GT_TRANSPORT"
        [[ $GT_PROTO != tcp ]] || printf 'bypasses:\n- name: gtm-connect\n  whitelist: true\n  matchers:\n  - "%s"\n' "$public"
    else
        for kind in tcp udp; do
            [[ $GT_PROTO == both || $GT_PROTO == "$kind" ]] || continue
            printf -- '- name: gtm-%s\n  addr: "%s"\n  handler:\n    type: r%s\n' "$kind" "$public" "$kind"
            printf '  listener:\n    type: r%s\n    chain: gtm\n' "$kind"
            printf '  forwarder:\n    nodes:\n    - name: target\n      addr: "%s"\n' "$(gtm_address "$GT_LOCAL_IP" "$((10#$GT_LOCAL_PORT))")"
        done
        printf 'chains:\n- name: gtm\n  hops:\n  - name: entrance\n    nodes:\n    - name: entrance\n      addr: "%s"\n' "$control"
        printf '      connector:\n        type: relay\n        auth:\n          username: gtm\n          password: "%s"\n' "$GT_TOKEN"
        printf '      dialer:\n        type: %s\n' "$GT_TRANSPORT"
    fi
    printf 'log:\n  level: warn\n  format: text\n  output: stderr\n'
}

gtm_gost_unit() {
    local bin=$1 config=$2
    cat <<EOF
[Unit]
Description=Traffic Manager gost reverse connection
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
ExecStart=$bin -C $config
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
gtm_gost_create() {
    local id="gtm-gost-$GT_ROLE-$GT_NAME" config unit tmp bin
    config="$GTM_CONFIG_DIR/$id.yaml"; unit="$GTM_SERVICE_DIR/$id.service"
    [[ ! -e $config && ! -L $config && ! -e $unit && ! -L $unit ]] ||
        { gtm_error 'Name already exists. Choose another name or remove that instance.'; return 1; }
    gtm_gost_validate && gtm_gost_binary || return 1
    if [[ $GT_ROLE == entrance ]]; then
        gtm_local_address "$GT_HOST" && gtm_port_available "$(gtm_gost_control_protocol)" "$GT_HOST" "$GT_CONTROL" &&
            gtm_port_available "$GT_PROTO" "$GT_HOST" "$GT_PUBLIC" || return 1
    fi
    tmp=$(mktemp "$GTM_RUN_DIR/gost-config.XXXXXX") || return 1
    bin=$(command -v gost)
    if ! { gtm_gost_render > "$tmp" && chmod 600 "$tmp" && mv "$tmp" "$config" && gtm_gost_unit "$bin" "$config" > "$unit" &&
        systemctl daemon-reload && systemctl enable --now "$id"; }; then
        rm -f "$tmp"
        gtm_gost_cleanup "$id" || return 1
        return 1
    fi
    sleep 1
    if ! systemctl is-active --quiet "$id"; then
        journalctl -u "$id" -n 15 --no-pager
        gtm_gost_cleanup "$id" || return 1
        return 1
    fi
    printf 'Created %s. A running process does not prove the peer is connected.\n' "$id"
}

gtm_gost_cleanup() {
    local id=$1
    [[ $id =~ ^gtm-gost-(entrance|destination)-[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    systemctl disable --now "$id" || { gtm_error 'Could not stop service. Config and unit were kept for recovery.'; return 1; }
    rm -f "$GTM_SERVICE_DIR/$id.service" "$GTM_CONFIG_DIR/$id.yaml" || return 1
    systemctl daemon-reload || return 1
    gtm_units_reset_stale
}

# Address lines a GOST config holds for this tool. The entrance's own relay
# and public addresses are local; a destination's service and chain addresses
# point at the entrance (remote). The destination's target is not rewritten.
# SECTION is the top-level key the line is under.
gtm_gost_line() {
    local role=$1 section=$2 line=$3 pattern='^(# public: |  addr: |  - |      addr: )"(\[([0-9a-fA-F:]+)\]|([0-9.]+)):([0-9]+)"$'
    [[ $line =~ $pattern ]] || return 1
    GTM_GOST_PREFIX=${BASH_REMATCH[1]}; GTM_GOST_HOST=${BASH_REMATCH[3]:-${BASH_REMATCH[4]}}; GTM_GOST_PORT=${BASH_REMATCH[5]}
    case "$role:$section:$GTM_GOST_PREFIX" in
        "entrance::# public: "|"entrance:services:  addr: "|"entrance:bypasses:  - ") GTM_GOST_USE=local;;
        "destination:services:  addr: "|"destination:chains:      addr: ") GTM_GOST_USE=remote;;
        *) return 1;;
    esac
}

gtm_gost_uses() {
    local file=$1 role line section=''
    role=${file##*/gtm-gost-}; role=${role%%-*}
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line =~ ^([a-z]+):$ ]]; then section=${BASH_REMATCH[1]}; continue; fi
        gtm_gost_line "$role" "$section" "$line" && gtm_ip "$GTM_GOST_HOST" || continue
        [[ $GTM_GOST_HOST != 127.0.0.1 && $GTM_GOST_HOST != ::1 ]] && ! gtm_wildcard "$GTM_GOST_HOST" || continue
        printf '%s %s\n' "$GTM_GOST_USE" "$GTM_GOST_HOST"
    done < "$file"
}
