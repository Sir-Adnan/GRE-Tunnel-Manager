# FRP transport is separate from the service's TCP/UDP protocol.
# TCPMUX here means FRP stream multiplexing (tcpMux), NOT HTTP CONNECT tcpmux proxies.
gtm_frp_validate() {
    P_WIRE=auto; P_METRICS=0
    if [[ ${P_OPTIONS:--} != - ]]; then
        [[ $P_OPTIONS =~ ^(auto|v1|v2):(0|[1-9][0-9]{0,4})$ ]] || return 1
        P_WIRE=${BASH_REMATCH[1]}; P_METRICS=${BASH_REMATCH[2]}
        [[ $P_WIRE == auto || $P_ROLE == destination ]] || return 1
        if ((P_METRICS)); then
            ((P_METRICS>=1024 && P_METRICS<=65535)) || return 1
            [[ $P_METRICS != "$P_CONTROL" && $P_METRICS != "$P_PUBLIC" && $P_METRICS != "$P_LOCAL_PORT" && $P_METRICS != "${P_INTERNAL:-0}" ]] || return 1
        fi
    fi
    [[ $P_ROLE == entrance || $P_ROLE == destination ]] && gtm_name "$P_NAME" && gtm_ip "$P_HOST" && gtm_ip "$P_LOCAL_IP" || return 1
    gtm_port "$P_CONTROL" && gtm_port "$P_PUBLIC" && gtm_port "$P_LOCAL_PORT" || return 1
    (( 10#$P_CONTROL != 10#$P_PUBLIC )) || return 1
    [[ $P_TRANSPORT =~ ^(tcp|websocket|wss|quic|kcp)$ && $P_PROTO =~ ^(tcp|udp|both)$ && $P_MUX =~ ^(true|false)$ ]] || return 1
    [[ $P_TOKEN =~ ^[a-zA-Z0-9_-]{24,128}$ && $P_GROUP =~ ^[a-zA-Z0-9_-]{1,32}$ ]] || return 1
    if [[ $P_TRANSPORT == wss ]]; then
        if [[ $P_ROLE == entrance ]]; then
            gtm_port "${P_INTERNAL:-7001}" && [[ ${P_GATEWAY_CERT:-} =~ ^/[a-zA-Z0-9_./-]+$ ]] || return 1
            (( 10#${P_INTERNAL:-7001} != 10#$P_PUBLIC && 10#${P_INTERNAL:-7001} != 10#$P_CONTROL )) || return 1
        else [[ ${P_TLS_CA:-} =~ ^/[a-zA-Z0-9_./-]+$ ]] || return 1; fi
    fi
}

gtm_frp_render() {
    gtm_frp_validate || return 1
    printf 'log.to = "console"\n'
    [[ $P_WIRE == auto ]] || printf 'transport.wireProtocol = "%s"\n' "$P_WIRE"
    ((P_METRICS==0)) || printf 'metricsServer.addr = "127.0.0.1"\nmetricsServer.port = %d\nmetricsServer.pprofEnable = false\n' "$P_METRICS"
    if [[ $P_ROLE == entrance ]]; then
        if [[ $P_TRANSPORT == wss ]]; then printf 'bindAddr = "127.0.0.1"\nbindPort = %d\n' "$((10#${P_INTERNAL:-7001}))"
        else printf 'bindAddr = "%s"\nbindPort = %d\n' "$P_HOST" "$((10#$P_CONTROL))"; fi
        [[ $P_TRANSPORT != quic ]] || printf 'quicBindPort = %d\n' "$((10#$P_CONTROL))"
        [[ $P_TRANSPORT != kcp ]] || printf 'kcpBindPort = %d\n' "$((10#$P_CONTROL))"
        printf 'proxyBindAddr = "%s"\nallowPorts = [{ single = %d }]\n' "$P_HOST" "$((10#$P_PUBLIC))"
        printf 'auth.method = "token"\nauth.token = "%s"\ntransport.tls.force = %s\ntransport.tcpMux = %s\n' "$P_TOKEN" "$([[ $P_TRANSPORT == wss ]] && echo false || echo true)" "$P_MUX"
    else
        printf 'serverAddr = "%s"\nserverPort = %d\nauth.method = "token"\nauth.token = "%s"\n' "$P_HOST" "$((10#$P_CONTROL))" "$P_TOKEN"
        printf 'transport.protocol = "%s"\ntransport.tcpMux = %s\ntransport.tls.enable = true\n' "$P_TRANSPORT" "$P_MUX"
        [[ $P_TRANSPORT != wss ]] || printf 'transport.tls.trustedCaFile = "%s"\n' "$P_TLS_CA"
        # TCP + UDP is two proxies on one public port; the TCP one keeps the
        # plain name and the destination group, the UDP one is NAME-udp.
        local proto name
        for proto in tcp udp; do
            [[ $P_PROTO == both || $P_PROTO == "$proto" ]] || continue
            name=$P_NAME; [[ $P_PROTO != both || $proto != udp ]] || name=$P_NAME-udp
            printf '\n[[proxies]]\nname = "%s"\ntype = "%s"\nlocalIP = "%s"\nlocalPort = %d\nremotePort = %d\n' "$name" "$proto" "$P_LOCAL_IP" "$((10#$P_LOCAL_PORT))" "$((10#$P_PUBLIC))"
            if [[ $proto == tcp ]]; then
                printf 'loadBalancer.group = "%s"\nloadBalancer.groupKey = "%s"\nhealthCheck.type = "tcp"\nhealthCheck.timeoutSeconds = 3\nhealthCheck.maxFailed = 3\nhealthCheck.intervalSeconds = 10\n' "$P_GROUP" "$P_TOKEN"
            fi
        done
    fi
}

gtm_wss_haproxy_render() {
    printf 'global\n    log stdout format raw local0\n    user nobody\n    group nogroup\ndefaults\n    mode tcp\n    timeout connect 5s\n    timeout client 1h\n    timeout server 1h\nfrontend wss_entrance\n    bind %s ssl crt %s\n    default_backend local_frps\nbackend local_frps\n    server local 127.0.0.1:%d\n' "$(gtm_address "$P_HOST" "$P_CONTROL")" "$P_GATEWAY_CERT" "$((10#${P_INTERNAL:-7001}))"
}
