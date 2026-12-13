# Shared pure validation and explicit command execution.
GTM_VERSION=1.8.1

gtm_error() { printf 'Error: %s\n' "$*" >&2; return 1; }

gtm_uint() {
    [[ $1 =~ ^[0-9]{1,7}$ ]] || return 1
    (( 10#$1 >= $2 && 10#$1 <= $3 ))
}

gtm_port() { gtm_uint "$1" 1 65535; }

gtm_ipv4() {
    local ip=$1 octet
    [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for octet in "${BASH_REMATCH[@]:1}"; do
        [[ $octet == 0 || $octet != 0* ]] || return 1
        (( 10#$octet <= 255 )) || return 1
    done
}

gtm_ipv6() {
    local ip=$1 left right part count=0
    [[ $ip == *:* && $ip =~ ^[0-9a-fA-F:]+$ && ${#ip} -le 39 && $ip != *:::* ]] || return 1
    if [[ $ip == *::* ]]; then
        left=${ip%%::*}; right=${ip#*::}
        [[ $right != *::* ]] || return 1
        # A single colon may not open or close either side (":1::2", "1::2:").
        [[ $left != :* && $left != *: && $right != :* && $right != *: ]] || return 1
        ip=${left:+$left:}$right
        for part in ${ip//:/ }; do [[ ${#part} -le 4 ]] || return 1; ((count+=1)); done
        (( count < 8 ))
    else
        [[ $ip != :* && $ip != *: ]] || return 1
        for part in ${ip//:/ }; do [[ ${#part} -le 4 ]] || return 1; ((count+=1)); done
        (( count == 8 ))
    fi
}

gtm_ip() { gtm_ipv4 "$1" || gtm_ipv6 "$1"; }

# A stable comparison key; equivalent IPv6 spellings must not evade ownership checks.
# gtm_key_of sets GTM_KEY without a subshell; hot validation loops must use it.
gtm_key_of() {
    local address=$1 left right part missing index key=''
    local -a words=() suffix=()
    GTM_KEY=''
    gtm_ip "$address" || return 1
    if [[ $address != *:* ]]; then GTM_KEY=$address; return 0; fi
    if [[ $address == *::* ]]; then
        left=${address%%::*}; right=${address#*::}
        [[ -z $left ]] || IFS=: read -r -a words <<< "$left"
        [[ -z $right ]] || IFS=: read -r -a suffix <<< "$right"
        missing=$((8-${#words[@]}-${#suffix[@]}))
        for ((index=0; index<missing; index++)); do words+=(0); done
        words+=("${suffix[@]}")
    else IFS=: read -r -a words <<< "$address"; fi
    for part in "${words[@]}"; do printf -v part '%04x' "$((16#$part))"; key+=$part; done
    GTM_KEY=$key
}
gtm_ip_key() { gtm_key_of "$1" && printf '%s' "$GTM_KEY"; }

# Unspecified binds mean every local address of that family (0.0.0.0 or ::).
gtm_wildcard_key() { [[ $1 == 0.0.0.0 || $1 == 00000000000000000000000000000000 ]]; }
gtm_wildcard() { gtm_key_of "$1" && gtm_wildcard_key "$GTM_KEY"; }
gtm_name() { [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.\ -]{0,39}$ ]]; }
gtm_id() { [[ $1 =~ ^F[0-9]{6}$ ]]; }
# Reverse engines and their instance IDs (gtm-ENGINE-ROLE-NAME); one list for
# every module that recognizes them.
GTM_REVERSE_ENGINES='frp|rathole|backhaul|gost'
GTM_REVERSE_ID="gtm-($GTM_REVERSE_ENGINES)-(entrance|destination)-[a-zA-Z0-9_-]{1,32}"
gtm_reverse_id() { [[ $1 =~ ^${GTM_REVERSE_ID}$ ]]; }
gtm_iface() { [[ $1 == any || $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$ ]]; }

# Sets EP_IP, EP_PORT and EP_WEIGHT. IPv6 endpoints use [address]:port@weight.
gtm_endpoint() {
    local value=$1 address port weight=1
    if [[ $value == *@* ]]; then weight=${value##*@}; value=${value%@*}; fi
    gtm_uint "$weight" 1 256 || return 1
    if [[ $value =~ ^\[([0-9a-fA-F:]+)\]:([0-9]+)$ ]]; then
        address=${BASH_REMATCH[1]}; port=${BASH_REMATCH[2]}
        gtm_ipv6 "$address" || return 1
    elif [[ $value =~ ^([0-9.]+):([0-9]+)$ ]]; then
        address=${BASH_REMATCH[1]}; port=${BASH_REMATCH[2]}
        gtm_ipv4 "$address" || return 1
    else return 1; fi
    gtm_port "$port" || return 1
    EP_IP=$address; EP_PORT=$((10#$port)); EP_WEIGHT=$((10#$weight))
}

gtm_address() { if [[ $1 == *:* ]]; then printf '[%s]:%s' "$1" "$2"; else printf '%s:%s' "$1" "$2"; fi; }

# A port or an ascending range of at most GTM_SPAN_MAX ports; sets PS_FIRST/PS_LAST.
GTM_SPAN_MAX=4096
gtm_port_span() {
    PS_FIRST='' PS_LAST=''
    if [[ $1 =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]]; then
        local first=${BASH_REMATCH[1]} last=${BASH_REMATCH[2]}
        gtm_port "$first" && gtm_port "$last" || return 1
        PS_FIRST=$((10#$first)); PS_LAST=$((10#$last))
        (( PS_FIRST < PS_LAST && PS_LAST - PS_FIRST < GTM_SPAN_MAX ))
    else
        gtm_port "$1" || return 1
        PS_FIRST=$((10#$1)); PS_LAST=$PS_FIRST
    fi
}

# Lowercase DNS name with a letter top-level label; never an address in disguise.
gtm_hostname() {
    [[ ${#1} -le 253 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}

# Record destinations: gtm_endpoint plus a DNS name (EP_HOST=1) and a port range
# (EP_LAST). Legacy parsers keep the strict gtm_endpoint.
gtm_target() {
    local value=$1 address port weight=1
    EP_HOST=0
    if [[ $value == *@* ]]; then weight=${value##*@}; value=${value%@*}; fi
    gtm_uint "$weight" 1 256 || return 1
    if [[ $value =~ ^\[([0-9a-fA-F:]+)\]:([0-9-]+)$ ]]; then
        address=${BASH_REMATCH[1]}; port=${BASH_REMATCH[2]}
        gtm_ipv6 "$address" || return 1
    elif [[ $value =~ ^([0-9.]+):([0-9-]+)$ ]]; then
        address=${BASH_REMATCH[1]}; port=${BASH_REMATCH[2]}
        gtm_ipv4 "$address" || return 1
    elif [[ $value =~ ^([a-z0-9.-]+):([0-9-]+)$ ]]; then
        address=${BASH_REMATCH[1]}; port=${BASH_REMATCH[2]}
        gtm_hostname "$address" && [[ ! $address =~ ^[0-9.]+$ ]] || return 1
        EP_HOST=1
    else return 1; fi
    gtm_port_span "$port" || return 1
    EP_IP=$address; EP_PORT=$PS_FIRST; EP_LAST=$PS_LAST; EP_WEIGHT=$((10#$weight))
}

# Port text for rules: "443" or "2000-2999" (nft) / "2000:2999" (iptables).
gtm_span_text() { if (( $1 == $2 )); then printf '%d' "$1"; else printf '%d%s%d' "$1" "${3:--}" "$2"; fi; }

gtm_need() { command -v "$1" >/dev/null 2>&1 || gtm_error "Install the required tool first: $1"; }

gtm_root() { (( EUID == 0 )) || gtm_error 'Run with sudo to change server settings.'; }

# The engine has no prompts: the caller reviewed the change (the panel shows
# a preview first), so the request itself is the confirmation. Operations keep
# calling this at the point where they commit, which documents that boundary.
gtm_confirm() { return 0; }

gtm_paths() {
    GTM_CONFIG_DIR=${GTM_CONFIG_DIR:-/etc/gre-manager}
    GTM_STATE="$GTM_CONFIG_DIR/connections.tsv"
    GTM_RUN_DIR=${GTM_RUN_DIR:-/run/gre-manager}
    GTM_SERVICE_DIR=${GTM_SERVICE_DIR:-/etc/systemd/system}
    GTM_RUNTIME=${GTM_RUNTIME:-/usr/local/lib/gre-manager/apply.sh}
    GTM_SYSCTL_DIR=${GTM_SYSCTL_DIR:-/etc/sysctl.d}
    # A relocated sysctl directory (tests, staging roots) keeps every optimization
    # file inside it; only the real one scans the system drop-in directories.
    if [[ $GTM_SYSCTL_DIR == /etc/sysctl.d ]]; then
        GTM_MODULES_DIR=/etc/modules-load.d
        GTM_SYSCTL_SCAN='/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d'
    else
        GTM_MODULES_DIR=$GTM_SYSCTL_DIR GTM_SYSCTL_SCAN=$GTM_SYSCTL_DIR
    fi
    GTM_MODULES_FILE="$GTM_MODULES_DIR/gre-manager-conntrack.conf"
    GTM_SIMPLE_SCRIPT=${GTM_SIMPLE_SCRIPT:-/opt/simple_gre_script.sh}
    GTM_SIMPLE_UNIT="$GTM_SERVICE_DIR/simple-gre.service"
}

gtm_prepare() {
    gtm_root && gtm_need flock || return 1
    umask 077
    # /run is empty after a reboot. HAProxy relays bind their statistics socket
    # in run/haproxy, so the boot reconciler, which calls this, brings it back;
    # a relay that started earlier retries every five seconds.
    mkdir -p "$GTM_CONFIG_DIR" "$GTM_CONFIG_DIR/backups" "$GTM_RUN_DIR/haproxy" || return 1
    chmod 700 "$GTM_CONFIG_DIR" "$GTM_CONFIG_DIR/backups" "$GTM_RUN_DIR" "$GTM_RUN_DIR/haproxy" || return 1
}

gtm_lock() {
    exec 9>"$GTM_CONFIG_DIR/manager.lock" || return 1
    flock -x -w 10 9 || { exec 9>&-; gtm_error 'Another operation is running. Try again.'; }
}
gtm_unlock() { flock -u 9; exec 9>&-; }

# A unit that failed before its file was removed stays listed as
# "not-found failed" and marks the whole host degraded. Clears that state for
# manager-owned names only; running units and units with a file are untouched.
gtm_units_reset_stale() {
    local unit load _
    command -v systemctl >/dev/null 2>&1 || return 0
    while read -r unit load _; do
        [[ $load == not-found ]] || continue
        [[ $unit =~ ^(gtm-F[0-9]{6}|${GTM_REVERSE_ID}|gtm-gateway-[a-zA-Z0-9_-]{1,32}|gtm-addr-[0-9]{1,3}|gre-(tun|keepalive)-[0-9]{1,3})\.service$ ]] || continue
        systemctl reset-failed "$unit" >/dev/null 2>&1 || :
    done < <(systemctl list-units --all --state=failed --plain --no-legend --no-pager 'gtm-*' 'gre-tun-*' 'gre-keepalive-*' 2>/dev/null)
    return 0
}

# Legacy validators now share the same bounded input checks.
