# Explicit engine maintenance. Never restart active tunnels during a binary update.
gtm_component_policy() {
    (($#==1)) && [[ $1 =~ ^(iptables|nftables|haproxy)$ ]] && gtm_need apt-cache || return 1
    LC_ALL=C apt-cache policy "$1"
}

# Stage every fixed binary before replacing any; keep previous binaries for recovery.
# A private directory for a downloaded engine. The binary runs once (its
# --version) before it is published, so it is staged beside the installed
# engine, not in /run: Ubuntu and Debian mount /run noexec.
gtm_download_dir() {
    local base="${GTM_RUNTIME%/*}/downloads"
    mkdir -p "$base" && chmod 700 "$base" && mktemp -d "$base/$1.XXXXXX"
}

gtm_component_publish() (
    local source=$1 binary target staged backup result=0
    shift
    local -a names=("$@") published=() candidates=()
    local directory="$GTM_CONFIG_DIR/engine-backups"
    [[ ! -L $directory ]] || return 1
    mkdir -p "$directory" && chmod 700 "$directory" || return 1
    backup=$(mktemp -d "$directory/update.XXXXXX") || return 1
    trap 'for staged in "${candidates[@]}"; do [[ ! -f $staged ]] || rm -f "$staged"; done' EXIT
    for binary in "${names[@]}"; do
        [[ $binary =~ ^(realm|frpc|frps|rathole|backhaul|gost)$ && -f $source/$binary && ! -L $source/$binary ]] || return 1
        target="/usr/local/bin/$binary"
        [[ ! -L $target && ( ! -e $target || -f $target ) ]] || return 1
        if [[ -e $target ]]; then cp -p "$target" "$backup/$binary" || return 1; fi
        staged=$(mktemp "/usr/local/bin/.gtm-engine-$binary.XXXXXX.tmp") || return 1
        candidates+=("$staged")
        install -m 755 "$source/$binary" "$staged" || return 1
        printf '%s\n' "$staged" > "$backup/$binary.staged" || return 1
    done
    # Check the exact files staged on the executable filesystem. The source
    # may be a recovery point under a noexec configuration mount.
    if [[ $* == "frpc frps" ]]; then
        gtm_frp_preflight "${candidates[0]}" "${candidates[1]}" || return 1
    fi
    for binary in "${names[@]}"; do
        IFS= read -r staged < "$backup/$binary.staged" || { result=1; break; }
        if mv -f "$staged" "/usr/local/bin/$binary"; then published+=("$binary"); else result=1; break; fi
    done
    if ((result==0)) && [[ -n ${GTM_PREVIOUS_VERSION:-} ]]; then
        gtm_engine_record "$backup" "$1" || { gtm_error 'Cannot record engine recovery point.'; result=1; }
    fi
    if ((result)); then
        for binary in "${published[@]}"; do
            if [[ -f $backup/$binary ]]; then
                install -m 755 "$backup/$binary" "/usr/local/bin/$binary" || gtm_error "Partial engine recovery: restore $backup/$binary manually."
            else rm -f "/usr/local/bin/$binary" || gtm_error "Partial engine recovery: inspect /usr/local/bin/$binary."; fi
        done
        return 1
    fi
    for binary in "${names[@]}"; do rm -f "$backup/$binary.staged" || return 1; done
)

gtm_component_update() (
    set -o pipefail
    local GTM_PREVIOUS_VERSION=""
    local component=$1 expected=${2:-} expected_peer=${3:-} actual binary current candidate package_version
    [[ $component =~ ^(iptables|nftables|haproxy|realm|frp|rathole|backhaul|gost)$ ]] && gtm_prepare && gtm_lock || return 1
    trap gtm_unlock EXIT
    case $component in
        iptables|nftables|haproxy)
            [[ $expected =~ ^[a-f0-9]{64}$ ]] || return 1
            actual=$(gtm_component_policy "$component" | sha256sum); actual=${actual%% *}
            [[ $actual == "$expected" ]] || { gtm_error 'Package metadata changed; check versions again.'; return 1; }
            candidate=$(gtm_component_policy "$component" | awk '$1 == "Candidate:" {print $2; exit}')
            [[ $candidate =~ ^[a-zA-Z0-9.+:~_-]+$ && $candidate != '(none)' ]] || return 1
            gtm_need dpkg && gtm_need dpkg-query || return 1
            package_version=$(dpkg-query -W -f='${Version}' "$component") && dpkg --compare-versions "$candidate" gt "$package_version" || { gtm_error 'No newer installed-package candidate is available.'; return 1; }
            # Respect existing package policy; use a no-start policy when absent.
            # No repositories, upstream PPAs or host firewall policies are added.
            GTM_PACKAGE_REFRESH=0 gtm_install_packages --only-upgrade "$component=$candidate";;
        *)
            binary=$component; [[ $component != frp ]] || binary=frpc
            current=$(command -v "$binary") || return 1
            [[ $current == "/usr/local/bin/$binary" ]] || { gtm_error 'This binary is externally managed; update it using its original installer.'; return 1; }
            [[ $expected =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([-+~][a-zA-Z0-9.+~_-]{1,40})?$ ]] || return 1
            # Backhaul prints its version with -v and GOST with -V; neither has --version.
            if [[ $component == backhaul ]]; then actual=$("$current" -v) || return 1
            elif [[ $component == gost ]]; then actual=$("$current" -V) || return 1
            else actual=$("$current" --version) || return 1; fi
            if [[ $component == rathole && $actual == *'Build Version:'* ]]; then actual=$(awk '$1 == "Build" && $2 == "Version:" {print $3; exit}' <<< "$actual")
            elif [[ $actual =~ ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([-+~][a-zA-Z0-9.+~_-]{1,40})?) ]]; then actual=${BASH_REMATCH[1]}; fi
            [[ $actual == "$expected" ]] || { gtm_error 'Engine changed; check versions again.'; return 1; }
            if [[ $component == frp ]]; then
                [[ $(command -v frps) == /usr/local/bin/frps && $expected_peer =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
                actual=$(/usr/local/bin/frps --version) && [[ $actual == "$expected_peer" ]] || { gtm_error 'FRP server binary changed; check versions again.'; return 1; }
            fi
            if [[ $component != frp || $expected == "$expected_peer" ]]; then GTM_PREVIOUS_VERSION=$expected; fi
            gtm_install_component "$component" update;;
    esac
)

# Fixed dry runs only. No caller-provided rule text, certificate or address.
gtm_component_probe() (
    set -o pipefail
    case $1 in
        nftables)
            printf '%s\n' 'add table inet gtm_feature_probe' 'add map inet gtm_feature_probe hits { type ipv4_addr : ipv4_addr; flags dynamic,timeout; timeout 60s; size 128; }' | timeout 2 nft --check -f -;;
        haproxy)
            printf '%s\n' 'listen probe' '    bind 127.0.0.1:10001' '    mode tcp' '    timeout client 5s' '    timeout connect 5s' '    timeout server 5s' '    balance source' '    hash-type consistent' '    server test 192.0.2.1:443 hash-key addr' | timeout 2 haproxy -c -f /dev/stdin;;
        frp)
            printf '%s\n' 'transport.wireProtocol = "v2"' 'metricsServer.addr = "127.0.0.1"' 'metricsServer.port = 9911' | timeout 2 frpc verify -c /dev/stdin &&
            printf '%s\n' 'metricsServer.addr = "127.0.0.1"' 'metricsServer.port = 9911' | timeout 2 frps verify -c /dev/stdin;;
        *) return 1;;
    esac
)
