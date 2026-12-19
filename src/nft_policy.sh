# v6 keeps roles independent of maintenance. All-primary, no memory uses v1/v5.
gtm_nft_policy_validate() {
    local pattern='^states=([ado]{2,32});roles=([pb]{2,32});ttl=(0|[1-9][0-9]{0,5})(;cap=(8192|32768|65536|262144))?(;seed=([1-9][0-9]{0,9}))?(;swap=([1-9][0-9]{0,3}))?(;return=([0-9]|[12][0-9]|3[01]):[1-9][0-9]{9})?$'
    [[ $1 =~ $pattern ]] || return 1
    R_STATES=${BASH_REMATCH[1]} R_ROLES=${BASH_REMATCH[2]} R_STICKY=${BASH_REMATCH[3]}
    if [[ -n ${BASH_REMATCH[5]:-} ]]; then
        (( R_STICKY )) || return 1
        R_CAPACITY=${BASH_REMATCH[5]}
    fi
    R_HASH_SEED=${BASH_REMATCH[7]:-0} R_HASH_SWAP=${BASH_REMATCH[9]:-0} R_RESUME=${BASH_REMATCH[11]:-}
    (( R_HASH_SEED <= 4294967295 && R_HASH_SWAP <= 2048 )) || return 1
    if (( R_HASH_SWAP )); then [[ $R_STRATEGY == stable || $R_STRATEGY == stable64 ]] || return 1; fi
    if (( R_HASH_SEED )); then [[ $R_STRATEGY == source || $R_STRATEGY == stable || $R_STRATEGY == stable64 ]] || return 1; fi
    [[ ${#R_STATES} == "${#R_ROLES}" && $R_STATES == *a* && $R_ROLES == *p* ]] || return 1
    [[ $R_STATES == *[do]* ]] || R_STATES=''
    if (( R_STICKY )); then
        [[ $R_STRATEGY == random || $R_STRATEGY == roundrobin ]] && (( R_STICKY >= 5 && R_STICKY <= 604800 ))
    else
        [[ $R_ROLES == *b* || $R_HASH_SEED != 0 || $R_HASH_SWAP != 0 || -n $R_RESUME ]]
    fi
}

# Keep live named maps across atomic re-applies. Flush only our rules, then
# remove old chains. Offline previews never consult or change the host.
gtm_nft_begin() {
    local line tables listing kind name rest
    if [[ $1 == live ]]; then
        for line in "${GTM_RECORDS[@]}"; do
            [[ $line == *$'\tstates='*';ttl='* ]] || continue
            gtm_record_validate "$line" || return 1
            [[ $R_ENABLED == 1 && $R_STICKY != 0 ]] || continue
            tables=$(nft list tables) || return 1
            grep -Fxq 'table inet gre_manager' <<< "$tables" || break
            listing=$(nft -t list table inet gre_manager) || return 1
            printf 'flush table inet gre_manager\n'
            while read -r kind name rest; do
                if [[ $kind == chain && $name =~ ^[a-zA-Z0-9_]+$ ]]; then
                    printf 'delete chain inet gre_manager %s\n' "$name"
                    if [[ $name == clean_F* ]]; then clean_maps[$name]=1; fi
                elif [[ $kind == map && $name =~ ^mem_F[0-9]{6}_[a-f0-9]{32}$ ]]; then
                    stale_maps[$name]=1
                fi
            done <<< "$listing"
            return 0
        done
    fi
    printf 'add table inet gre_manager\ndelete table inet gre_manager\n'
}

# Health, roles and maintenance do not change the configured pool identity.
# Keep old names for all-active pools, including their existing leases.
gtm_sticky_name() {
    local digest pool
    pool=$(printf '%s\n' "${targets[@]}" | LC_ALL=C sort) || return 1
    # Preserve existing default map identities across upgrades.
    if (( R_CAPACITY != 131072 )); then pool+=$'\n'"cap=$R_CAPACITY"; fi
    digest=$(printf '%s\n' "$R_BIND" "$R_IFACE" "$R_PORT" "$R_PROTO" "$R_STRATEGY" "$R_STICKY" "$pool" | sha256sum) || return 1
    [[ $digest =~ ^[0-9a-f]{64} ]] || return 1
    sticky_map="mem_${R_ID}_${digest:0:32}"
}

gtm_sticky_map() {
    local family=$1 type=ipv4_addr suffix=' . inet_service'
    if [[ $family == ip6 ]]; then type=ipv6_addr; suffix=''; fi
    gtm_sticky_name || return 1
    if [[ ${stale_maps[$sticky_map]+set} ]] && (( ${#GTM_ACTIVE[@]} < ${#targets[@]} )); then
        gtm_sticky_pending || return 1
    fi
    unset 'stale_maps[$sticky_map]'
    printf 'add map inet gre_manager %s { type %s : %s%s; flags dynamic,timeout; timeout %ss; size %s; }\n' "$sticky_map" "$type" "$type" "$suffix" "$R_STICKY" "$R_CAPACITY"
}

# nft updates the expiry of a live key without replacing its data. Always
# read back the winner, including when two first packets arrive together.
# IPv6 uses a common fixed port to stay within nft's register budget.
gtm_sticky_update() {
    local family=$1 value=$EP_IP suffix=''
    if [[ $family == ip ]]; then value+=" . $EP_PORT"; else suffix=" : $EP_PORT"; fi
    printf 'update @%s { %s saddr : %s } dnat %s to %s saddr map @%s%s\n' "$sticky_map" "$family" "$value" "$family" "$family" "$sticky_map" "$suffix"
}

gtm_sticky_lookup() {
    local family=$1 proto=$2
    gtm_target "${targets[GTM_ACTIVE[0]]}" || return 1
    printf 'add chain inet gre_manager pick_%s_%s\n' "$R_ID" "$proto"
    printf 'add rule inet gre_manager pick_%s_%s meta l4proto %s %s saddr @%s ' "$R_ID" "$proto" "$proto" "$family" "$sticky_map"
    gtm_sticky_update "$family"
}

gtm_sticky_choice() {
    local family=$1 proto=$2 index=$3
    printf 'add chain inet gre_manager b_%s_%s_%d\n' "$R_ID" "$proto" "$index"
    printf 'add rule inet gre_manager b_%s_%s_%d meta l4proto %s ' "$R_ID" "$proto" "$index" "$proto"
    gtm_sticky_update "$family"
    # Capacity or allocation failure must not send the packet to a local port.
    printf 'add rule inet gre_manager b_%s_%s_%d meta l4proto %s ' "$R_ID" "$proto" "$index" "$proto"
    gtm_nft_dnat "$family" "$proto"
    printf '\n'
}

# Derive the only legal map name from saved state.
# Clearing takes the writer lock at the API boundary. Never return map keys.
gtm_memory_operation() (
    local action=$1 id=$2 expected=$3 line revision sticky_map
    local -a targets=()
    gtm_id "$id" && [[ $expected =~ ^[0-9a-f]{64}$ ]] && gtm_load_records || return 2
    for line in "${GTM_RECORDS[@]}"; do
        [[ ${line%%$'\t'*} == "$id" ]] || continue
        revision=$(printf '%s' "$line" | sha256sum) || return 1
        [[ ${revision:0:64} == "$expected" ]] && gtm_record_validate "$line" &&
            [[ $R_ENABLED == 1 && $R_ENGINE == nftables ]] && (( R_STICKY )) || return 2
        IFS=, read -r -a targets <<< "$R_TARGETS"
        gtm_sticky_name || return 1
        if [[ $action == clear ]]; then
            nft flush map inet gre_manager "$sticky_map" 2>/dev/null
            return $?
        fi
        # The broker counts the named map in bounded netlink batches.
        # Listing it with nft would materialize every source IP in memory.
        printf '%s\t%d\n' "$sticky_map" "$R_CAPACITY"
        return 0
    done
    return 2
)

# A marker in the owned table records a successful sweep. Reapplying the
# same selection does not read any leases. New maps start empty.
gtm_sticky_pending() {
    local index digest marker retired='' key
    local -a active=()
    for index in "${GTM_ACTIVE[@]}"; do active[index]=1; done
    for index in "${!targets[@]}"; do
        [[ ! ${active[index]+set} ]] || continue
        gtm_target "${targets[index]}" && gtm_key_of "$EP_IP" || return 1
        key=$GTM_KEY
        [[ $EP_IP == *:* ]] || key+="/$EP_PORT"
        retired+="$key "
    done
    digest=$(printf '%s' "$retired" | sha256sum) || return 1
    [[ $digest =~ ^[0-9a-f]{64} ]] || return 1
    marker="clean_${R_ID}_${digest:0:32}"
    if [[ ${clean_maps[$marker]+set} ]]; then
        printf 'add chain inet gre_manager %s\n' "$marker"
    else
        GTM_PRUNE_MAPS[$sticky_map]="$marker $retired"
    fi
}

# Read numeric, stateless elements only after the new selector has stopped
# assigning retired ports. Keys never enter the rules file, argv or logs.
# Adding the same pair before deleting it in one transaction tolerates TTL
# expiry. If a key was reassigned to a healthy port the add conflicts, so
# the batch aborts instead of deleting the new choice.
gtm_sticky_sweep() (
    set -o pipefail
    local map=$1 retired=$2
    LC_ALL=C nft -nn -s list map inet gre_manager "$map" |
        LC_ALL=C awk -v gone="$retired" -v map="$map" '
        function ipv6(ip,    sides,left,right,n,m,i,out) {
            split(ip,sides,"::")
            n=split(sides[1],left,":")
            m=split(sides[2],right,":")
            for(i=1;i<=n;i++) out=out substr("0000" left[i],length(left[i])+1)
            for(i=n+m;i<8;i++) out=out "0000"
            for(i=1;i<=m;i++) out=out substr("0000" right[i],length(right[i])+1)
            return tolower(out)
        }
        function sendbatch(    cmd) {
            if(!num) return
            cmd="nft -f - 2>/dev/null"
            print "add element inet gre_manager " map " { " pairs " }" | cmd
            print "delete element inet gre_manager " map " { " keys " }" | cmd
            changed=1
            num=0; keys=pairs=""; delete pending
            if(close(cmd)!=0) failed=1
        }
        BEGIN {
            n=split(gone,items," ")
            for(i=1;i<=n;i++) remove["k" items[i]]=1
        }
        /elements = \{/ { inside=1; sub(/^.*elements = \{[[:space:]]*/,"") }
        inside {
            if(sub(/[[:space:]]*\}.*/,"")) inside=0
            # Dynamic entries may still carry an explicit timeout with -s.
            gsub(/[[:space:]]+timeout[[:space:]]+[0-9wdhms]+/,"")
            count=split($0,rows,",")
            for(j=1;j<=count;j++) {
                fields=split(rows[j],f," ")
                if(!fields) continue
                if(f[1]!~/^[0-9a-fA-F:.]+$/ || f[2]!=":" || f[3]!~/^[0-9a-fA-F:.]+$/) exit 1
                if(fields==5 && f[4]=="." && f[5]~/^[0-9]+$/) {
                    key=f[3] "/" f[5]; value=f[3] " . " f[5]
                } else if(fields==3 && index(f[3],":")) {
                    key=ipv6(f[3]); value=f[3]
                } else exit 1
                # During hash resize the dump may repeat a key. A second
                # delete would reject this entire transaction with ENOENT.
                if(!(("k" key) in remove) || f[1] in pending) continue
                pending[f[1]]=1
                pairs=pairs (num?", ":"") f[1] " : " value
                keys=keys (num?", ":"") f[1]
                if(++num==1024) sendbatch()
                if(failed) exit 1
            }
        }
        END { sendbatch(); if(failed || inside) exit 1; if(changed) exit 2 }'
)

# A hash resize during a dump can also omit some keys. Only mark the
# selection clean after seeing a complete pass without any retirements.
# Bound work if the kernel cannot give us a consistent snapshot.
gtm_sticky_prune() {
    local pass
    for pass in 1 2 3; do
        if gtm_sticky_sweep "$1" "$2"; then return 0; fi
    done
    return 1
}

gtm_nft_apply() {
    local file=$1 name marker retired
    gtm_nft_render live > "$file" && nft -c -f "$file" && nft -f "$file" || return 1
    for name in "${!GTM_PRUNE_MAPS[@]}"; do
        read -r marker retired <<< "${GTM_PRUNE_MAPS[$name]}"
        if ! gtm_sticky_prune "$name" "$retired"; then
            gtm_error "Could not retire timed assignments for ${name:4:7}."
            return 1
        fi
        nft add chain inet gre_manager "$marker" || return 1
    done
}
