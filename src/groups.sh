# A group travels with its members in the same commit and recovery point.
# Field 13 is the original nft policy or "-", field 14 is the group and
# optional zero-based drain index, start and end (UTC epoch seconds).
gtm_group_validate() {
    local pattern='^([a-zA-Z0-9][a-zA-Z0-9_.-]{0,31})(@([0-9]|[12][0-9]|3[01]):([1-9][0-9]{9}):([1-9][0-9]{9}))?$'
    [[ $R_ROUTING =~ $pattern ]] || return 1
    R_GROUP=${BASH_REMATCH[1]} R_DRAIN=${BASH_REMATCH[3]:-}
    if [[ -n $R_DRAIN ]]; then
        local start=${BASH_REMATCH[4]} end=${BASH_REMATCH[5]}
        (( end-start >= 60 && end-start <= 604800 )) || return 1
    fi
    if [[ $R_OPTIONS == - ]]; then return 0; fi
    if [[ $R_OPTIONS =~ ^states=([ado]{2,32})$ ]]; then
        R_STATES=${BASH_REMATCH[1]}
        [[ $R_STATES == *a* && $R_STATES == *[do]* ]]
    else
        gtm_nft_policy_validate "$R_OPTIONS"
    fi
}

# Normalize all-primary roles so a timed member and a stateless member
# can share destinations while keeping their individual affinity policies.
gtm_group_signature() {
    local roles=$R_ROLES
    [[ $roles == *b* ]] || roles=''
    GTM_GROUP_SIG="$R_ROUTING|$R_TARGETS|$R_STATES|$roles"
}

# Stdin contains exact old/new pairs, including unchanged group members.
# The broker provides only destination edits. Independently constrain the
# writable fields, group scope and expected membership under the host lock.
gtm_group_commit() {
    local GTM_COMMIT_RECEIPT=1
    local old next id group key before strategy line i changed=0 count=0
    local -A original=() replacement=() touched=()
    while IFS= read -r old || [[ -n $old ]]; do
        IFS= read -r next || return 1
        ((count+=1)); (( count <= 128 )) || return 1
        gtm_record_validate "$old" && [[ $R_ENGINE == nftables ]] || return 1
        id=$R_ID group=$R_GROUP strategy=$R_STRATEGY
        [[ ! ${original[$id]+set} ]] || return 1
        [[ -z $group ]] || touched[$group]=1
        before="$R_NAME/$R_PROTO/$R_BIND/$R_PORT/$R_ENABLED/$R_SNAT/$R_IFACE/$R_STICKY/$R_CAPACITY/$R_HASH_SEED/$R_HASH_SWAP"
        gtm_record_validate "$next" && [[ $R_ENGINE == nftables && $R_ID == "$id" ]] || return 1
        [[ $before == "$R_NAME/$R_PROTO/$R_BIND/$R_PORT/$R_ENABLED/$R_SNAT/$R_IFACE/$R_STICKY/$R_CAPACITY/$R_HASH_SEED/$R_HASH_SWAP" ]] || return 1
        [[ $strategy == "$R_STRATEGY" || ( $strategy == single && $R_STRATEGY == stable ) ]] || return 1
        [[ -z $R_GROUP ]] || touched[$R_GROUP]=1
        original[$id]=$old replacement[$id]=$next
    done
    ((count>0)) && gtm_load_records || return 1
    for i in "${!GTM_RECORDS[@]}"; do
        line=${GTM_RECORDS[$i]}
        gtm_record_validate "$line" || return 1
        key=$R_ID
        if [[ ${original[$key]+set} ]]; then
            [[ $line == "${original[$key]}" ]] || { gtm_error 'Connection changed; refresh and try again.'; return 1; }
            [[ $line == "${replacement[$key]}" ]] || changed=1
            GTM_RECORDS[$i]=${replacement[$key]}
            count=$((count-1))
        elif [[ -n $R_GROUP && ${touched[${R_GROUP:-_}]+set} ]]; then
            gtm_error 'Destination group changed; refresh and try again.'
            return 1
        fi
    done
    ((count==0)) || { gtm_error 'Connection changed; refresh and try again.'; return 1; }
    if (( ! changed )); then printf 'unchanged\n'; return 0; fi
    gtm_commit
}
