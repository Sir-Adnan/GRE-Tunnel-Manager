# Two rendezvous races compiled into one kernel vmap. Keep in sync with
# affinity.ts. Server capacity is the largest configured weight for its
# current role, independent of which of its ports are temporarily down.
gtm_affinity_map() {
    local buckets=$1 index rows='' role=${R_ROLES:GTM_ACTIVE[0]:1}
    local -a endpoints=() active=()
    IFS=, read -r -a endpoints <<< "$R_TARGETS"
    for index in "${GTM_ACTIVE[@]}"; do active[index]=1; done
    for index in "${!endpoints[@]}"; do
        [[ ${R_ROLES:index:1} == "$role" ]] || continue
        gtm_target "${endpoints[index]}" && gtm_key_of "$EP_IP" || return 1
        rows+="$index $GTM_KEY $EP_PORT/$EP_LAST $EP_WEIGHT ${active[index]:-0}"$'\n'
    done
    LC_ALL=C awk -v size="$buckets" -v swap="${R_HASH_SWAP:-0}" '
        function seed(i, text,    k,c) {
            key[i]=text
            a[i]=17; b[i]=71
            for (k=1; k<=length(text); k++) {
                c=index("0123456789abcdef./",substr(text,k,1))
                if (!c) exit 1
                a[i]=(a[i]*a[i]+c+101)%67108859
                b[i]=(b[i]*b[i]+c+239)%67108859
            }
            a[i]++; b[i]++
        }
        function score(i,    z) {
            a[i]=(40014*a[i])%2147483563
            b[i]=(40692*b[i])%2147483399
            z=a[i]-b[i]
            if (z<1) z+=2147483562
            return -log(z/2147483563)/weight[i]
        }
        NF == 5 {
            # Prefix keys so even all-decimal canonical IPv6 strings are
            # compared exactly as text, never rounded to floating point.
            ip="h" $2
            if ($4>weight[ip]) weight[ip]=$4
            if (!$5) next
            if (!count[ip]) { host[++n]=ip; seed(ip,$2 "/0/0") }
            port="p" $1
            ports[ip,++count[ip]]=port
            pos[port]=$1; weight[port]=$4
            seed(port,$2 "/" $3)
        }
        END {
            if (!n) exit 1
            for (slot=0; slot<size; slot++) {
                for (i=1; i<=n; i++) {
                    h=host[i]; s=score(h)
                    if (i==1 || s<low || (s==low && ("h" key[h])<("h" key[best]))) {
                        best=h; low=s
                    }
                    # Advance each multi-port stream once per slot even
                    # when another IP wins. Removing a peer cannot skew it.
                    pick[h]=ports[h,1]
                    if (count[h]==1) continue
                    for (j=1; j<=count[h]; j++) {
                        p=ports[h,j]; s=score(p)
                        if (j==1 || s<least || (s==least && key[p]<key[pick[h]])) {
                            pick[h]=p; least=s
                        }
                    }
                }
                out=slot
                if (slot%2048<swap) out+=(slot<2048 ? 2048 : -2048)
                printf "%s%d : jump b_%s_%d", slot ? ", " : "", out, "PROTOCOL", pos[pick[best]]
            }
        }' <<< "$rows"
}

gtm_affinity_rule() {
    local family=$1 proto=$2 buckets=$3 map=$4
    local address="$family saddr"
    [[ $R_STRATEGY != stable64 ]] || address='(ip6 saddr & ffff:ffff:ffff:ffff::)'
    printf 'jhash %s mod %d seed %s vmap { %s }' "$address" "$buckets" "${R_HASH_SEED:-0}" "${map//PROTOCOL/${R_ID}_$proto}"
}
