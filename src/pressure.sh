# Fixed read-only diagnostics. Send only compact counters to the broker.
# A jhash verdict map alone can exceed the command output budget.
gtm_forward_counters() (
    gtm_id "$1" || return 2
    set -o pipefail
    LC_ALL=C nft -nn -t -a list table inet gre_manager 2>/dev/null | LC_ALL=C awk -v id="$1" '
        BEGIN { tag="comment \"gtm-" id "\""; prefix="b_" id "_" }
        $1=="table" && $(NF-1)=="handle" {table=$NF}
        $1=="chain" { chain=$2; next }
        NF>3 && $(NF-1)=="handle" {
            if (!epoch && chain=="pre" && index($0,tag) && table) {
                printf "epoch\t%s\t%s\n",table,$NF; epoch=1
            }
            sub(/[[:space:]]*# handle [0-9]+.*$/,"")
        }
        !index($0,"counter packets") { next }
        {
            balance=index(chain,prefix)==1
            post=chain=="post" && index($0,"comment \"flow-" id "-")
            if (!post && !balance && ((chain!="forward" && chain!="pre") || !index($0,tag))) next
            if (!match($0,/counter packets [0-9]+ bytes [0-9]+/)) next
            split(substr($0,RSTART,RLENGTH),v," ")
            if (post) {
                split($NF,b,/[-"]/)
                printf "flows\t%s\t%s\t%s\n", b[4], b[5], v[3]
            } else if (balance) {
                split(chain,b,"_")
                printf "flows\t%s\t%s\t%s\n", b[3], b[4], v[3]
            } else if (chain=="pre") {
                printf "total\t%s\n",v[3]
            } else if (index($0," accept ") && ($2=="saddr" || $2=="daddr")) {
                printf "bytes\t%s\t%s\t%s\t%s\t%s\n", $4, $2, $3, $6, v[5]
            }
        }'
)

# On-demand diagnostic only. Limit work even when the conntrack table is
# much larger than a normal probe. Never return client tuples or partial data.
gtm_snat_pressure() (
    local mode=${2:-snat} filter=--src-nat bind=any
    local id=$1 line family=ipv4 found=0 item rows='' local_ips
    local -a targets=()
    gtm_id "$id" || return 2
    gtm_load_records || return 1
    for line in "${GTM_RECORDS[@]}"; do
        gtm_record_validate "$line" || return 1
        [[ $R_ID == "$id" ]] && { found=1; break; }
    done
    ((found)) && [[ $R_ENABLED == 1 && ( $mode == active || $R_SNAT != preserve ) && ( $R_ENGINE == nftables || $R_ENGINE == iptables ) ]] || return 2
    if [[ $mode == active ]]; then
        local revision
        revision=$(printf '%s' "$line" | sha256sum) || return 1
        [[ ${revision:0:64} == "$3" && $R_ENGINE == nftables ]] || return 2
        filter=--dst-nat
        if ! gtm_wildcard "$R_BIND"; then gtm_key_of "$R_BIND" || return 1; bind=$GTM_KEY; fi
    fi
    gtm_resolve_targets || return 1
    [[ $R_BIND != *:* ]] || family=ipv6
    IFS=, read -r -a targets <<< "$R_TARGETS"
    for item in "${targets[@]}"; do
        gtm_target "$item" && gtm_key_of "$EP_IP" || return 1
        rows+="$GTM_KEY $EP_PORT $EP_LAST $EP_IP"$'\n'
    done
    if ! command -v conntrack >/dev/null; then printf 'missing\n'; return 0; fi
    set -o pipefail
    local_ips=$(ip -o -"${family#ipv}" addr show | awk '{split($4,addr,"/");print addr[1]}') || return 1
    [[ -n $local_ips ]] || return 1
    # Translation is shared across listeners. Match reply source IP and port,
    # then group by translated source (reply destination) and protocol.
    LC_ALL=C conntrack -L -f "$family" "$filter" 2>/dev/null |
        LC_ALL=C awk -v sources="$local_ips" -v spec="$rows" -v proto="$R_PROTO" -v mode="$mode" -v bind="$bind" -v lo="$R_FIRST" -v hi="$R_LAST" '
        function ipkey(ip,   halves,l,r,a,b,i,out) {
            if (ip !~ /:/) return ip
            split(ip,halves,"::")
            l=split(halves[1],a,":"); r=split(halves[2],b,":")
            out=""
            for (i=1;i<=l;i++) out=out substr("0000"a[i],length(a[i])+1)
            for (i=l+r;i<8;i++) out=out "0000"
            for (i=1;i<=r;i++) out=out substr("0000"b[i],length(b[i])+1)
            return tolower(out)
        }
        BEGIN {
            n=split(sources,ips,"\n")
            for (i=1;i<=n;i++) owned[ipkey(ips[i])]=1
            n=split(spec,lines,"\n")
            for (i=1;i<n;i++) {
                split(lines[i],t," ")
                first[i]=t[2]; last[i]=t[3]; name[i]=t[4]
                nextidx[i]=head[t[1]]; head[t[1]]=i
            }
        }
        NR>2000000 { exit 1 }
        ($1=="tcp" || $1=="udp") && (proto=="both" || $1==proto) {
            established=($1!="tcp" || $4=="ESTABLISHED")
            original=""; listen=0
            seen=0; server=""; port=0; translated=""; localport=0
            for (j=2;j<=NF;j++) {
                if ($j~/^src=/) {seen++; server=substr($j,5)}
                if (seen==1 && $j~/^dst=/) original=substr($j,5)
                if (seen==1 && $j~/^dport=/) listen=substr($j,7)+0
                if (seen!=2) continue
                if ($j~/^dst=/) translated=substr($j,5)
                if ($j~/^sport=/) port=substr($j,7)+0
                if ($j~/^dport=/) {localport=substr($j,7)+0; break}
            }
            if (seen!=2 || !port || translated=="" || !localport) exit 1
            if (mode=="active") {
                if (!listen || original=="") exit 1
                if (listen<lo || listen>hi) next
                ip=ipkey(original)
                if (bind=="any" ? !(ip in owned) : ip!=bind) next
            } else if (localport<1024 || !(ipkey(translated) in owned)) next
            addr=ipkey(server)
            if (!(addr in head)) next
            for (i=head[addr];i;i=nextidx[i]) if (first[i]<=port && port<=last[i]) {
                if (mode=="active") {
                    if (established) active[i]++
                    tracked[i,$1]++
                    break
                }
                k=$1 "\t" name[i] "\t" port "\t" translated
                if (!(k in count) && ++groups>8192) exit 1
                count[k]++
                break
            }
        }
        END {
            if (mode=="active") {
                for (i=1;i<n;i++) printf "active\t%s\t%d\t%d\t%d\t%d\t%d\n",name[i],first[i],last[i],active[i]+0,tracked[i,"tcp"]+0,tracked[i,"udp"]+0
            }
            for (k in count) printf "%s\t%d\n",k,count[k]
        }' | if [[ $mode == active ]]; then cat; else LC_ALL=C sort -k5,5nr | awk 'NR<=12 {print} END {print "groups\t" NR}'; fi
)

gtm_conntrack_events() {
    command -v conntrack >/dev/null || { printf 'missing\n'; return 0; }
    LC_ALL=C conntrack -S 2>/dev/null
}
