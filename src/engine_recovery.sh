# Only local, complete updates get a rollback receipt. One current pointer per
# engine, indexed independently of the display list. Files never come from HTTP.
gtm_engine_files() {
    case $1 in
        frp) GTM_ENGINE_FILES=(frpc frps);;
        realm|rathole|backhaul|gost) GTM_ENGINE_FILES=("$1");;
        *) return 1;;
    esac
}

gtm_engine_fingerprint() (
    set -o pipefail
    local directory=$1 binary
    shift
    cd "$directory" || exit 1
    for binary in "$@"; do
        # Backups may reside on noexec. Only staged copies are executed.
        [[ -f $binary && -r $binary && ! -L $binary ]] || exit 1
    done
    sha256sum -- "$@" | sha256sum | cut -d ' ' -f1
)

# Verify managed configurations before publishing either half of an FRP pair.
gtm_frp_preflight() {
    local client=$1 server=$2 file bin start=$SECONDS role
    if [[ -n ${GTM_RESTORE_VERSION:-} ]]; then
        [[ $(timeout 5 "$client" --version) == "$GTM_RESTORE_VERSION" &&
           $(timeout 5 "$server" --version) == "$GTM_RESTORE_VERSION" ]] || return 1
    fi
    for role in entrance destination; do
        bin=$server; [[ $role != destination ]] || bin=$client
        for file in "$GTM_CONFIG_DIR"/gtm-frp-"$role"-*.toml; do
            [[ -e $file || -L $file ]] || continue
            if [[ ! -f $file || -L $file ]] || ((SECONDS-start>=45)) ||
               ! timeout 5 "$bin" verify -c "$file" >/dev/null 2>&1; then
                gtm_error "FRP preflight failed for a managed $role configuration. No binaries replaced."
                return 1
            fi
        done
    done
}

gtm_engine_record() {
    local backup=$1 id=$2 old new tmp dir="$GTM_CONFIG_DIR/engine-backups"
    local -a GTM_ENGINE_FILES
    [[ $id != frpc ]] || id=frp
    gtm_engine_files "$id" || return 1
    old=$(gtm_engine_fingerprint "$backup" "${GTM_ENGINE_FILES[@]}") || return 1
    new=$(gtm_engine_fingerprint /usr/local/bin "${GTM_ENGINE_FILES[@]}") || return 1
    tmp=$(mktemp "$dir/.receipt.XXXXXX") || return 1
    printf '%s %s %s %s %s\n' "${backup##*/}" "$old" "$new" "$(date +%s)" "${GTM_PREVIOUS_VERSION:--}" > "$tmp" &&
        mv -fT "$tmp" "$dir/$id.latest"
}

gtm_engine_receipt() {
    local id=$1 dir="$GTM_CONFIG_DIR/engine-backups" leaf
    gtm_engine_files "$id" || return 1
    [[ -f $dir/$id.latest && ! -L $dir/$id.latest && ! -L $dir ]] || return 1
    read -r leaf GTM_PRIOR_HASH GTM_INSTALLED_HASH GTM_UPDATED GTM_PRIOR_VERSION < "$dir/$id.latest" || return 1
    [[ $leaf =~ ^update\.[[:alnum:]]{6}$ && $GTM_PRIOR_HASH =~ ^[a-f0-9]{64}$ && $GTM_INSTALLED_HASH =~ ^[a-f0-9]{64}$ &&
       $GTM_UPDATED =~ ^[0-9]{10}$ && $GTM_PRIOR_VERSION =~ ^[0-9][a-zA-Z0-9.+~_-]{0,55}$ ]] || return 1
    GTM_BACKUP="$dir/$leaf"
    [[ -d $GTM_BACKUP && ! -L $GTM_BACKUP ]] || return 1
    GTM_RECEIPT=$(sha256sum "$dir/$id.latest") || return 1
    GTM_RECEIPT=${GTM_RECEIPT%% *}
}

gtm_component_history() (
    local id
    for id in frp realm backhaul rathole gost; do
        gtm_engine_receipt "$id" || continue
        printf '%s\t%s\t%s\t%s\n' "$id" "$GTM_PRIOR_VERSION" "$GTM_UPDATED" "$GTM_RECEIPT"
    done
    return 0
)

gtm_component_rollback() (
    local id=$1 revision=$2 file GTM_PREVIOUS_VERSION="" GTM_RESTORE_VERSION=""
    [[ $revision =~ ^[0-9a-f]{64}$ ]] && gtm_engine_files "$id" && gtm_prepare && gtm_lock || return 1
    trap gtm_unlock EXIT
    gtm_engine_receipt "$id" && [[ $GTM_RECEIPT == "$revision" ]] || return 1
    for file in "${GTM_ENGINE_FILES[@]}"; do
        [[ $(command -v "$file") == /usr/local/bin/"$file" ]] || return 1
    done
    [[ $(gtm_engine_fingerprint /usr/local/bin "${GTM_ENGINE_FILES[@]}") == "$GTM_INSTALLED_HASH" &&
       $(gtm_engine_fingerprint "$GTM_BACKUP" "${GTM_ENGINE_FILES[@]}") == "$GTM_PRIOR_HASH" ]] ||
        { gtm_error 'Engine or recovery files changed. Restoration stopped.'; return 1; }
    if [[ $id == frp ]]; then GTM_RESTORE_VERSION=$GTM_PRIOR_VERSION; fi
    gtm_component_publish "$GTM_BACKUP" "${GTM_ENGINE_FILES[@]}" || return 1
    rm -f "$GTM_CONFIG_DIR/engine-backups/$id.latest" || { gtm_error 'Restored engine but could not retire receipt.'; return 1; }
)
