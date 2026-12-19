# Noninteractive control boundary. Input is validated TSV data, never shell code.
# The privileged local broker is the only web-panel caller; the CLI can use it too.
# Remembers the last ID given out, so a deleted connection's ID never returns.
gtm_api_counter() {
    printf '%d\n' "$((10#${1#F}))" > "$GTM_CONFIG_DIR/id-counter.tmp" && mv "$GTM_CONFIG_DIR/id-counter.tmp" "$GTM_CONFIG_DIR/id-counter"
}

gtm_api_rows() {
    local GTM_COMMIT_RECEIPT=1
    local line id result=1 count=0 expected=${1:-} actual
    local -a incoming=()
    while IFS= read -r line || [[ -n $line ]]; do
        ((count+=1)); ((count<=32)) && gtm_record_validate "$line" && [[ $R_ID == F000000 && -z $R_GROUP ]] || return 1
        incoming+=("$line")
    done
    ((count>0)) && gtm_prepare && gtm_lock || return 1
    if [[ -n $expected ]]; then
        actual=$(gtm_recovery_revision) && [[ $actual == "$expected" ]] || { gtm_error 'Server configuration changed; review the import again.'; gtm_unlock; return 1; }
    fi
    if ! gtm_load_records; then gtm_unlock; return 1; fi
    for line in "${incoming[@]}"; do
        gtm_record_validate "$line" || { gtm_unlock; return 1; }
        case $R_ENGINE in nftables) gtm_need nft;; *) gtm_need "$R_ENGINE";; esac || { gtm_unlock; return 1; }
        if [[ $R_ENABLED == 1 ]]; then
            gtm_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" && gtm_legacy_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" || { gtm_unlock; return 1; }
        fi
        id=$(gtm_new_id) || { gtm_unlock; return 1; }
        GTM_RECORDS+=("$id${line#F000000}")
    done
    gtm_api_counter "$id" || { gtm_unlock; return 1; }
    gtm_commit; result=$?
    gtm_unlock
    return "$result"
}

# An update reads the saved row, its replacement and up to 31 new rows (ID
# F000000): moving a kernel range to a relay needs one connection per port.
gtm_api_change() {
    local GTM_COMMIT_RECEIPT=1
    local operation=$1 expected replacement='' line id result=1 found=0 previous_bind previous_port previous_proto previous_enabled
    local -a originals=() updated=() extra=() added=()
    while IFS= read -r line || [[ -n $line ]]; do
        gtm_record_validate "$line" || return 1
        if [[ $R_ID == F000000 ]]; then
            [[ $operation == update && -z $R_GROUP ]] && ((${#originals[@]}==2 && ${#extra[@]}<31)) || return 1
            extra+=("$line"); continue
        fi
        originals+=("$line"); ((${#originals[@]}<=128)) || return 1
    done
    if [[ $operation == update ]]; then
        ((${#originals[@]}==2)) && [[ ${originals[0]%%$'\t'*} == "${originals[1]%%$'\t'*}" ]] || return 1
        gtm_record_validate "${originals[0]}" && gtm_group_signature || return 1
        local signature=$GTM_GROUP_SIG previous_group=$R_GROUP
        gtm_record_validate "${originals[1]}" && gtm_group_signature || return 1
        if [[ -n $previous_group || -n $R_GROUP ]]; then
            [[ $signature == "$GTM_GROUP_SIG" && $previous_group == "$R_GROUP" && ${#extra[@]} == 0 ]] || { gtm_error 'Edit shared destinations through Destination groups.'; return 1; }
        fi
        replacement=${originals[1]}; originals=("${originals[0]}")
    fi
    ((${#originals[@]}>0)) && gtm_prepare && gtm_lock || return 1
    if ! gtm_load_records; then gtm_unlock; return 1; fi
    # Verify every selected row before mutating anything, including bulk operations.
    for expected in "${originals[@]}"; do
        found=0
        for line in "${GTM_RECORDS[@]}"; do [[ $line != "$expected" ]] || found=1; done
        ((found)) || { gtm_error 'Connection changed; refresh and try again.'; gtm_unlock; return 1; }
    done
    # Verify even a no-op under lock. It has no backup or safe-apply receipt.
    if [[ $operation == update && $replacement == "${originals[0]}" && ${#extra[@]} == 0 ]]; then
        gtm_unlock
        printf 'unchanged\n'
        return 0
    fi
    for line in "${GTM_RECORDS[@]}"; do
        found=0
        for expected in "${originals[@]}"; do [[ $line != "$expected" ]] || found=1; done
        if ((found)); then
            gtm_record_validate "$line" || { gtm_unlock; return 1; }
            previous_bind=$R_BIND; previous_port=$R_PORT; previous_proto=$R_PROTO; previous_enabled=$R_ENABLED
            case $operation in
                delete) continue;;
                update) line=$replacement;;
                enable|disable)
                    gtm_record_validate "$line" || { gtm_unlock; return 1; }
                    R_ENABLED=0; [[ $operation != enable ]] || R_ENABLED=1
                    line=$(gtm_record_emit);;
                *) gtm_unlock; return 1;;
            esac
            gtm_record_validate "$line" || { gtm_unlock; return 1; }
            if [[ $R_ENABLED == 1 && ( $previous_enabled == 0 || $R_BIND != "$previous_bind" || $R_PORT != "$previous_port" || $R_PROTO != "$previous_proto" ) ]]; then
                gtm_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" && gtm_legacy_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" || { gtm_unlock; return 1; }
            fi
        fi
        updated+=("$line")
    done
    GTM_RECORDS=(${updated[@]+"${updated[@]}"})
    for line in ${extra[@]+"${extra[@]}"}; do
        gtm_record_validate "$line" || { gtm_unlock; return 1; }
        if [[ $R_ENABLED == 1 ]]; then
            gtm_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" && gtm_legacy_listener_check "$R_PROTO" "$R_BIND" "$R_PORT" || { gtm_unlock; return 1; }
        fi
        id=$(gtm_new_id) || { gtm_unlock; return 1; }
        GTM_RECORDS+=("$id${line#F000000}"); added+=("$id")
    done
    if ((${#added[@]})); then
        gtm_api_counter "${added[-1]}" && gtm_guard_inherit "${replacement%%$'\t'*}" "${added[@]}" || { gtm_unlock; return 1; }
    fi
    gtm_commit; result=$?
    ((result == 0 || ${#added[@]} == 0)) || gtm_guard_forget "${added[@]}" || result=1
    gtm_unlock
    return "$result"
}

gtm_api() {
    local operation=${1:-} component
    shift || return 2
    case $operation in
        component-probe) (($#==1)) && gtm_component_probe "$1";;
        component-history) (($#==0)) && gtm_component_history;;
        component-rollback) (($#==2)) && gtm_component_rollback "$@";;
        component-policy) gtm_component_policy "$@";;
        component-update) { (($#==2)) || { (($#==3)) && [[ $1 == frp ]]; }; } && gtm_component_update "$@";;
        recovery-revision) (($#==0)) && gtm_recovery_revision;;
        recovery-render) (($#==1)) && gtm_recovery_render "$1";;
        recovery-import) (($#==0)) && gtm_recovery_import;;
        resource-rename) (($#==2)) || return 2
            local display_name
            IFS= read -r display_name || return 2
            gtm_prepare && gtm_lock || return 2
            gtm_metadata_rename "$1" "$2" "$display_name"; local result=$?; gtm_unlock; return "$result";;
        pair-check-gre|pair-apply-gre|pair-check-frp|pair-apply-frp|pair-check-reverse|pair-apply-reverse|pair-check-mtu|pair-apply-mtu|pair-verify|pair-delete) gtm_pair_api "$operation" "$@";;
        pair-check-link|pair-apply-link|pair-verify-link|pair-undo-link) gtm_pair_link_api "$operation" "$@";;
        pair-name) (($#==1)) && gtm_pair_name "$1";;
        state) (($#==0)) && gtm_load_records && { ((${#GTM_RECORDS[@]}==0)) || printf '%s\n' "${GTM_RECORDS[@]}"; };;
        group-apply) (($#==0)) && gtm_prepare && gtm_lock || return 2
            local status
            gtm_group_commit; status=$?
            gtm_unlock; return "$status";;
        create) (($#==0)) && gtm_api_rows;;
        create-reviewed) (($#==0)) || return 2
            local expected
            IFS= read -r expected && [[ $expected =~ ^[a-f0-9]{64}$ ]] || return 2
            gtm_api_rows "$expected";;
        update|enable|disable|delete) (($#==0)) && gtm_api_change "$operation";;
        plan) (($#==0)) && gtm_plan;;
        history) (($#<=1)) && gtm_history "$@";;
        history-restore) (($#==2)) && gtm_history_restore "$1" "$2";;
        diagnose) (($#==1)) && gtm_diagnose "$1";;
        forward-counters) (($#==1)) && gtm_forward_counters "$1";;
        forward-active) (($#==2)) && gtm_snat_pressure "$1" active "$2";;
        memory-info) (($#==2)) && gtm_memory_operation info "$@";;
        memory-clear) (($#==2)) && gtm_prepare && gtm_lock || return 2
            gtm_memory_operation clear "$@"; local result=$?; gtm_unlock; return "$result";;
        snat-pressure) (($#==1)) && gtm_snat_pressure "$1";;
        conntrack-events) (($#==0)) && gtm_conntrack_events;;
        connection-path) (($#==1)) && gtm_connection_path "$1";;
        dns-resolve) (($#==2)) && [[ $2 == 4 || $2 == 6 ]] && gtm_dns_lookup "$1" "$2";;
        dns-cache) (($#==0)) && gtm_dns_view;;
        dns-policy) (($#==3)) || return 2; gtm_prepare && gtm_lock || return 1
            gtm_dns_policy_set "$@"; local result=$?; gtm_unlock
            ((result == 0)) || return "$result"
            gtm_dns_refresh --force;;
        dns-refresh) (($#==0)) && gtm_dns_refresh --force;;
        dns-status|dns-apply|dns-restore) gtm_sysdns_api "$operation" "$@";;
        health-activity) (($#==0)) || return 2
            nft -n list chain inet gre_manager forward;;
        firewall-status|firewall-apply|firewall-confirm|firewall-revert) gtm_guard_api "$operation" "$@";;
        # IP change and additional addresses; see src/addresses.sh.
        address-uses|address-replace|readdress-check|readdress-apply|extra-list|extra-add|extra-keep|extra-delete) gtm_address_api "$operation" "$@";;
        # Retiring v13.x forwards, Simple GRE and old tuning files; see src/cleanup.sh.
        legacy-scan|legacy-retire) gtm_legacy_api "$operation" "$@";;
        portfw-rules) (($#==0)) && gtm_portfw_rules;;
        # Maintenance: reapply owned kernel rules from saved state; clear one forward's flows.
        kernel-refresh) (($#==0)) && gtm_prepare && gtm_lock || return 2
            # After an update the boot reconciler still holds the previous
            # engine's functions; rewrite it so a reboot renders the same rules.
            gtm_runner_current || gtm_install_runner || { gtm_unlock; return 1; }
            gtm_kernel_apply; local result=$?; gtm_unlock
            ((result)) || printf 'Owned kernel rules reapplied; established flows kept.\n'
            return "$result";;
        pool-reset) (($#==4)) && gtm_prepare && gtm_lock || return 2
            gtm_pool_reset "$@"; local result=$?; gtm_unlock; return "$result";;
        flows-reset) (($#==1)) && gtm_prepare || return 2
            gtm_flows_reset "$1";;
        # Health failover: runtime-only destination exclusions for one kernel forward.
        forward-exclude-checked) (($#==3)) && [[ -n $3 ]] && gtm_prepare && gtm_lock || return 2
            gtm_forward_exclude "$1" "$2" "$3"; local result=$?; gtm_unlock; return "$result";;
        forward-exclude) (($#==2)) && gtm_prepare && gtm_lock || return 2
            gtm_forward_exclude "$1" "$2"; local result=$?; gtm_unlock; return "$result";;
        # Server optimization. Status and plan only read; the others lock.
        # Profiles: LEVEL GOAL ("- -" for the saved one). Plan and apply take
        # comma-separated groups and optional key=value custom values; apply
        # also takes allow|deny for custom values worse than the original.
        optimize-status) (($#==0 || $#==2)) || return 2
            gtm_optimize_use_profile "${1:--}" "${2:--}" || return 2
            gtm_optimize_status;;
        optimize-plan) (($#>=3)) || return 2
            gtm_optimize_use_profile "$1" "$2" && gtm_optimize_custom "${@:4}" || return 2
            local -a groups=(); IFS=, read -r -a groups <<< "$3"
            ((${#groups[@]} <= 5)) || return 2
            gtm_optimize_plan "${groups[@]}";;
        optimize-apply|optimize-undo|optimize-remove)
            local -a groups=()
            case $operation in
                optimize-apply) (($#>=4)) && [[ $4 =~ ^(allow|deny)$ ]] || return 2
                    gtm_optimize_use_profile "$1" "$2" && gtm_optimize_custom "${@:5}" || return 2
                    IFS=, read -r -a groups <<< "$3"
                    ((${#groups[@]} <= 5)) && gtm_optimize_groups_valid "${groups[@]}" || return 2
                    GTM_OPT_ALLOW_WORSE=0; [[ $4 != allow ]] || GTM_OPT_ALLOW_WORSE=1;;
                optimize-undo) (($#==0)) || return 2;;
                *) (($#==1)) || return 2;;
            esac
            # The panel previews the change first; this call is the confirmation.
            gtm_prepare && gtm_lock || return 2
            case $operation in
                optimize-apply) gtm_optimize_apply "${groups[@]}";;
                optimize-undo) gtm_optimize_undo;;
                *) gtm_optimize_remove "$1";;
            esac
            local result=$?; gtm_unlock; return "$result";;
        config-render) (($#==0)) && gtm_config_render;;
        doctor) (($#==0)) && gtm_doctor;;
        install)
            (($#>0 && $#<=8)) && gtm_prepare || return 2
            for component in "$@"; do
                case $component in iptables|nftables|conntrack|haproxy|realm|frp|rathole|backhaul|gost) ;; *) return 2;; esac
            done
            # Explicit --api install authorizes these specific packages. No service
            # is enabled by this boundary; engine units are created only on apply.
            gtm_lock || return 1
            local installed=0
            gtm_install_components "$@" || installed=$?
            gtm_unlock; return "$installed";;
        gre-create) (($#==5 || $#==6)) && gtm_prepare && gtm_lock || return 2
            gtm_link_create "$@"; local result=$?; gtm_unlock; return "$result";;
        # GRE edits, bulk create and before-change snapshots; see src/link_edit.sh.
        gre-update) (($#==4)) && gtm_prepare && gtm_lock || return 2
            gtm_link_update "$@"; local result=$?; gtm_unlock; return "$result";;
        gre-options) (($#==3)) && gtm_prepare && gtm_lock || return 2
            gtm_link_options "$@"; local result=$?; gtm_unlock; return "$result";;
        gre-create-many) (($#==0)) && gtm_prepare && gtm_lock || return 2
            gtm_link_create_many; local result=$?; gtm_unlock; return "$result";;
        gre-history) (($#==0)) || return 2; gtm_gre_history;;
        gre-restore) (($#==1)) && gtm_prepare && gtm_lock || return 2
            gtm_gre_restore "$1"; local result=$?; gtm_unlock; return "$result";;
        gre-delete) (($#==1)) && gtm_prepare && gtm_lock || return 2
            gtm_link_delete "$1"; local result=$?; gtm_unlock; return "$result";;
        reverse-create) (($#==0)) && gtm_api_reverse;;
        reverse-delete) (($#==1)) && gtm_prepare && gtm_lock || return 2
            gtm_reverse_remove "$1"; local result=$?; gtm_unlock; return "$result";;
        # Reverse edits and before-change copies; see src/reverse_edit.sh.
        reverse-update) (($#==2)) && gtm_api_reverse_update "$@";;
        reverse-restore) (($#==1)) && gtm_prepare && gtm_lock || return 2
            gtm_reverse_restore "$1"; local result=$?; gtm_unlock; return "$result";;
        *) gtm_error 'Unknown API operation.'; return 2;;
    esac
}
