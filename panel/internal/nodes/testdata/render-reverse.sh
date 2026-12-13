#!/usr/bin/env bash
# Renders one end of a paired reverse tunnel exactly as the engine would.
# Usage: render-reverse.sh ENGINE_SCRIPT DIR < settings-line; prints the configuration's path.
set -euo pipefail
script=$1 dir=$2
export GTM_CONFIG_DIR=$dir GTM_RUN_DIR=$dir GTM_SERVICE_DIR=$dir
# shellcheck source=/dev/null
source "$script"
gtm_paths
IFS= read -r line
case ${line%%$'\t'*} in
    frp) gtm_pair_frp_parse <<< "$line"; id="gtm-frp-$P_ROLE-$P_NAME";;
    *) gtm_pair_reverse_parse <<< "$line"; id="gtm-$P_ENGINE-$P_ROLE-$P_NAME";;
esac
config="$dir/$id.toml"
case $id in
    gtm-frp-*) gtm_frp_render > "$config";;
    gtm-gost-*) config="$dir/$id.yaml"; gtm_gost_render > "$config";;
    gtm-backhaul-*) ! gtm_backhaul_tls || gtm_backhaul_certificate "$dir/$id.crt" "$dir/$id.key"; gtm_backhaul_render > "$config";;
    gtm-rathole-*) ! gtm_rathole_tls || gtm_rathole_tls_files "$dir" "$id"; gtm_rathole_render > "$config";;
esac
printf '%s\n' "$config"
