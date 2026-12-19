#!/usr/bin/env bash
# File-transaction fixture only: a private mount shadows /usr/local/bin.
# No downloaded binary is executed and no host service is contacted.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${GTM_COMPONENT_TEST_MOUNT:-0} != 1 ]]; then
    exec unshare -m env GTM_COMPONENT_TEST_MOUNT=1 bash "$0"
fi
mount --make-rprivate /
test_dir=$(mktemp -d /tmp/gtm-component-test.XXXXXX)
mkdir "$test_dir/bin" "$test_dir/source" "$test_dir/config"
mount --bind "$test_dir/bin" /usr/local/bin
cleanup() {
    local status=$?
    if mountpoint -q "$test_dir/config/engine-backups"; then
        umount "$test_dir/config/engine-backups" || return 1
    fi
    umount /usr/local/bin || return 1
    [[ $test_dir == /tmp/gtm-component-test.* && -d $test_dir && ! -L $test_dir ]] || return 1
    find "$test_dir" -mindepth 1 -depth -delete
    rmdir "$test_dir"
    return "$status"
}
trap cleanup EXIT
source ./gre.sh
GTM_CONFIG_DIR="$test_dir/config"; gtm_paths
printf old-realm > /usr/local/bin/realm
printf old-frpc > /usr/local/bin/frpc
printf new-realm > "$test_dir/source/realm"
printf new-frpc > "$test_dir/source/frpc"
gtm_component_publish "$test_dir/source" realm frpc
[[ $(cat /usr/local/bin/realm) == new-realm && $(cat /usr/local/bin/frpc) == new-frpc ]]
backup=("$GTM_CONFIG_DIR"/engine-backups/update.*/realm)
[[ ${#backup[@]} == 1 && $(cat "${backup[0]}") == old-realm ]]

# Every requested binary must stage before any target changes.
printf should-not-publish > "$test_dir/source/realm"
if gtm_component_publish "$test_dir/source" realm frps; then exit 1; fi
[[ $(cat /usr/local/bin/realm) == new-realm ]]

# Failure publishing the second binary restores the first and removes candidates.
printf newer-frpc > "$test_dir/source/frpc"
printf new-frps > "$test_dir/source/frps"
mv() { [[ ${*: -1} != /usr/local/bin/frps ]] && command mv "$@"; }
if gtm_component_publish "$test_dir/source" frpc frps; then exit 1; fi
[[ $(cat /usr/local/bin/frpc) == new-frpc && ! -e /usr/local/bin/frps ]]
if compgen -G '/usr/local/bin/.gtm-engine-*.tmp' >/dev/null; then exit 1; fi
printf 'PASS: pinned engine staging, retained backup and failed-pair publication recovery.\n'

unset -f mv
GTM_RUN_DIR="$test_dir/run"
export PATH="/usr/local/bin:$PATH"
for file in frpc frps; do
    printf '#!/bin/bash\nif [[ $1 == verify ]]; then ! grep -q NEW_ONLY "$3"; else echo 0.71.1; fi\n' > "/usr/local/bin/$file"
    printf '#!/bin/bash\nif [[ $1 == verify ]]; then ! grep -q INVALID "$3"; else echo 0.72.1; fi\n' > "$test_dir/source/$file"
    chmod 755 "/usr/local/bin/$file" "$test_dir/source/$file"
done
printf INVALID > "$GTM_CONFIG_DIR/gtm-frp-destination-lab.toml"
if GTM_PREVIOUS_VERSION=0.71.1 gtm_component_publish "$test_dir/source" frpc frps; then exit 1; fi
[[ $(frpc --version) == 0.71.1 ]]
printf valid > "$GTM_CONFIG_DIR/gtm-frp-destination-lab.toml"
GTM_PREVIOUS_VERSION=0.71.1 gtm_component_publish "$test_dir/source" frpc frps
revision=$(gtm_component_history | cut -f4)
[[ ${#revision} == 64 && $(frps --version) == 0.72.1 ]]
if gtm_component_rollback frp "$(printf '%064d' 0)"; then exit 1; fi
printf '# changed\n' >> /usr/local/bin/frpc
if gtm_component_rollback frp "$revision"; then exit 1; fi
cp "$test_dir/source/frpc" /usr/local/bin/frpc
printf NEW_ONLY > "$GTM_CONFIG_DIR/gtm-frp-entrance-lab.toml"
if gtm_component_rollback frp "$revision"; then exit 1; fi
[[ $(frpc --version) == 0.72.1 && $(frps --version) == 0.72.1 ]]
printf valid > "$GTM_CONFIG_DIR/gtm-frp-entrance-lab.toml"
mount --bind "$GTM_CONFIG_DIR/engine-backups" "$GTM_CONFIG_DIR/engine-backups"
mount -o remount,bind,noexec "$GTM_CONFIG_DIR/engine-backups"
gtm_component_rollback frp "$revision"
umount "$GTM_CONFIG_DIR/engine-backups"
[[ $(frps --version) == 0.71.1 && $(frpc --version) == 0.71.1 && -z $(gtm_component_history) ]]
if gtm_component_rollback frp "$revision"; then exit 1; fi
printf 'PASS: FRP configuration checks, stale and changed files rejected, single-use paired rollback.\n'
