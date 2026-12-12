"""Generated artifacts and same-second ordering, tested in fresh Bash processes."""
import os
from pathlib import Path
import shlex
import tempfile
import unittest

from test_manager import ROOT, bash, record
from test_advanced import paths


class ReliabilityTests(unittest.TestCase):
    def test_generated_runner_initializes_range_and_dns_limits_in_a_fresh_process(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            (folder / 'connections.tsv').write_text(record(port='2000-2999', targets='203.0.113.20:443@1') + '\n')
            result = bash(paths(folder) + r'''
GTM_RUNTIME=$GTM_CONFIG_DIR/apply.sh
systemctl() { :; }; gtm_root() { :; }
gtm_kernel_apply() { gtm_load_records && [[ $GTM_SPAN_MAX == 4096 && $GTM_DNS_MAX == 16 && $GTM_DNS_UNIT == gre-manager-dns ]]; }
gtm_install_runner || exit 10
env -i PATH="$PATH" bash "$GTM_RUNTIME" || exit 11
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_boot_reconciler_recreates_the_haproxy_socket_directory(self):
        # /run is empty after a reboot; without this directory every HAProxy
        # relay fails to bind its statistics socket.
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            (folder / 'connections.tsv').write_text(record(port='443', targets='203.0.113.20:443@1') + '\n')
            result = bash(paths(folder) + r'''
GTM_RUNTIME=$GTM_CONFIG_DIR/apply.sh
systemctl() { :; }; gtm_root() { :; }
gtm_kernel_apply() { :; }
GTM_RUN_DIR=$GTM_CONFIG_DIR/run
gtm_install_runner || exit 10
rm -rf "$GTM_RUN_DIR"
env -i PATH="$PATH" bash "$GTM_RUNTIME" || exit 11
[[ -d $GTM_RUN_DIR/haproxy ]] || exit 12
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_same_second_history_and_pruning_use_actual_write_order(self):
        # Legacy names need a filesystem with subsecond mtimes; DrvFS may round
        # explicit utime calls to seconds. New points do not depend on mtimes.
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            backups = folder / 'backups'
            backups.mkdir()
            older = backups / '20261106T120000-900-32000.tsv'
            newer = backups / '20261106T120000-900-1.tsv'
            for file in (older, newer):
                file.write_text('# point\n')
            os.utime(older, ns=(1793966400000000000, 1793966400000000000))
            os.utime(newer, ns=(1793966400100000000, 1793966400100000000))
            result = bash(paths(folder) + 'gtm_history_points\nGTM_RESTORE_POINTS=1; gtm_prune_restore_points\n')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.splitlines()[0], newer.as_posix())
            self.assertTrue(newer.exists())
            self.assertFalse(older.exists())

    def test_new_restore_point_order_survives_coarse_mtimes_and_a_clock_step(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            result = bash(paths(folder) + r'''
printf '1793966400900000000\n' > "$GTM_CONFIG_DIR/restore-counter"
date() { if [[ $1 == +%s%N ]]; then printf '1793966400100000000\n'; else command date "$@"; fi; }
first=$(gtm_restore_point_path) || exit 10
second=$(gtm_restore_point_path) || exit 11
printf '# one\n' > "$first"; printf '# two\n' > "$second"
touch -t 202611061200.00 "$first" "$second"
[[ $first != "$second" && $(gtm_history_points | head -n 1) == "$second" ]] || exit 12
GTM_RESTORE_POINTS=1; gtm_prune_restore_points
[[ ! -e $first && -f $second ]] || exit 13
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_invalid_segments_of_owned_tcp_flows_are_dropped_before_the_local_stack(self):
        # Out-of-window segments skip NAT; without these drops the server's own
        # stack answered them with a reset that closed live flows (fixed in v1.8.0).
        wildcard = record(bind='0.0.0.0', protocol='both', strategy='source', interface='eth1',
                          targets='10.0.6.1:1717@1,10.0.7.1:1717@1')
        result = bash('GTM_RECORDS=(' + shlex.quote(wildcard) + ')\ngtm_nft_render')
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertIn('add chain inet gre_manager gtm_invalid { type filter hook prerouting priority -150; policy accept; }', out)
        self.assertEqual(out.count('add rule inet gre_manager gtm_invalid meta nfproto ipv4 fib daddr type local iifname "eth1" '
                                   'tcp dport 443 ct state invalid counter drop comment "gtm-F000001"\n'), 1, out)
        for target in ('10.0.6.1', '10.0.7.1'):
            self.assertEqual(out.count(f'add rule inet gre_manager gtm_invalid meta l4proto tcp ip saddr {target} tcp sport 1717 '
                                       'ct state invalid counter drop comment "gtm-F000001"\n'), 1, out)
        # UDP has no window to fall out of; no UDP rule is added.
        self.assertNotIn('gtm_invalid meta l4proto udp', out)
        self.assertNotIn('gtm_invalid udp', out)
        explicit = bash('GTM_RECORDS=(' + shlex.quote(record(port='2000-2999', targets='203.0.113.20:3000-3999@1')) + ')\ngtm_nft_render')
        self.assertIn('gtm_invalid ip daddr 192.0.2.10 tcp dport 2000-2999 ct state invalid counter drop', explicit.stdout)
        self.assertIn('gtm_invalid meta l4proto tcp ip saddr 203.0.113.20 tcp sport 3000-3999 ct state invalid counter drop', explicit.stdout)
        udp = bash('GTM_RECORDS=(' + shlex.quote(record(protocol='udp')) + ')\ngtm_nft_render')
        self.assertNotIn('add rule inet gre_manager gtm_invalid', udp.stdout)
        ipt = bash('IFS= read -r line\ngtm_record_validate "$line" || exit 41\nGTM_RECORDS=("$line")\ngtm_iptables_render 4 mangle',
                   record('iptables', bind='0.0.0.0', strategy='random', targets='203.0.113.20:443@1,203.0.113.21:443@1') + '\n')
        self.assertEqual(ipt.returncode, 0, ipt.stderr)
        self.assertIn(':GTM_INV - [0:0]\n-F GTM_INV\n', ipt.stdout)
        self.assertEqual(ipt.stdout.count('-A GTM_INV -m addrtype --dst-type LOCAL -p tcp --dport 443 -m conntrack --ctstate INVALID '
                                          '-m comment --comment gtm-F000001 -j DROP\n'), 1, ipt.stdout)
        for target in ('203.0.113.20', '203.0.113.21'):
            self.assertIn(f'-A GTM_INV -p tcp -s {target} --sport 443 -m conntrack --ctstate INVALID -m comment --comment gtm-F000001 -j DROP\n', ipt.stdout)

    def test_rule_refresh_after_an_update_rewrites_the_boot_reconciler_once(self):
        # The reconciler is a snapshot of the engine that last saved a change;
        # a refresh by a newer engine must rewrite it, and only then.
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            result = bash(paths(folder) + r'''
GTM_RUNTIME=$GTM_CONFIG_DIR/lib/apply.sh
systemctl() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/systemctl"; }
gtm_kernel_apply() { printf 'applied\n' >> "$GTM_CONFIG_DIR/applied"; }
gtm_prepare() { :; }
gtm_runner_current || exit 10
mkdir -p "${GTM_RUNTIME%/*}"
printf '#!/usr/bin/env bash\ndeclare -- GTM_VERSION="1.0.0"\n' > "$GTM_RUNTIME"
gtm_runner_current && exit 11
gtm_api kernel-refresh > /dev/null || exit 12
gtm_runner_current || exit 13
grep -q 'gtm_nft_invalid' "$GTM_RUNTIME" || exit 14
[[ $(grep -c daemon-reload "$GTM_CONFIG_DIR/systemctl") == 1 ]] || exit 15
gtm_api kernel-refresh > /dev/null || exit 16
[[ $(grep -c daemon-reload "$GTM_CONFIG_DIR/systemctl") == 1 && $(wc -l < "$GTM_CONFIG_DIR/applied") == 2 ]] || exit 17
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_nft_chain_uses_a_non_keyword_identifier_everywhere(self):
        result = bash('GTM_RECORDS=(' + shlex.quote(record()) + ')\ngtm_nft_render')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('add chain inet gre_manager gtm_mss {', result.stdout)
        self.assertIn('add rule inet gre_manager gtm_mss ', result.stdout)
        self.assertNotIn('inet gre_manager mss ', result.stdout)
        self.assertNotIn('inet gre_manager "mss" ', result.stdout)
