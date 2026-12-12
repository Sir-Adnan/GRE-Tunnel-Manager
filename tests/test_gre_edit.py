"""GRE editing, inner networks, before-change snapshots, restore and bulk create.

Every test runs the generated engine against a temporary directory with
systemctl and ip replaced by recorders; no host networking is touched.
"""
import shlex
import tempfile
import unittest
from pathlib import Path

from test_manager import ROOT, bash, record

MOCKS = r'''
GTM_SERVICE_DIR=$GTM_CONFIG_DIR/units; GTM_RUN_DIR=$GTM_CONFIG_DIR; GTM_STATE=$GTM_CONFIG_DIR/connections.tsv
mkdir -p "$GTM_SERVICE_DIR"
CALLS=$GTM_CONFIG_DIR/calls
gtm_local_address() { [[ $1 != 192.0.2.99 ]]; }
systemctl() {
    printf 'systemctl %s\n' "$*" >> "$CALLS"
    case $1 in
        is-active) [[ -f $GTM_CONFIG_DIR/active ]];;
        restart|enable) [[ ! -f $GTM_CONFIG_DIR/fail-start ]];;
        *) return 0;;
    esac
}
modprobe() { printf 'modprobe %s\n' "$*" >> "$CALLS"; [[ ! -f $GTM_CONFIG_DIR/no-fou ]]; }
ip() {
    printf 'ip %s\n' "$*" >> "$CALLS"
    case "$*" in
        "fou show") [[ ! -f $GTM_CONFIG_DIR/no-fou ]];;
        "-o -4 address show") [[ ! -f $GTM_CONFIG_DIR/host-addresses ]] || cat "$GTM_CONFIG_DIR/host-addresses";;
        "link show"*) return 1;;
        *) return 0;;
    esac
}
'''


class GREEditTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / '.work')
        self.folder = Path(self.directory.name)
        self.units = self.folder / 'units'

    def tearDown(self):
        self.directory.cleanup()

    def run_engine(self, code, stdin=None):
        return bash('GTM_CONFIG_DIR=' + shlex.quote(self.folder.as_posix()) + '\n' + MOCKS + code, stdin)

    def calls(self):
        path = self.folder / 'calls'
        return path.read_text() if path.exists() else ''

    def unit(self, tid):
        return (self.units / f'gre-tun-{tid}.service').read_text()

    def snapshots(self):
        directory = self.folder / 'backups' / 'gre'
        return sorted(p.name for p in directory.glob('*.service')) if directory.exists() else []

    def name_unit(self, tid, name):
        result = self.run_engine(f'h=$(sha256sum "$GTM_SERVICE_DIR/gre-tun-{tid}.service"); '
                                 f'printf "gre-tun-{tid}\\t%s\\t{name}\\n" "${{h%% *}}" > "$GTM_CONFIG_DIR/resource-names.tsv"')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_custom_inner_network_is_rendered_validated_and_kept_unique(self):
        result = self.run_engine('gtm_link_create 10 iran 203.0.113.20 192.0.2.10 1400 172.16.5.0')
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.unit(10)
        self.assertIn('ExecStart=/sbin/ip addr add 172.16.5.2/30 dev gre-out-10', text)
        self.assertIn('fd00:10::2/64', text)
        self.assertIn('Peer: 172.16.5.1.', result.stdout)
        # The default is unchanged for peers on older releases.
        result = self.run_engine('gtm_link_create 11 kharej 203.0.113.21 192.0.2.10 1400')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('10.0.11.1/30', self.unit(11))
        for inner in ['172.16.5.1', '8.8.8.0', '172.32.0.0', '10.0.11.0']:
            result = self.run_engine(f'gtm_link_create 12 iran 203.0.113.22 192.0.2.10 1400 {inner}')
            self.assertNotEqual(result.returncode, 0, inner)
        self.assertIn('GRE 11 already uses the inner network 10.0.11.0/30', result.stderr)
        (self.folder / 'host-addresses').write_text('5: docker0    inet 192.168.40.1/30 brd 192.168.40.3 scope global docker0\\       valid_lft forever\n')
        result = self.run_engine('gtm_link_create 12 iran 203.0.113.22 192.0.2.10 1400 192.168.40.0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('already has 192.168.40.1', result.stderr)
        self.assertFalse((self.units / 'gre-tun-12.service').exists())
        result = self.run_engine('gtm_gre_inner 10 && printf "%s %s %s" "$G_INNER" "$G_INNER_LOCAL" "$G_INNER_PEER"')
        self.assertEqual(result.stdout, '172.16.5.0 172.16.5.2 172.16.5.1')

    def test_mtu_change_is_live_keeps_the_name_and_saves_the_previous_unit(self):
        self.assertEqual(self.run_engine('gtm_link_create 7 iran 203.0.113.20 192.0.2.10 1476 2>/dev/null; gtm_link_create 7 iran 203.0.113.20 192.0.2.10 1430').returncode, 0)
        before = self.unit(7)
        self.name_unit(7, 'Frankfurt')
        (self.folder / 'active').touch()
        (self.folder / 'calls').unlink()
        result = self.run_engine('gtm_link_update 7 203.0.113.20 192.0.2.10 1380')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.unit(7), before.replace('mtu 1430', 'mtu 1380'))
        self.assertIn('ip link set dev gre-out-7 mtu 1380', self.calls())
        self.assertNotIn('restart', self.calls())
        self.assertIn('Change the other server the same way.', result.stdout)
        snapshots = self.snapshots()
        self.assertEqual(len(snapshots), 1)
        self.assertRegex(snapshots[0], r'-gre-tun-7-update\.service$')
        saved = (self.folder / 'backups' / 'gre' / snapshots[0]).read_text()
        self.assertEqual(saved, '# GTM display name: Frankfurt\n' + before)
        self.assertEqual(self.run_engine('gtm_metadata_name gre-tun-7').stdout, 'Frankfurt')
        # Same settings: nothing written, no snapshot.
        result = self.run_engine('gtm_link_update 7 203.0.113.20 192.0.2.10 1380')
        self.assertIn('already has these settings', result.stdout)
        self.assertEqual(len(self.snapshots()), 1)

    def test_endpoint_change_restarts_and_rejects_unsafe_values(self):
        self.assertEqual(self.run_engine('gtm_link_create 7 kharej 203.0.113.20 192.0.2.10 1430').returncode, 0)
        (self.folder / 'active').touch()
        result = self.run_engine('gtm_link_update 7 203.0.113.44 192.0.2.10 1430')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('remote 203.0.113.44 local 192.0.2.10 ttl 255 key 7', self.unit(7))
        self.assertIn('systemctl restart gre-tun-7', self.calls())
        before = self.unit(7)
        for args in ['2001:db8::1 192.0.2.10 1430', '203.0.113.44 192.0.2.99 1430', '203.0.113.44 192.0.2.10 1500',
                     '203.0.113.44 192.0.2.10 1279', '192.0.2.10 192.0.2.10 1430', '203.0.113.44 192.0.2.10 $(id)']:
            result = self.run_engine('gtm_link_update 7 ' + args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertEqual(self.unit(7), before, args)
        # A tunnel that does not come back with the new endpoints is put back.
        (self.folder / 'fail-start').touch()
        result = self.run_engine('gtm_link_update 7 203.0.113.55 192.0.2.10 1430')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.unit(7), before)
        self.assertIn('previous settings were put back', result.stderr)

    def test_deleted_tunnel_is_listed_and_restored_with_its_name(self):
        self.assertEqual(self.run_engine('gtm_link_create 9 iran 203.0.113.20 192.0.2.10 1400 172.20.0.8').returncode, 0)
        before = self.unit(9)
        self.name_unit(9, 'Istanbul 2')
        self.assertEqual(self.run_engine('gtm_link_delete 9 >/dev/null').returncode, 0)
        self.assertFalse((self.units / 'gre-tun-9.service').exists())
        result = self.run_engine('gtm_api gre-history')
        self.assertEqual(result.returncode, 0, result.stderr)
        fields = result.stdout.strip().split('\t')
        self.assertEqual(fields[0], 'point')
        self.assertEqual(fields[2:], ['9', 'delete', 'iran', '203.0.113.20', '192.0.2.10', '1400', '172.20.0.8', 'absent', 'Istanbul 2'])
        result = self.run_engine('gtm_gre_restore ' + shlex.quote(fields[1]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.unit(9), before)
        self.assertIn('systemctl enable --now gre-tun-9', self.calls())
        self.assertEqual(self.run_engine('gtm_metadata_name gre-tun-9').stdout, 'Istanbul 2')
        self.assertIn('\tsame\t', self.run_engine('gtm_gre_history').stdout)

    def test_restore_over_a_changed_tunnel_saves_it_first(self):
        self.assertEqual(self.run_engine('gtm_link_create 4 kharej 203.0.113.20 192.0.2.10 1430').returncode, 0)
        original = self.unit(4)
        self.assertEqual(self.run_engine('gtm_link_update 4 203.0.113.20 192.0.2.10 1300').returncode, 0)
        changed = self.unit(4)
        point = self.snapshots()[0]
        result = self.run_engine('gtm_gre_restore ' + point)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.unit(4), original)
        restore = [name for name in self.snapshots() if name.endswith('-restore.service')]
        self.assertEqual(len(restore), 1)
        self.assertEqual((self.folder / 'backups' / 'gre' / restore[0]).read_text(), '# GTM display name: -\n' + changed)
        for name in ['../../etc/passwd', '20260101T000000-1-gre-tun-4-update.service', 'x']:
            self.assertNotEqual(self.run_engine('gtm_gre_restore ' + shlex.quote(name)).returncode, 0, name)
        # Snapshots from an address no longer on this server are refused.
        (self.folder / 'backups' / 'gre' / point).write_text('# GTM display name: -\n' + original.replace('local 192.0.2.10', 'local 192.0.2.99'))
        result = self.run_engine('gtm_gre_restore ' + point)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('192.0.2.99 is not on this server', result.stderr)

    def test_snapshots_are_pruned_to_the_newest(self):
        self.assertEqual(self.run_engine('gtm_link_create 4 kharej 203.0.113.20 192.0.2.10 1430').returncode, 0)
        result = self.run_engine('GTM_GRE_SNAPSHOTS_MAX=3\nfor mtu in 1401 1402 1403 1404 1405; do gtm_link_update 4 203.0.113.20 192.0.2.10 "$mtu" >/dev/null || exit 1; done')
        self.assertEqual(result.returncode, 0, result.stderr)
        snapshots = self.snapshots()
        self.assertEqual(len(snapshots), 3)
        saved = [(self.folder / 'backups' / 'gre' / name).read_text() for name in snapshots]
        self.assertTrue(all('mtu 1430' not in text for text in saved))
        self.assertIn('mtu 1404', saved[-1])

    def test_bulk_create_checks_every_row_first_and_reports_each(self):
        rows = '1\tiran\t203.0.113.1\t192.0.2.10\t1400\n2\tiran\t203.0.113.2\t192.0.2.10\t1400\t172.16.9.0\n'
        result = self.run_engine('gtm_link_create_many', rows + '1\tiran\t203.0.113.3\t192.0.2.10\t1400\n')
        self.assertEqual(result.returncode, 2)
        self.assertIn('appears twice', result.stderr)
        self.assertEqual(list(self.units.glob('*.service')), [])
        result = self.run_engine('gtm_link_create_many', '1\tiran\t203.0.113.1\t192.0.2.10\t1400\t;id\n')
        self.assertEqual(result.returncode, 2)
        result = self.run_engine('gtm_link_create_many', rows + '3\tiran\t203.0.113.3\t192.0.2.10\t1400\t10.0.1.0\n')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.splitlines(), ['result\tgre-tun-1\tdone', 'result\tgre-tun-2\tdone', 'result\tgre-tun-3\tfailed'])
        self.assertIn('172.16.9.2/30', self.unit(2))
        too_many = ''.join(f'{i}\tiran\t203.0.113.{i}\t192.0.2.10\t1400\n' for i in range(10, 43))
        self.assertEqual(self.run_engine('gtm_link_create_many', too_many).returncode, 2)

    def test_dependents_follow_a_custom_inner_network(self):
        self.assertEqual(self.run_engine('gtm_link_create 5 iran 203.0.113.20 192.0.2.10 1400 172.16.5.0').returncode, 0)
        (self.folder / 'connections.tsv').write_text(record(targets='172.16.5.1:443@1') + '\n' + record(id='F000002', port='444', targets='10.0.5.1:443@1') + '\n')
        result = self.run_engine('gtm_link_dependents 5 && printf "%s\\n" "${GTM_DEPENDENTS[@]}"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'F000001 / Example service / address')

    def test_api_boundary_accepts_only_closed_arguments(self):
        for operation in ['gre-update 1 2 3', 'gre-update 1 2 3 4 5', 'gre-restore', 'gre-history x', 'gre-create-many x', 'gre-create 1 2 3 4 5 6 7']:
            result = self.run_engine('gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }\ngtm_api ' + operation)
            self.assertEqual(result.returncode, 2, operation)

    def test_paired_mtu_change_proves_each_step(self):
        """pair-check-mtu/pair-apply-mtu: a revision bound to the unit and MTU,
        a fingerprint that lets confirm and undo prove nothing changed since."""
        locks = 'gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }\n'
        result = self.run_engine('gtm_link_create 10 iran 203.0.113.20 192.0.2.10 1400')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.name_unit(10, 'Istanbul')
        # The current MTU must be the one the Controller saw.
        self.assertNotEqual(self.run_engine(locks + 'gtm_api pair-check-mtu 10 1380 1430').returncode, 0)
        self.assertNotEqual(self.run_engine(locks + 'gtm_api pair-check-mtu 10 1500 1400').returncode, 0)
        check = self.run_engine(locks + 'gtm_api pair-check-mtu 10 1380 1400')
        self.assertEqual(check.returncode, 0, check.stderr)
        revision = check.stdout.strip()
        self.assertRegex(revision, '^[a-f0-9]{64}$')
        stale = self.run_engine(locks + 'gtm_api pair-apply-mtu ' + 'f' * 64 + ' 10 1380 1400')
        self.assertEqual(stale.returncode, 75)
        self.assertIn('mtu 1400', self.unit(10))
        apply = self.run_engine(locks + f'touch "$GTM_CONFIG_DIR/active"; gtm_api pair-apply-mtu {revision} 10 1380 1400')
        self.assertEqual(apply.returncode, 0, apply.stderr)
        fingerprint = apply.stdout.strip()
        self.assertIn('mtu 1380', self.unit(10))
        self.assertIn('ip link set dev gre-out-10 mtu 1380', self.calls())
        self.assertIn('Istanbul', (self.folder / 'resource-names.tsv').read_text())
        # Confirm: checking the undo gives the fingerprint while nothing changed.
        confirm = self.run_engine(locks + 'gtm_api pair-check-mtu 10 1400 1380')
        self.assertEqual(confirm.stdout.strip(), fingerprint)
        # Undo with that fingerprint puts the old MTU back.
        undo = self.run_engine(locks + f'touch "$GTM_CONFIG_DIR/active"; gtm_api pair-apply-mtu {fingerprint} 10 1400 1380')
        self.assertEqual(undo.returncode, 0, undo.stderr)
        self.assertIn('mtu 1400', self.unit(10))
        # The end that already has the MTU only proves it and changes nothing.
        before = self.unit(10)
        same = self.run_engine(locks + 'gtm_api pair-check-mtu 10 1400 1400')
        keep = self.run_engine(locks + f'gtm_api pair-apply-mtu {same.stdout.strip()} 10 1400 1400')
        self.assertEqual(keep.returncode, 0, keep.stderr)
        self.assertEqual(self.unit(10), before)
        for operation in ['pair-check-mtu 10 1380', 'pair-apply-mtu x 10 1380']:
            self.assertNotEqual(self.run_engine(locks + 'gtm_api ' + operation).returncode, 0, operation)


if __name__ == '__main__':
    unittest.main()
