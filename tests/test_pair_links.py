"""Changes to one end of a paired tunnel: check, apply, verify and undo.

The generated engine runs against a temporary directory with the recorders of
test_reverse_edit (a service starts unless its configuration holds the port in
the fail-port file); ip is a recorder too, so no host networking is touched.
"""
import re
import shlex
import tempfile
import unittest
from pathlib import Path

from test_manager import ROOT, bash, record
from test_reverse_edit import MOCKS, spec

IP = r'''
ip() {
    case "$*" in
        "link show"*|"-o -4 address show") return 1;;
        *) return 0;;
    esac
}
modprobe() { return 0; }
'''
DE = 'gtm-backhaul-entrance-de'


class PairLinkTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / '.work')
        self.addCleanup(self.directory.cleanup)
        self.folder = Path(self.directory.name)

    def engine(self, code, stdin=''):
        return bash('GTM_CONFIG_DIR=' + shlex.quote(self.folder.as_posix()) + '\n' + MOCKS + IP + code, stdin)

    def ok(self, code, stdin=''):
        result = self.engine(code, stdin)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def check(self, change, stdin=''):
        return self.ok('gtm_api pair-check-link ' + change, stdin).split('\n')[-2]

    def apply(self, change, stdin=''):
        """(STATE, digest) of a change that was checked first."""
        out = self.ok(f'gtm_api pair-apply-link {self.check(change, stdin)} {change}', stdin)
        state, digest = re.search(r'^keep (\S+)\n([a-f0-9]{64})\n\Z', out, re.M).groups()
        return state, digest

    def on(self, unit):
        return (self.folder / 'on' / unit).exists(), (self.folder / 'boot' / unit).exists()

    def text(self, name):
        return (self.folder / name).read_text()

    def test_update_is_verified_and_undone(self):
        self.ok('gtm_api reverse-create', spec())
        self.ok(f'gtm_api pair-name {DE}', 'Frankfurt\n')
        before = self.text(DE + '.toml')
        state, digest = self.apply('update ' + DE, spec(control=7100, token='b' * 32))
        self.assertRegex(state, rf'-{DE}-update,1,1$')
        self.assertIn(':7100"', self.text(DE + '.toml'))
        self.assertEqual(self.ok(f'gtm_metadata_name {DE}'), 'Frankfurt')
        self.ok(f'gtm_api pair-verify-link update {DE} {digest}')
        self.ok(f'gtm_api pair-undo-link update {DE} {digest} {state}')
        self.assertEqual(self.text(DE + '.toml'), before)
        self.assertEqual(self.on(DE), (True, True))
        self.assertEqual(self.ok(f'gtm_metadata_name {DE}'), 'Frankfurt')

    def test_engine_change_is_undone_to_the_old_instance(self):
        self.ok('gtm_api reverse-create', spec())
        new = 'gtm-gost-entrance-de'
        state, digest = self.apply('update ' + DE, spec(engine='gost', transport='mwss'))
        self.assertTrue((self.folder / f'{new}.yaml').exists())
        self.assertNotEqual(self.engine(f'gtm_api pair-verify-link update {DE} {digest}').returncode, 0)
        self.ok(f'gtm_api pair-verify-link update {new} {digest}')
        self.ok(f'gtm_api pair-undo-link update {new} {digest} {state}')
        self.assertFalse((self.folder / f'{new}.yaml').exists())
        self.assertEqual(self.on(new), (False, False))
        self.assertEqual(self.on(DE), (True, True))

    def test_a_later_change_is_neither_confirmed_nor_undone(self):
        self.ok('gtm_api reverse-create', spec())
        state, digest = self.apply('update ' + DE, spec(control=7100))
        with (self.folder / f'{DE}.toml').open('a') as f:
            f.write('# edited by the operator\n')
        self.assertNotEqual(self.engine(f'gtm_api pair-verify-link update {DE} {digest}').returncode, 0)
        self.assertNotEqual(self.engine(f'gtm_api pair-undo-link update {DE} {digest} {state}').returncode, 0)
        self.assertIn('# edited by the operator', self.text(DE + '.toml'))

    def test_refused_before_and_kept_after_a_failed_start(self):
        self.ok('gtm_api reverse-create', spec())
        line = spec(control=7999)
        revision = self.check('update ' + DE, line)
        stale = self.engine(f'gtm_api pair-apply-link {"0" * 64} update {DE}', line)
        self.assertEqual(stale.returncode, 75)
        (self.folder / 'fail-port').write_text('7999')
        before = self.text(DE + '.toml')
        failed = self.engine(f'gtm_api pair-apply-link {revision} update {DE}', line)
        self.assertEqual(failed.returncode, 76, failed.stderr)
        self.assertEqual(self.text(DE + '.toml'), before)
        self.assertEqual(self.on(DE), (True, True))
        for bad in [spec(name='other'), spec(role='destination'), spec(host='192.0.2.99'), spec(token='short')]:
            self.assertNotEqual(self.engine(f'gtm_api pair-check-link update {DE}', bad).returncode, 0, bad)

    def test_only_new_ports_must_be_free(self):
        self.ok('gtm_api reverse-create', spec())
        busy = 'gtm_port_available() { return 1; }\n'
        self.ok(busy + f'gtm_api pair-check-link update {DE}', spec(transport='wss'))
        self.assertNotEqual(self.engine(busy + f'gtm_api pair-check-link update {DE}', spec(control=7100)).returncode, 0)
        self.assertNotEqual(self.engine(busy + f'gtm_api pair-check-link update {DE}', spec(public=8443)).returncode, 0)

    def test_power_goes_back_to_how_the_end_ran(self):
        self.ok('gtm_api reverse-create', spec())
        state, digest = self.apply('off ' + DE)
        self.assertEqual((state, self.on(DE)), ('-,1,1', (False, False)))
        self.ok(f'gtm_api pair-verify-link off {DE} {digest}')
        # Turning off what is off already changes nothing, also when undone.
        again, proof = self.apply('off ' + DE)
        self.assertEqual((again, proof), ('-,0,0', digest))
        self.ok(f'gtm_api pair-undo-link off {DE} {proof} {again}')
        self.assertEqual(self.on(DE), (False, False))
        self.ok(f'gtm_api pair-undo-link off {DE} {digest} {state}')
        self.assertEqual(self.on(DE), (True, True))

    def test_delete_is_restored_and_a_missing_end_is_no_error(self):
        self.ok('gtm_api reverse-create', spec())
        before = self.text(DE + '.toml')
        state, digest = self.apply('delete ' + DE)
        self.assertFalse((self.folder / f'{DE}.toml').exists())
        self.ok(f'gtm_api pair-verify-link delete {DE} {digest}')
        gone, proof = self.apply('delete ' + DE)
        self.assertEqual((gone, proof), ('-,0,0', digest))
        self.ok(f'gtm_api pair-undo-link delete {DE} {digest} {state}')
        self.assertEqual(self.text(DE + '.toml'), before)
        self.assertEqual(self.on(DE), (True, True))

    def test_gre_update_delete_and_names(self):
        self.ok('gtm_link_create 7 iran 198.51.100.2 192.0.2.10 1430')
        unit = 'units/gre-tun-7.service'
        before = self.text(unit)
        self.ok('gtm_api pair-name gre-tun-7', 'Frankfurt exit\n')
        state, digest = self.apply('update gre-tun-7 iran 198.51.100.3 192.0.2.10 1380')
        self.assertIn('remote 198.51.100.3 local 192.0.2.10', self.text(unit))
        self.ok(f'gtm_api pair-undo-link update gre-tun-7 {digest} {state}')
        self.assertEqual(self.text(unit), before)
        self.assertEqual(self.ok('gtm_metadata_name gre-tun-7'), 'Frankfurt exit')
        # Unchanged settings and a new name alone make no copy.
        self.assertTrue(self.apply('update gre-tun-7 iran 198.51.100.2 192.0.2.10 1430')[0].startswith('-,'))
        self.assertTrue(self.apply('update gre-tun-7')[0].startswith('-,'))
        state, digest = self.apply('delete gre-tun-7')
        self.assertFalse((self.folder / unit).exists())
        self.ok(f'gtm_api pair-undo-link delete gre-tun-7 {digest} {state}')
        self.assertEqual(self.text(unit), before)
        for bad in ['update gre-tun-7 kharej 198.51.100.2 192.0.2.10 1430', 'update gre-tun-7 iran 2001:db8::2 192.0.2.10 1430',
                    'update gre-tun-7 iran 198.51.100.2 192.0.2.99 1430', 'update gre-tun-7 iran 198.51.100.2 192.0.2.10 1500',
                    'on gre-tun-9', 'update sshd', 'remove gre-tun-7']:
            self.assertNotEqual(self.engine('gtm_api pair-check-link ' + bad).returncode, 0, bad)

    def test_a_tunnel_that_carries_connections_is_not_deleted(self):
        self.ok('gtm_link_create 7 iran 198.51.100.2 192.0.2.10 1430')
        (self.folder / 'connections.tsv').write_text(record(targets='10.0.7.1:443@1') + '\n')
        self.assertNotEqual(self.engine('gtm_api pair-check-link delete gre-tun-7').returncode, 0)
        self.assertTrue((self.folder / 'units/gre-tun-7.service').exists())


if __name__ == '__main__':
    unittest.main()
