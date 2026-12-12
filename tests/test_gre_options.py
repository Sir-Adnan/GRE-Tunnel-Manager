"""GRE tunnel options: return route (real client IP) and GRE over UDP (FOU).

The generated engine runs against a temporary directory with systemctl and ip
replaced by recorders; no host networking is touched. Kernel behavior is
covered by tests/linux_namespace.sh.
"""
import shlex
import tempfile
import unittest
from pathlib import Path

from test_gre_edit import MOCKS
from test_manager import ROOT, bash


class GREOptionTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / '.work')
        self.folder = Path(self.directory.name)
        self.units = self.folder / 'units'

    def tearDown(self):
        self.directory.cleanup()

    def run_engine(self, code):
        return bash('GTM_CONFIG_DIR=' + shlex.quote(self.folder.as_posix()) + '\n' + MOCKS + code)

    def unit(self, tid):
        return (self.units / f'gre-tun-{tid}.service').read_text()

    def calls(self):
        path = self.folder / 'calls'
        return path.read_text() if path.exists() else ''

    def create(self, line):
        result = self.run_engine(line)
        self.assertEqual(result.returncode, 0, result.stderr)

    def options(self, tid):
        result = self.run_engine(f'gtm_gre_options {tid} && printf "%s %s" "$G_RETURN" "$G_FOU"')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_return_route_lines_are_owned_parsed_and_removed(self):
        self.create('gtm_link_create 7 kharej 203.0.113.20 192.0.2.10 1430 172.16.5.0')
        plain = self.unit(7)
        result = self.run_engine('gtm_link_options 7 1 0')
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.unit(7)
        self.assertIn('ExecStartPre=-/sbin/ip rule del pref 5207\n', text)
        self.assertIn('ExecStart=/sbin/ip rule add from 172.16.5.1 lookup 5207 pref 5207\n', text)
        self.assertIn('ExecStart=/sbin/ip route replace default dev gre7 table 5207\n', text)
        self.assertIn('ExecStart=/sbin/ip -6 rule add from fd00:7::1 lookup 5207 pref 5207\n', text)
        self.assertIn('ExecStopPost=-/sbin/ip -6 rule del pref 5207\n', text)
        # Routes come after the addresses; cleanup after the link is gone.
        self.assertLess(text.index('-6 addr add'), text.index('rule add from 172.16.5.1'))
        self.assertLess(text.index('ExecStopPost=-/sbin/ip link del'), text.index('ExecStopPost=-/sbin/ip rule del'))
        self.assertIn('replies from 172.16.5.1 return through the tunnel', result.stdout)
        self.assertEqual(self.options(7), '1 0')
        self.assertEqual(self.run_engine('gtm_owned_gre 7').returncode, 0)
        # Endpoints, shape and inner network still parse.
        result = self.run_engine('gtm_gre_endpoints 7 && gtm_gre_shape 7 && gtm_gre_inner 7 && printf "%s %s %s %s" "$G_REMOTE" "$G_BIND" "$G_MTU" "$G_INNER"')
        self.assertEqual(result.stdout, '203.0.113.20 192.0.2.10 1430 172.16.5.0')
        # Same options: no rewrite.
        result = self.run_engine('gtm_link_options 7 1 0')
        self.assertIn('already has these options', result.stdout)
        # Off again: the unit is exactly the plain one and the rules are removed.
        (self.folder / 'active').touch()
        (self.folder / 'calls').unlink()
        result = self.run_engine('gtm_link_options 7 0 0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.unit(7), plain)
        self.assertIn('systemctl restart gre-tun-7', self.calls())
        self.assertIn('ip rule del pref 5207', self.calls())
        self.assertIn('ip -6 rule del pref 5207', self.calls())

    def test_fou_wraps_the_tunnel_and_keeps_edits_working(self):
        self.create('gtm_link_create 9 iran 203.0.113.20 192.0.2.10 1430')
        result = self.run_engine('gtm_link_options 9 0 5509')
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.unit(9)
        add = 'ExecStart=/sbin/ip fou add port 5509 ipproto 47\n'
        tunnel = 'ExecStart=/sbin/ip tunnel add gre-out-9 mode gre remote 203.0.113.20 local 192.0.2.10 ttl 255 key 9\n'
        encap = 'ExecStart=/sbin/ip link set dev gre-out-9 type gre encap fou encap-sport auto encap-dport 5509\n'
        self.assertIn(add + tunnel + encap, text)
        self.assertIn('ExecStartPre=-/sbin/modprobe fou\nExecStartPre=-/sbin/ip fou del port 5509\n', text)
        self.assertIn('ExecStopPost=-/sbin/ip fou del port 5509\n', text)
        self.assertIn('modprobe fou', self.calls())
        self.assertIn('allow UDP 5509 on both servers', result.stdout)
        self.assertIn('Set the same transport on the other server.', result.stdout)
        self.assertEqual(self.options(9), '0 5509')
        # An endpoint edit keeps the wrapper; the MTU is capped at 1464.
        result = self.run_engine('gtm_link_update 9 203.0.113.44 192.0.2.10 1430')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('remote 203.0.113.44 local 192.0.2.10 ttl 255 key 9\n' + encap, self.unit(9))
        result = self.run_engine('gtm_link_update 9 203.0.113.44 192.0.2.10 1472')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('MTU must be 1280-1464', result.stderr)
        # Both options together, then a port change removes the old listener.
        (self.folder / 'active').touch()
        result = self.run_engine('gtm_link_options 9 1 5600')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.options(9), '1 5600')
        self.assertNotIn('5509', self.unit(9))
        self.assertIn('ip fou del port 5509', self.calls())

    def test_fou_refusals_leave_the_unit_alone(self):
        self.create('gtm_link_create 3 kharej 203.0.113.20 192.0.2.10 1472')
        self.create('gtm_link_create 4 kharej 203.0.113.21 192.0.2.10 1400')
        self.create('gtm_link_create 5 kharej 2001:db8::20 2001:db8::10 1400')
        self.assertEqual(self.run_engine('gtm_link_options 4 0 5555').returncode, 0)
        before = {tid: self.unit(tid) for tid in (3, 4, 5)}
        result = self.run_engine('gtm_link_options 3 0 5503')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('MTU of 1464 or less', result.stderr)
        self.assertEqual(self.unit(3), before[3])
        cases = [
            ('gtm_link_options 5 0 5505', 'needs IPv4 endpoints'),
            ('gtm_link_options 3 0 5555', None),
            ('gtm_link_options 3 2 0', 'Invalid GRE options'),
            ('gtm_link_options 3 0 80', 'Invalid GRE options'),
            ('gtm_link_options 3 0 "5555;x"', 'Invalid GRE options'),
            ('gtm_link_options 99 1 0', 'not found'),
        ]
        self.assertEqual(self.run_engine('gtm_link_update 3 203.0.113.20 192.0.2.10 1400').returncode, 0)
        before[3] = self.unit(3)
        for code, message in cases:
            result = self.run_engine(code)
            self.assertNotEqual(result.returncode, 0, code)
            if message:
                self.assertIn(message, result.stderr, code)
        self.assertIn('GRE 4 already uses UDP port 5555', self.run_engine('gtm_link_options 3 0 5555').stderr)
        # A kernel without the fou module is refused before the unit changes.
        (self.folder / 'no-fou').touch()
        result = self.run_engine('gtm_link_options 3 0 5503')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no GRE over UDP support', result.stderr)
        (self.folder / 'no-fou').unlink()
        for tid, text in before.items():
            self.assertEqual(self.unit(tid), text, tid)

    def test_foreign_lines_still_make_a_unit_unowned(self):
        self.create('gtm_link_create 6 kharej 203.0.113.20 192.0.2.10 1400')
        path = self.units / 'gre-tun-6.service'
        text = path.read_text()
        for line in ['ExecStartPre=/bin/sh -c "curl x"', 'ExecStart=/sbin/ip rule add from 10.0.6.1 lookup 5299 pref 5299',
                     'ExecStart=/sbin/ip fou add port 5506 ipproto 4', 'ExecStartPre=-/sbin/ip rule del pref 5299']:
            path.write_text(text.replace('ExecStop=', line + '\nExecStop=', 1))
            self.assertNotEqual(self.run_engine('gtm_owned_gre 6').returncode, 0, line)
        path.write_text(text)
        self.assertEqual(self.run_engine('gtm_owned_gre 6').returncode, 0)

    def test_restore_brings_back_the_previous_options(self):
        self.create('gtm_link_create 8 kharej 203.0.113.20 192.0.2.10 1400')
        plain = self.unit(8)
        self.assertEqual(self.run_engine('gtm_link_options 8 1 5508').returncode, 0)
        snapshots = sorted((self.folder / 'backups' / 'gre').glob('*.service'))
        self.assertEqual(len(snapshots), 1)
        result = self.run_engine(f'gtm_gre_restore {snapshots[0].name}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.unit(8), plain)

    def test_api_operation_checks_its_arguments(self):
        for operation in ['gre-options', 'gre-options 1 1', 'gre-options 1 1 0 x']:
            result = self.run_engine(f'gtm_api {operation}')
            self.assertEqual(result.returncode, 2, operation)


if __name__ == '__main__':
    unittest.main()
