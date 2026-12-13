"""Reverse tunnel edits, before-change copies and restore.

Every test runs the generated engine against a temporary directory. systemctl
and the engine binaries are recorders: a service "starts" unless its
configuration holds the port named in the fail-port file.
"""
import hashlib
import shlex
import tempfile
import unittest
from pathlib import Path

from test_manager import ROOT, bash

TOKEN = 'a' * 32
PRIVATE, PUBLIC = 'A' * 43 + '=', 'C' * 42 + 'A='

MOCKS = r'''
GTM_SERVICE_DIR=$GTM_CONFIG_DIR/units; GTM_RUN_DIR=$GTM_CONFIG_DIR/run; GTM_STATE=$GTM_CONFIG_DIR/connections.tsv
mkdir -p "$GTM_SERVICE_DIR" "$GTM_RUN_DIR" "$GTM_CONFIG_DIR/on" "$GTM_CONFIG_DIR/boot"
CALLS=$GTM_CONFIG_DIR/calls
gtm_root() { return 0; }
gtm_lock() { return 0; }
gtm_unlock() { return 0; }
sleep() { return 0; }
journalctl() { return 0; }
gtm_local_address() { [[ $1 != 192.0.2.99 ]]; }
gtm_port_available() { return 0; }
start_unit() {
    local fail='' file
    [[ ! -f $GTM_CONFIG_DIR/fail-port ]] || fail=$(<"$GTM_CONFIG_DIR/fail-port")
    for file in "$GTM_CONFIG_DIR/$1".toml "$GTM_CONFIG_DIR/$1".yaml; do
        [[ -f $file && -n $fail ]] && grep -q ":$fail\"" "$file" && return 1
    done
    : > "$GTM_CONFIG_DIR/on/$1"
}
systemctl() {
    printf 'systemctl %s\n' "$*" >> "$CALLS"
    case "$1 $2" in
        "is-active --quiet") [[ -f $GTM_CONFIG_DIR/on/$3 ]];;
        "is-enabled "*) if [[ -f $GTM_CONFIG_DIR/boot/$2 ]]; then echo enabled; else echo disabled; return 1; fi;;
        "enable --now") : > "$GTM_CONFIG_DIR/boot/$3"; start_unit "$3" || :;;
        "disable --now") rm -f "$GTM_CONFIG_DIR/boot/$3" "$GTM_CONFIG_DIR/on/$3";;
        "enable "*) : > "$GTM_CONFIG_DIR/boot/$2";;
        "disable "*) rm -f "$GTM_CONFIG_DIR/boot/$2";;
        "start "*) start_unit "$2" || :;;
        "stop "*) rm -f "$GTM_CONFIG_DIR/on/$2";;
        *) return 0;;
    esac
}
backhaul() { echo v0.7.2; }
gost() { echo 'gost 3.3.3 (go1.25 linux/amd64)'; }
frps() { return 0; }
frpc() { return 0; }
rathole() {
    if [[ $1 == --genkey ]]; then printf 'Private Key:\n%s\n\nPublic Key:\n%s\n' ''' + PRIVATE + ' ' + PUBLIC + r'''
    else echo 'rathole 0.5.0'; fi
}
gtm_paths
'''


def spec(engine='backhaul', name='de', role='entrance', host='192.0.2.10', control=7000, public=443, ip='127.0.0.1', port=443,
         proto='tcp', transport='tcp', mux='false', token=TOKEN, group='-', key='-', cert='-', internal=0):
    return '\t'.join(str(x) for x in (engine, name, role, host, control, public, ip, port, proto, transport, mux, token, group, key, cert, internal)) + '\n'


class ReverseEditTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / '.work')
        self.folder = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def engine(self, code, stdin=None):
        return bash('GTM_CONFIG_DIR=' + shlex.quote(self.folder.as_posix()) + '\n' + MOCKS + code, stdin)

    def ok(self, code, stdin=None):
        result = self.engine(code, stdin)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result

    def revision(self, *names):
        return hashlib.sha256(b''.join((self.folder / n).read_bytes() for n in names)).hexdigest()

    def update(self, tunnel, line, config=None):
        return self.engine(f'gtm_api reverse-update {tunnel} {self.revision(config or tunnel + ".toml")}', line)

    def copies(self):
        directory = self.folder / 'backups' / 'reverse'
        return sorted(p.name for p in directory.iterdir()) if directory.exists() else []

    def on(self, tunnel):
        return (self.folder / 'on' / tunnel).exists()

    def test_edit_replaces_the_settings_and_keeps_a_private_copy_and_the_name(self):
        self.ok('gtm_api reverse-create', spec())
        tunnel = 'gtm-backhaul-entrance-de'
        self.ok(f'h=$(sha256sum "$GTM_SERVICE_DIR/{tunnel}.service"); gtm_api resource-rename {tunnel} "${{h%% *}}:-"', 'Frankfurt main\n')
        before = (self.folder / f'{tunnel}.toml').read_text()
        result = self.update(tunnel, spec(control=7100, public=8443, transport='wss'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Change the other server the same way.', result.stdout)
        text = (self.folder / f'{tunnel}.toml').read_text()
        self.assertIn('bind_addr = "192.0.2.10:7100"', text)
        self.assertIn('ports = ["192.0.2.10:8443=127.0.0.1:443"]', text)
        self.assertTrue((self.folder / f'{tunnel}.crt').exists())
        self.assertTrue(self.on(tunnel))
        self.assertEqual(self.ok(f'gtm_metadata_name {tunnel}').stdout, 'Frankfurt main')
        copies = self.copies()
        self.assertEqual(len(copies), 1)
        self.assertTrue(copies[0].endswith(f'-{tunnel}-update'))
        saved = self.folder / 'backups' / 'reverse' / copies[0]
        self.assertEqual((saved / f'{tunnel}.toml').read_text(), before)
        self.assertEqual((saved / 'name').read_text(), 'Frankfurt main\n')
        # Back to TCP: the certificate of the WSS entrance goes with it.
        self.assertEqual(self.update(tunnel, spec()).returncode, 0)
        self.assertFalse((self.folder / f'{tunnel}.crt').exists())
        self.assertEqual((self.folder / f'{tunnel}.toml').read_text(), before)

    def test_settings_that_do_not_start_put_the_previous_tunnel_back(self):
        self.ok('gtm_api reverse-create', spec())
        tunnel = 'gtm-backhaul-entrance-de'
        before = (self.folder / f'{tunnel}.toml').read_text()
        (self.folder / 'fail-port').write_text('7999')
        result = self.update(tunnel, spec(control=7999))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('the previous ones were put back', result.stderr)
        self.assertEqual((self.folder / f'{tunnel}.toml').read_text(), before)
        self.assertTrue(self.on(tunnel))
        self.assertTrue((self.folder / 'boot' / tunnel).exists())

    def test_refusals_leave_the_running_tunnel_alone(self):
        self.ok('gtm_api reverse-create', spec())
        tunnel = 'gtm-backhaul-entrance-de'
        (self.folder / 'calls').unlink()
        for line in [spec(name='other'), spec(role='destination'), spec(public=7000), spec(host='192.0.2.99'), spec(transport='udp'), spec(token='short')]:
            self.assertNotEqual(self.update(tunnel, line).returncode, 0, line)
        stale = self.engine(f'gtm_api reverse-update {tunnel} {"0" * 64}', spec(control=7100))
        self.assertIn('changed meanwhile', stale.stderr)
        self.assertNotIn('disable', (self.folder / 'calls').read_text() if (self.folder / 'calls').exists() else '')
        self.assertEqual(self.copies(), [])
        self.assertNotEqual(self.engine('gtm_api reverse-update gtm-gost-entrance-no ' + '0' * 64, spec(engine='gost', name='no')).returncode, 0)

    def test_engine_change_moves_the_tunnel_and_refuses_a_taken_name(self):
        self.ok('gtm_api reverse-create', spec())
        old, new = 'gtm-backhaul-entrance-de', 'gtm-gost-entrance-de'
        self.assertEqual(self.update(old, spec(engine='gost', transport='mwss')).returncode, 0)
        self.assertFalse((self.folder / 'units' / f'{old}.service').exists())
        self.assertFalse(self.on(old))
        self.assertIn('type: mwss', (self.folder / f'{new}.yaml').read_text())
        self.assertTrue(self.on(new))
        self.ok('gtm_api reverse-create', spec(control=7200, public=8443))
        result = self.update(old, spec(engine='gost', transport='tcp', control=7300, public=8444))
        self.assertIn(f'{new} already exists', result.stderr)
        self.assertTrue(self.on(old))

    def test_a_stopped_tunnel_stays_stopped_after_an_edit(self):
        self.ok('gtm_api reverse-create', spec())
        tunnel = 'gtm-backhaul-entrance-de'
        self.ok(f'systemctl disable --now {tunnel}')
        self.assertEqual(self.update(tunnel, spec(control=7100)).returncode, 0)
        self.assertFalse(self.on(tunnel))
        self.assertFalse((self.folder / 'boot' / tunnel).exists())

    def test_noise_entrance_keeps_its_key_only_when_asked(self):
        made = self.ok('gtm_api reverse-create', spec(engine='rathole', transport='noise', key='B' * 43 + '='))
        self.assertIn('Noise public key: ' + PUBLIC, made.stdout)
        tunnel = 'gtm-rathole-entrance-de'
        self.assertIn(f'local_private_key = "{PRIVATE}"', (self.folder / f'{tunnel}.toml').read_text())
        mine = 'C' * 42 + 'Q='
        kept = self.update(tunnel, spec(engine='rathole', transport='noise', control=7100, key=mine))
        self.assertEqual(kept.returncode, 0, kept.stderr)
        self.assertNotIn('Noise public key', kept.stdout)
        self.assertIn(f'local_private_key = "{mine}"', (self.folder / f'{tunnel}.toml').read_text())
        # A new transport without a saved key gets a new one.
        self.assertEqual(self.update(tunnel, spec(engine='rathole', transport='plain')).returncode, 0)
        again = self.update(tunnel, spec(engine='rathole', transport='noise'))
        self.assertIn('Noise public key: ' + PUBLIC, again.stdout)

    def test_deleted_and_edited_tunnels_are_restored(self):
        self.ok('gtm_api reverse-create', spec(engine='gost', transport='tls'))
        tunnel = 'gtm-gost-entrance-de'
        before = (self.folder / f'{tunnel}.yaml').read_text()
        self.ok(f'gtm_api reverse-delete {tunnel}')
        self.assertFalse((self.folder / f'{tunnel}.yaml').exists())
        point = self.copies()[0]
        self.assertTrue(point.endswith('-delete'))
        self.ok(f'gtm_api reverse-restore {point}')
        self.assertEqual((self.folder / f'{tunnel}.yaml').read_text(), before)
        self.assertTrue(self.on(tunnel))
        self.assertIn('already matches', self.ok(f'gtm_api reverse-restore {point}').stdout)
        self.assertEqual(self.update(tunnel, spec(engine='gost', transport='tls', control=7100), tunnel + '.yaml').returncode, 0)
        self.ok(f'gtm_api reverse-restore {point}')
        self.assertEqual((self.folder / f'{tunnel}.yaml').read_text(), before)
        self.assertEqual([c.rsplit('-', 1)[1] for c in self.copies()], ['delete', 'update', 'restore'])
        # A copy that cannot start leaves the running tunnel as it was.
        self.assertEqual(self.update(tunnel, spec(engine='gost', transport='tls', control=7100), tunnel + '.yaml').returncode, 0)
        (self.folder / 'fail-port').write_text('7000')
        result = self.engine(f'gtm_api reverse-restore {point}')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('192.0.2.10:7100', (self.folder / f'{tunnel}.yaml').read_text())
        self.assertTrue(self.on(tunnel))
        for bad in ['../../x', point + '/..', 'x']:
            self.assertNotEqual(self.engine(f'gtm_api reverse-restore {shlex.quote(bad)}').returncode, 0)

    def test_copies_are_limited_and_names_that_look_like_actions_are_read_right(self):
        self.ok('gtm_api reverse-create', spec(name='a-update-delete'))
        tunnel = 'gtm-backhaul-entrance-a-update-delete'
        self.ok(f'GTM_REVERSE_SNAPSHOTS_MAX=3; for i in 1 2 3 4 5; do gtm_reverse_snapshot {tunnel} update || exit 1; done')
        self.assertEqual(len(self.copies()), 3)
        result = self.ok(f'gtm_reverse_snapshot_valid {self.copies()[0]} && printf "%s %s" "$GTM_REVERSE_OF" "$GTM_REVERSE_ACTION"')
        self.assertEqual(result.stdout, f'{tunnel} update')


if __name__ == '__main__':
    unittest.main()
