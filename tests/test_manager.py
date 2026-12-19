"""Read-only Bash logic and generated configuration regression tests."""
import json
import ipaddress
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = os.environ.get('BASH_BIN') or (r'C:\Program Files\Git\bin\bash.exe' if os.name == 'nt' else shutil.which('bash'))


def bash(code, stdin=None):
    prefix = 'source ./gre.sh\ngtm_paths\n'
    result = subprocess.run([BASH, '-c', prefix + code], cwd=ROOT,
                            input=None if stdin is None else stdin.encode('utf-8'), capture_output=True, timeout=20)
    result.stdout = result.stdout.decode('utf-8')
    result.stderr = result.stderr.decode('utf-8')
    return result


def record(engine='nftables', protocol='tcp', strategy='single', targets='203.0.113.20:443@1', **kw):
    values = dict(id='F000001', name='Example service', engine=engine, protocol=protocol,
                  bind='192.0.2.10', port='443', strategy=strategy, enabled='1',
                  snat='masquerade', interface='any', targets=targets, version='1')
    values.update(kw)
    return '\t'.join(values.values())


def load_state(stdin):
    """Load records from a staged regular file; the loader rejects pipes."""
    (ROOT / '.work').mkdir(exist_ok=True)
    return bash('state=$(mktemp "$PWD/.work/state.XXXXXX"); cat > "$state"\n'
                'gtm_load_records "$state"; loaded=$?; rm -f "$state"; exit "$loaded"', stdin)


def render(engine, code, **kw):
    return bash('IFS= read -r line\ngtm_record_validate "$line" || exit 41\n' + code, record(engine, **kw) + '\n')


class ManagerTests(unittest.TestCase):
    def test_pool_policy_and_scoped_reset(self):
        import hashlib
        row = record(strategy='source', targets='203.0.113.1:80@1,203.0.113.2:80@1', version='6',
                     policy='states=da;roles=pp;ttl=0;seed=17;return=0:1800000600')
        self.assertEqual(load_state(row+'\n').returncode,0)
        for bad in [row.replace('seed=17','seed=0'),row.replace('seed=17','swap=17'),
                    row.replace('return=0','return=1'),row.replace('tcp','udp'),row.replace('source','random')]:
            self.assertNotEqual(load_state(bad+'\n').returncode,0)
        rev=hashlib.sha256(row.encode()).hexdigest()
        stub=('gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }; gtm_need() { :; }\n'
              'gtm_load_records() { GTM_RECORDS=('+shlex.quote(row)+'); }\n'
              'conntrack() { [[ $* == "-D -f ipv4 -p tcp --orig-port-dst 443 --reply-src 203.0.113.2 --reply-port-src 80 --orig-dst 192.0.2.10 --dst-nat" ]] || return 1; echo "2 flow entries have been deleted." >&2; }\n')
        call=stub+'gtm_api pool-reset F000001 '
        self.assertIn('Cleared 2',bash(call+rev+' 2 tcp').stdout)
        for args in [rev+' 3 tcp',rev+' 2 both',rev+' 2 udp',rev+' 01 tcp',rev+' 2 tcp extra','0'*64+' 2 tcp']:
            self.assertNotEqual(bash(call+args).returncode,0)

    def test_atomic_destination_groups(self):
        a = record(strategy='random', targets='203.0.113.1:80@1,203.0.113.2:80@1', version='7', policy='-', group='DE')
        b = a.replace('F000001','F000002').replace('\t443\t','\t444\t').replace('\t-\t','\tstates=aa;roles=pp;ttl=1800\t')
        other = record(id='F000003',port='445')
        state = '\n'.join([a,b,other])+'\n'
        self.assertEqual(load_state(state).returncode,0)
        self.assertNotEqual(load_state(state.replace('80@1','80@2',1)).returncode,0)
        for bad in ['DE@2:1800000000:1800000600','DE@0:1800000000:1800000001','X;echo','', 'DE@-1:1800000000:1800003600']:
            self.assertNotEqual(load_state(a.replace('DE',bad)+'\n').returncode,0)
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as work:
            path=Path(work)/'state'
            path.write_text(state,encoding='utf8',newline='\n')
            setup='GTM_STATE='+shlex.quote(path.as_posix())+'\n'+"""
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
gtm_commit() { echo commit; printf '%s\\n' "${GTM_RECORDS[@]}"; }
gtm_api """
            x=a.replace('80@1','80@3')
            y=b.replace('80@1','80@3')
            def apply(*rows):
                return bash(setup+'group-apply','\n'.join(rows)+'\n')
            ok=apply(b,y,a,x)
            self.assertEqual(ok.returncode,0,ok.stderr)
            self.assertEqual(ok.stdout.splitlines(),['commit',x,y,other])
            self.assertEqual(apply(a,a,b,b).stdout,'unchanged\n')
            for rows in [(a,x),(a,x,b),(x,x,b,y),(a,x,a,x),(a,x.replace('443','8443'),b,y),(a,x,b,x)]:
                result=apply(*rows)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn('commit',result.stdout)
            self.assertNotEqual(bash(setup+'update',a+'\n'+x+'\n').returncode,0)

    def test_snat_pool_closed_format_and_renderer(self):
        code = 'GTM_RUN_DIR=/dev/null; GTM_RECORDS=("$line"); gtm_nft_render'
        pool = 'pool:192.0.2.1,192.0.2.9'
        result = render('nftables', code, snat=pool, protocol='both', interface='tm_in')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count('snat ip to numgen inc mod 2 map { 0 : 192.0.2.1, 1 : 192.0.2.9 }'), 2)
        self.assertIn('post iifname "tm_in"', result.stdout)
        self.assertNotEqual(render('iptables', code, snat=pool).returncode, 0)
        for bad in ['pool:', pool+',', pool+',192.0.2.9', pool+';id', pool+',::1', pool+',127.1.0.1',
                    pool+',224.0.0.1', 'pool:192.0.2.1', 'pool:'+','.join('192.0.2.'+str(x) for x in range(17))]:
            self.assertNotEqual(render('nftables', code, snat=bad).returncode, 0, bad)

    def test_nft_roles_priority_and_timed_policy(self):
        def policy(options, strategy='random', targets='203.0.113.1:80@1,203.0.113.2:443@3,203.0.113.3:53@2', **extra):
            return render('nftables', 'GTM_RUN_DIR=/dev/null; GTM_RECORDS=("$line"); gtm_nft_render',
                          protocol='both', strategy=strategy, targets=targets, version='6', options=options, **extra)

        result = policy('states=aaa;roles=ppb;ttl=1800')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count('add map inet gre_manager mem_'), 1)
        self.assertEqual(result.stdout.count('numgen random mod 4'), 2)
        self.assertIn('203.0.113.2 . 443', result.stdout)
        self.assertNotIn('jump b_F000001_tcp_2', result.stdout)
        drained = policy('states=doa;roles=ppb;ttl=0', 'stable')
        self.assertEqual(drained.returncode, 0, drained.stderr)
        self.assertIn('jump b_F000001_tcp_2', drained.stdout)
        self.assertNotIn('add map', drained.stdout)
        for bad in ('roles=bbb;ttl=60', 'roles=pb;ttl=60', 'roles=ppp;ttl=0',
                    'roles=ppb;ttl=604801', 'roles=ppb;ttl=05', 'roles=ppb;ttl=1;ttl=100'):
            self.assertNotEqual(policy('states=aaa;'+bad).returncode, 0, bad)
        opts = 'states=aaa;roles=ppb;ttl=60'
        for bad in ('source', 'stable', 'stable64'):
            self.assertNotEqual(policy(opts, bad).returncode, 0)
        for targets in ('a.example:443@1,203.0.113.2:443@1,203.0.113.3:443@1',
                        '203.0.113.1:80-81@1,203.0.113.2:443@1,203.0.113.3:443@1'):
            self.assertNotEqual(policy(opts, targets=targets, port='80-81').returncode, 0)
        self.assertNotEqual(policy(opts, bind='::', targets='[::1]:80@1,[::2]:443@1,[::3]:443@1').returncode, 0)

    def test_pressure_api_aggregates_only_local_translation_and_filters_ranges(self):
        line = record(strategy='stable', protocol='both', targets='[2001:db8::2]:443-444@1,[2001:db8::3]:80@1',
                      port='4200-4201', bind='::')
        sample = """tcp 6 20 ESTABLISHED src=2001:db8:2::7 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=444 dport=6055
tcp 6 20 ESTABLISHED src=2001:db8:2::9 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=444 dport=4097
tcp 6 20 ESTABLISHED src=2001:db8:2::9 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=444 dport=1000
udp 17 20 src=2001:db8:2::7 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::2 dst=2001:db8::1 sport=444 dport=6055
udp 17 20 src=2001:db8:2::7 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::2 dst=2001:db8:2::7 sport=443 dport=6055
udp 17 20 src=2001:db8:2::7 dst=2001:db8::1 sport=3 dport=443 src=2001:db8::3 dst=2001:db8::1 sport=444 dport=6055"""
        stub = ('gtm_load_records() { GTM_RECORDS=('+shlex.quote(line)+'); }\n'
                'ip() { echo "1: lo inet6 2001:db8::1/64"; }\n'
                'conntrack() { [[ $* == "-L -f ipv6 --src-nat" ]] || return 1; cat; }\n')
        result = bash(stub+'gtm_api snat-pressure F000001', sample)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['tcp\t2001:db8::2\t444\t2001:db8::1\t2',
                                                     'udp\t2001:db8::2\t444\t2001:db8::1\t1','groups\t2'])
        self.assertNotEqual(bash(stub+'gtm_api snat-pressure F000001', 'udp broken').returncode, 0)
        for call in ['snat-pressure bad','forward-counters bad','conntrack-events extra','snat-pressure F000001 extra']:
            self.assertNotEqual(bash(stub+'gtm_api '+call).returncode, 0)

    def test_destination_activity_and_noop(self):
        import hashlib
        line = record(protocol='both')
        rev = hashlib.sha256(line.encode()).hexdigest()
        stub = ('gtm_load_records() { GTM_RECORDS=('+shlex.quote(line)+'); }\n'
                'ip() { echo "1: lo inet 192.0.2.10/24"; }\n'
                'conntrack() { [[ $* == "-L -f ipv4 --dst-nat" ]] || return 1; cat; }\n')
        tcp = 'tcp 6 110 ESTABLISHED src=192.0.2.1 dst=192.0.2.10 sport=41 dport=443 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=4000'
        sample = '\n'.join([tcp, tcp.replace('ESTABLISHED','TIME_WAIT'), tcp.replace('tcp 6 110 ESTABLISHED','udp 17 12'),
                            tcp.replace('dport=443','dport=80'), tcp.replace('dst=192.0.2.10','dst=192.0.2.11')])
        result = bash(stub+'gtm_api forward-active F000001 '+rev, sample)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout, 'active\t203.0.113.20\t443\t443\t2\t2\t1\n')
        self.assertNotEqual(bash(stub+'gtm_api forward-active F000001 '+('0'*64), sample).returncode,0)
        update = stub+'gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }; gtm_commit() { echo commit; }; gtm_api update'
        self.assertEqual(bash(update,(line+'\n')*2).stdout,'unchanged\n')
        self.assertNotEqual(bash(update,(line.replace('Example','Stale')+'\n')*2).returncode,0)
        self.assertEqual(bash(update,line+'\n'+line.replace('Example','New')+'\n').stdout,'commit\n')

    def test_counters_ignore_other_owners_and_paused_drops(self):
        raw = """chain pre {
tcp dport 443 counter packets 30 bytes 500 comment "gtm-F000001"
chain forward {
ip daddr 192.0.2.2 tcp dport 443 counter packets 25 bytes 99000 accept comment "gtm-F000001"
ip saddr 192.0.2.2 tcp sport 443 counter packets 22 bytes 31000 accept comment "gtm-F000001"
ip daddr 192.0.2.2 tcp dport 443 counter packets 25 bytes 200 accept comment "gtm-F000011"
ct direction original counter packets 20 bytes 200 drop comment "gtm-F000001"
chain b_F000001_tcp_0 {
meta l4proto 6 counter packets 30 bytes 500 dnat ip to 192.0.2.2:443
chain b_F000011_tcp_0 {
meta l4proto 6 counter packets 30 bytes 500 dnat ip to 192.0.2.2:443"""
        result = bash('nft() { cat; }; gtm_api forward-counters F000001', raw)
        self.assertEqual(result.stdout.splitlines(), ['total\t30', 'bytes\ttcp\tdaddr\t192.0.2.2\t443\t99000',
                                                    'bytes\ttcp\tsaddr\t192.0.2.2\t443\t31000','flows\ttcp\t0\t30'])

    def test_sticky_prune_tolerates_duplicate_dump_keys(self):
        # Resizing a busy dynamic nft hash can repeat a key in the dump.
        # One duplicate delete rejects the entire netlink transaction.
        result = bash("""
nft() {
    if [[ -f "$tmp/pass2" ]]; then return 0; fi
    if [[ -f "$tmp/pass1" ]]; then
        touch "$tmp/pass2"
        printf '%s\\n' 'elements = { 192.0.2.3 : 203.0.113.20 . 443 }'
        return
    fi
    touch "$tmp/pass1"
    printf '%s\\n' 'elements = { 192.0.2.1 timeout 5m : 203.0.113.20 . 443,' \\
        '192.0.2.1 : 203.0.113.20 . 443, 192.0.2.2 : 203.0.113.20 . 444 }'
}
tmp=$(mktemp -d) || exit 1
trap 'rm -f "$tmp/nft" "$tmp/pass1" "$tmp/pass2"; rmdir "$tmp"' EXIT
printf '%s\\n' '#!/bin/sh' 'cat' > "$tmp/nft"
chmod 700 "$tmp/nft"
PATH="$tmp:$PATH" gtm_sticky_prune mem_F000001_00000000000000000000000000000000 203.0.113.20/443
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count('192.0.2.1'), 2)
        self.assertNotIn('192.0.2.2', result.stdout)
        self.assertEqual(result.stdout.count('192.0.2.3'), 2)

    def test_stable_weighted_affinity(self):
        pool = [f'192.0.2.{i}:43582@1' for i in range(1, 9)]

        def mapping(targets, options=None):
            extra = {} if not options else dict(version='5', options='states='+options)
            result = render('nftables', 'GTM_RUN_DIR=/dev/null; GTM_RECORDS=("$line"); gtm_nft_render',
                            protocol='both', strategy='stable', targets=','.join(targets), **extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            maps = [r for r in result.stdout.splitlines() if 'jhash ip saddr mod 4096 seed 0' in r]
            self.assertEqual(len(maps), 2)
            self.assertEqual(maps[0].replace('tcp', 'udp'), maps[1])
            slots = re.findall(r'(\d+) : jump b_F000001_tcp_(\d+)', maps[0])
            self.assertEqual([int(i) for i, _ in slots], list(range(4096)))
            return [targets[int(index)].split('@')[0] for _, index in slots]

        before = mapping(pool)
        self.assertEqual([before.count(t.split('@')[0]) for t in pool], [500, 526, 538, 530, 497, 489, 504, 512])
        self.assertEqual(mapping(pool[::-1]), before)
        dual = pool + [item.replace(':43582', ':43583') for item in pool]
        for slots in [mapping(dual), mapping(dual, 'aad' + 'a' * 13), mapping(dual[::-1])]:
            moved = sum(a.split(':')[0] != b.split(':')[0] for a, b in zip(before, slots))
            self.assertEqual(moved, 0, 'port change moved exit IPs')
        self.assertEqual(mapping(dual), mapping(dual[::-1]))
        remaining = pool[:2] + pool[3:]
        after = mapping(remaining)
        self.assertEqual(after, mapping(pool, 'aadaaaaa'))
        self.assertEqual(mapping(remaining+[pool[2]]), before)
        self.assertTrue(all(x == y or x == '192.0.2.3:43582' for x, y in zip(before, after)))
        heavier = mapping([pool[0].replace('@1','@7')] + pool[1:])
        self.assertTrue(all(x == y or y == '192.0.2.1:43582' for x, y in zip(before, heavier)))
        self.assertTrue(1900 < heavier.count('192.0.2.1:43582') < 2200)

    def test_maintenance_state_validation_and_fail_open(self):
        targets = '192.0.2.2:443@1,192.0.2.3:443@1'
        for states in ['aa','dd','oo','oda','a','ax','a;']:
            self.assertNotEqual(render('nftables', ':', strategy='stable', targets=targets,
                                       version='5', options='states='+states).returncode, 0)
        self.assertNotEqual(render('nftables', ':', strategy='stable64', targets=targets).returncode, 0)
        for engine in ['iptables','haproxy','realm']:
            self.assertNotEqual(render(engine, ':', strategy='stable', targets=targets).returncode, 0)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'excluded.tsv').write_text('F000001\t'+targets+'\t2\n')
            r = render('nftables', 'GTM_RUN_DIR='+shlex.quote(Path(directory).as_posix())+
                       '; gtm_active_targets 2; echo "${GTM_ACTIVE[*]}"', strategy='stable', targets=targets,
                       version='5', options='states=da')
            self.assertEqual(r.stdout.strip(), '1')

    def test_kernel_install_includes_conntrack_once_and_repairs_existing_engines(self):
        stub = """
gtm_root() { :; }
gtm_need() { :; }
gtm_install_packages() { printf 'INSTALL %s\\n' "$*"; }
PATH=/missing
"""
        for commands, expected in [
                ('gtm_install_components nftables iptables', 'INSTALL nftables iptables conntrack'),
                ('nft() { :; }; gtm_install_components nftables', 'INSTALL conntrack'),
                ('gtm_install_components conntrack', 'INSTALL conntrack'),
                ('nft() { :; }; conntrack() { :; }; gtm_install_components nftables', ''),
                ('gtm_install_components haproxy', 'INSTALL haproxy socat')]:
            result = bash(stub + commands)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('\n'.join(x for x in result.stdout.splitlines() if x.startswith('INSTALL')), expected)

    def test_missing_default_state_is_new_but_explicit_or_bad_state_fails(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            result = bash('GTM_STATE='+shlex.quote((folder/'missing').as_posix())+'\n'
                          'gtm_load_records || exit 10\n'
                          'gtm_load_records "$GTM_STATE" && exit 11\n'
                          'GTM_STATE='+shlex.quote(folder.as_posix())+'\n'
                          'gtm_load_records && exit 12\ntrue')
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_catalog_is_offline_and_distinguishes_planned_capabilities(self):
        result = bash('gtm_prepare() { exit 81; }; ip() { exit 82; }; systemctl() { exit 83; }\ngtm_main --catalog')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('rathole', result.stdout)
        self.assertIn('Planned / not implemented', result.stdout)
        self.assertIn('not HTTP CONNECT', result.stdout)

    def test_rathole_configs_are_authenticated_and_dual_protocol(self):
        for role, host, local_ip in [('entrance','2001:db8::1','::1'), ('destination','192.0.2.10','203.0.113.20')]:
            result = bash('RATH_ROLE='+role+'; RATH_HOST='+host+'; RATH_LOCAL_IP='+local_ip+'\n'
                          'RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443\n'
                          'RATH_PROTO=both; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
                          'gtm_rathole_render')
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)['server' if role == 'entrance' else 'client']
            self.assertEqual(config['transport']['type'], 'noise')
            self.assertEqual(config['transport']['noise']['pattern'], 'Noise_NK_25519_ChaChaPoly_BLAKE2s')
            self.assertIn('local_private_key' if role == 'entrance' else 'remote_public_key',config['transport']['noise'])
            self.assertEqual(set(config['services']), {'example_tcp','example_udp'})
            for proto in ['tcp','udp']:
                self.assertEqual(config['services']['example_'+proto]['type'],proto)
                self.assertEqual(config['services']['example_'+proto]['token'],'abcdefghijklmnopqrstuvwx')
            if role == 'entrance': self.assertEqual(config['bind_addr'],'[2001:db8::1]:2333')

    def test_rathole_plain_tcp_needs_no_key_and_keeps_service_types(self):
        for role in ['entrance', 'destination']:
            result = bash('RATH_ROLE='+role+'; RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20\n'
                          'RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443\n'
                          'RATH_PROTO=udp; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=-; RATH_TRANSPORT=plain\n'
                          'gtm_rathole_render')
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)['server' if role == 'entrance' else 'client']
            self.assertEqual(config['transport']['type'], 'tcp')
            self.assertNotIn('noise', config['transport'])
            self.assertTrue(config['transport']['tcp']['nodelay'])
            self.assertEqual(config['services']['example_udp']['type'], 'udp')
        # Older callers send "tcp" or "-": that stays the Noise preset and needs its key.
        result = bash('''
RATH_ROLE=destination; RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20
RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443
RATH_PROTO=tcp; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=-
for t in tcp - '' noise; do RATH_TRANSPORT=$t; gtm_rathole_validate && exit 10; done
RATH_TRANSPORT=tcp; RATH_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
gtm_rathole_render | grep -qx 'type = "noise"' || exit 11
RATH_TRANSPORT=tls; gtm_rathole_validate && exit 12
true
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rathole_validation_and_real_archive_version_format(self):
        result = bash('''
RATH_ROLE=destination; RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20
RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443
RATH_PROTO=tcp; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
gtm_rathole_validate || exit 10
RATH_NAME='../bad'; gtm_rathole_validate && exit 11; RATH_NAME=example
RATH_KEY='bad'; gtm_rathole_validate && exit 12; RATH_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
RATH_TOKEN='$(id)'; gtm_rathole_validate && exit 13; RATH_TOKEN=abcdefghijklmnopqrstuvwx
RATH_LOCAL_IP=$RATH_HOST; RATH_LOCAL_PORT=$RATH_PUBLIC; gtm_rathole_validate && exit 14
rathole() { printf 'rathole \\nBuild Version: 0.5.0\\nCommit SHA: test\\n'; }
gtm_rathole_binary || exit 15
rathole() { printf 'rathole 9.0.0\\n'; }; gtm_rathole_binary && exit 16
true
''')
        self.assertEqual(result.returncode,0,result.stderr)

    def test_reverse_listeners_reject_enabled_kernel_reservations(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            source = Path(directory)/'state.tsv'
            source.write_text(record()+'\n',newline='\n')
            result = bash('GTM_STATE='+shlex.quote(source.as_posix())+'\n'+'''
gtm_listener_check() { :; }; gtm_legacy_listener_check() { :; }
gtm_port_available tcp 192.0.2.10 443 && exit 10
gtm_port_available tcp 192.0.2.11 443 || exit 11
gtm_port_available udp 192.0.2.10 443 || exit 12
''')
            self.assertEqual(result.returncode,0,result.stderr)

    def test_rathole_new_instance_failure_cleans_up_only_owned_files(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            (folder/'keep.service').write_text('unrelated')
            result = bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR\n'+'''
RATH_ROLE=destination; RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20
RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443
RATH_PROTO=tcp; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
rathole() { :; }; gtm_rathole_binary() { :; }
systemctl() { [[ $1 != enable ]]; }
gtm_rathole_create && exit 10
[[ ! -e $GTM_CONFIG_DIR/gtm-rathole-destination-example.toml ]] || exit 11
[[ ! -e $GTM_SERVICE_DIR/gtm-rathole-destination-example.service ]] || exit 12
[[ -e $GTM_SERVICE_DIR/keep.service ]] || exit 13
gtm_rathole_cleanup '../keep' && exit 14
true
''')
            self.assertEqual(result.returncode,0,result.stderr)

    RATHOLE_TLS = ('RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20; RATH_NAME=Pair_X; RATH_CONTROL=2333; RATH_PUBLIC=443\n'
                   'RATH_LOCAL_PORT=8443; RATH_PROTO=both; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=\n'
                   'RATH_CERT=' + 'A' * 600 + '; RATH_TLS_KEY=' + 'B' * 180 + '\n')

    def test_rathole_tls_and_wss_trust_the_tunnel_certificate(self):
        for transport, kind, tls in [('tls', 'tls', None), ('wss', 'websocket', True)]:
            server = bash(self.RATHOLE_TLS + f'GTM_CONFIG_DIR=/etc/gre-manager; RATH_ROLE=entrance; RATH_TRANSPORT={transport}\ngtm_rathole_render')
            client = bash(self.RATHOLE_TLS + f'GTM_CONFIG_DIR=/etc/gre-manager; RATH_ROLE=destination; RATH_TLS_KEY=; RATH_TRANSPORT={transport}\ngtm_rathole_render')
            self.assertEqual(server.returncode, 0, server.stderr)
            self.assertEqual(client.returncode, 0, client.stderr)
            s = tomllib.loads(server.stdout)['server']['transport']
            c = tomllib.loads(client.stdout)['client']['transport']
            self.assertEqual((s['type'], c['type']), (kind, kind))
            self.assertEqual(s['tls'], {'pkcs12': '/etc/gre-manager/gtm-rathole-entrance-Pair_X.p12', 'pkcs12_password': 'abcdefghijklmnopqrstuvwx'})
            # The certificate names the tunnel, so an IP move keeps it valid.
            self.assertEqual(c['tls'], {'trusted_root': '/etc/gre-manager/gtm-rathole-destination-Pair_X.crt', 'hostname': 'pair-x'})
            self.assertEqual(s.get('websocket', {}).get('tls'), tls)
            self.assertNotIn('noise', s)
        result = bash(self.RATHOLE_TLS + '''RATH_TRANSPORT=tls
RATH_ROLE=entrance; gtm_rathole_validate || exit 10
RATH_ROLE=destination; gtm_rathole_validate && exit 11
RATH_TLS_KEY=; gtm_rathole_validate || exit 12
RATH_CERT='not base64!'; gtm_rathole_validate && exit 13
RATH_CERT=; gtm_rathole_validate && exit 14
[[ $RATH_TRANSPORT == tls ]] || exit 15
true
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_pair_reverse_accepts_only_controller_made_settings(self):
        token = 'a' * 64
        def line(engine, transport, key='-', cert='-', internal='0', role='entrance'):
            return '\t'.join([engine, 'pair-0123456789abcdef', role, '192.0.2.1', '7000', '443', '127.0.0.1', '8443', 'tcp', transport, 'false', token, '-', key, cert, internal]) + '\n'
        noise = 'A' * 43 + '='
        cases = [(line('backhaul', 'wssmux'), 0), (line('gost', 'mwss'), 0), (line('rathole', 'plain'), 0),
                 (line('rathole', 'noise', key=noise), 0), (line('rathole', 'tls', key='B' * 180, cert='A' * 600), 0),
                 (line('rathole', 'tls', key='B' * 180, cert='A' * 600, role='destination'), 1),
                 (line('rathole', 'noise'), 1), (line('rathole', 'plain', cert='A' * 600), 1), (line('backhaul', 'tcp', key=noise), 1),
                 (line('frp', 'tcp'), 1), (line('gost', 'mwss', internal='7001'), 1), (line('gost', 'ssh'), 1)]
        for stdin, code in cases:
            result = bash('gtm_pair_reverse_parse', stdin)
            self.assertEqual(result.returncode != 0, bool(code), stdin)
        result = bash('gtm_pair_reverse_parse', line('gost', 'tcp') + line('gost', 'tcp'))
        self.assertNotEqual(result.returncode, 0, 'a second line must be refused')

    def test_pair_fingerprint_covers_certificate_files_and_gost_yaml(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            result = bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; GTM_SERVICE_DIR=$GTM_CONFIG_DIR\n' + '''
id=gtm-rathole-destination-pair-x
gtm_pair_fingerprint "$id" && exit 10
echo unit > "$GTM_SERVICE_DIR/$id.service"; echo config > "$GTM_CONFIG_DIR/$id.toml"
a=$(gtm_pair_fingerprint "$id") || exit 11
echo cert > "$GTM_CONFIG_DIR/$id.crt"
b=$(gtm_pair_fingerprint "$id") || exit 12
echo other > "$GTM_CONFIG_DIR/$id.crt"
c=$(gtm_pair_fingerprint "$id") || exit 13
[[ $a != "$b" && $b != "$c" ]] || exit 14
gtm_load_records() { GTM_RECORDS=(); }
gtm_pair_revision "$id" && exit 15
gtm_pair_revision gtm-backhaul-entrance-pair-x >/dev/null || exit 16
g=gtm-gost-entrance-pair-x
echo unit > "$GTM_SERVICE_DIR/$g.service"; echo config > "$GTM_CONFIG_DIR/$g.yaml"
gtm_pair_fingerprint "$g" >/dev/null || exit 17
gtm_pair_revision "$g" && exit 18
gtm_pair_service gtm-wireguard-entrance-x && exit 19
# Deleting a GOST tunnel finds its YAML configuration.
systemctl() { :; }; gtm_units_reset_stale() { :; }; gtm_metadata_forget() { :; }
gtm_reverse_delete "$g" || exit 20
[[ ! -e $GTM_CONFIG_DIR/$g.yaml && ! -e $GTM_SERVICE_DIR/$g.service ]] || exit 21
gtm_reverse_delete "$id" || exit 22
[[ ! -e $GTM_CONFIG_DIR/$id.crt ]] || exit 23
true
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    BACKHAUL = ('BH_NAME=edge; BH_HOST=192.0.2.10; BH_CONTROL=3080; BH_PUBLIC=443\n'
                'BH_LOCAL_IP=127.0.0.1; BH_LOCAL_PORT=8443; BH_TOKEN=abcdefghijklmnopqrstuvwx\n')

    def test_backhaul_configs_keep_host_tuning_off_and_pair_protocols(self):
        cases = {'tcp': 'both', 'tcpmux': 'tcp', 'ws': 'tcp', 'wsmux': 'tcp', 'wss': 'tcp', 'wssmux': 'tcp', 'udp': 'udp'}
        for transport, proto in cases.items():
            for role in ['entrance', 'destination']:
                result = bash(self.BACKHAUL + f'GTM_CONFIG_DIR=/etc/gre-manager; BH_ROLE={role}; BH_TRANSPORT={transport}; BH_PROTO={proto}\ngtm_backhaul_render')
                self.assertEqual(result.returncode, 0, result.stderr)
                config = tomllib.loads(result.stdout)['server' if role == 'entrance' else 'client']
                self.assertEqual(config['transport'], transport)
                # Backhaul changes host sysctls and opens a web port unless told not to.
                self.assertIs(config['skip_optz'], True)
                self.assertEqual(config['web_port'], 0)
                self.assertIs(config['sniffer'], False)
                if role == 'entrance':
                    self.assertEqual(config['bind_addr'], '192.0.2.10:3080')
                    self.assertEqual(config['ports'], ['192.0.2.10:443=127.0.0.1:8443'])
                    self.assertIs(config['accept_udp'], proto == 'both')
                    self.assertEqual('tls_cert' in config, transport.startswith('wss'))
                else:
                    self.assertEqual(config['remote_addr'], '192.0.2.10:3080')
                    self.assertNotIn('ports', config)
        result = bash(self.BACKHAUL + '''BH_ROLE=entrance
for pair in udp:tcp ws:both tcpmux:udp tcp:udp quic:tcp; do BH_TRANSPORT=${pair%:*} BH_PROTO=${pair#*:}; gtm_backhaul_validate && exit 10; done
BH_TRANSPORT=tcp BH_PROTO=tcp
BH_LOCAL_IP=2001:db8::20; gtm_backhaul_validate && exit 11
BH_LOCAL_IP=127.0.0.1 BH_PUBLIC=3080; gtm_backhaul_validate && exit 12
BH_PUBLIC=443 BH_TOKEN='short'; gtm_backhaul_validate && exit 13
BH_TOKEN=abcdefghijklmnopqrstuvwx BH_NAME='../x'; gtm_backhaul_validate && exit 14
# A destination needs no target or public port.
BH_NAME=edge BH_ROLE=destination BH_PUBLIC=- BH_LOCAL_IP=- BH_LOCAL_PORT=-; gtm_backhaul_validate || exit 15
gtm_reverse_id gtm-backhaul-entrance-edge && ! gtm_reverse_id gtm-backhaul-entrance-../x || exit 16
true
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_backhaul_failed_start_removes_only_its_own_files(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            (folder/'keep.service').write_text('unrelated')
            result = bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; GTM_SERVICE_DIR=$GTM_CONFIG_DIR; GTM_RUN_DIR=$GTM_CONFIG_DIR\n' + self.BACKHAUL + '''
BH_ROLE=entrance; BH_TRANSPORT=wssmux; BH_PROTO=tcp
gtm_backhaul_binary() { :; }; backhaul() { :; }; gtm_local_address() { :; }; gtm_port_available() { :; }
openssl() { local out key; while (($#)); do case $1 in -out) out=$2;; -keyout) key=$2;; esac; shift; done; : > "$out"; : > "$key"; }
systemctl() { [[ $1 != enable ]]; }
gtm_backhaul_create && exit 10
for f in toml service crt key; do [[ ! -e $GTM_CONFIG_DIR/gtm-backhaul-entrance-edge.$f ]] || exit 11; done
[[ -e $GTM_SERVICE_DIR/keep.service ]] || exit 12
gtm_backhaul_cleanup '../keep' && exit 13
gtm_reverse_delete gtm-backhaul-entrance-missing && exit 14
true
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    GOST = ('GT_NAME=edge; GT_HOST=192.0.2.10; GT_CONTROL=7000; GT_PUBLIC=443\n'
            'GT_LOCAL_IP=127.0.0.1; GT_LOCAL_PORT=8443; GT_TOKEN=abcdefghijklmnopqrstuvwx\n')

    def test_gost_relay_binds_only_through_its_token_and_blocks_connect_for_tcp(self):
        for proto in ['tcp', 'udp', 'both']:
            result = bash(self.GOST + f'GT_ROLE=entrance; GT_TRANSPORT=mwss; GT_PROTO={proto}\ngtm_gost_render')
            self.assertEqual(result.returncode, 0, result.stderr)
            text = result.stdout
            self.assertIn('# public: "192.0.2.10:443"', text)
            self.assertIn('      bind: true\n', text)
            self.assertIn('    type: mwss\n', text)
            self.assertIn('password: "abcdefghijklmnopqrstuvwx"', text)
            # GOST checks UDP clients of a bound port against the bypass list.
            self.assertEqual('bypass: gtm-connect' in text, proto == 'tcp')
            for absent in ['api:', 'metrics:', 'profiling:', 'chain:']:
                self.assertNotIn(absent, text)
            result = bash(self.GOST + f'GT_ROLE=destination; GT_TRANSPORT=quic; GT_PROTO={proto}\ngtm_gost_render')
            self.assertEqual(result.returncode, 0, result.stderr)
            text = result.stdout
            self.assertEqual('type: rtcp' in text, proto != 'udp')
            self.assertEqual('type: rudp' in text, proto != 'tcp')
            self.assertIn('      addr: "127.0.0.1:8443"', text)
            self.assertIn('        type: quic\n', text)
            self.assertNotIn('#', text)
        result = bash(self.GOST + '''GT_ROLE=entrance; GT_PROTO=tcp
for t in ssh udp '' 'tcp;x'; do GT_TRANSPORT=$t; gtm_gost_validate && exit 10; done
GT_TRANSPORT=tcp GT_PUBLIC=7000; gtm_gost_validate && exit 11
GT_PUBLIC=443 GT_PROTO=sctp; gtm_gost_validate && exit 12
GT_PROTO=tcp GT_TOKEN=short; gtm_gost_validate && exit 13
GT_TOKEN=abcdefghijklmnopqrstuvwx GT_ROLE=destination GT_LOCAL_IP=localhost; gtm_gost_validate && exit 14
GT_LOCAL_IP=2001:db8::20; gtm_gost_validate || exit 15
[[ $(GT_TRANSPORT=kcp gtm_gost_control_protocol) == udp && $(gtm_gost_control_protocol) == tcp ]] || exit 16
true
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_gost_address_moves_touch_only_the_right_side(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            result = bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'\n' + self.GOST + '''GT_TRANSPORT=tcp GT_PROTO=tcp
GT_ROLE=entrance; gtm_gost_render > "$GTM_CONFIG_DIR/gtm-gost-entrance-edge.yaml"
GT_ROLE=destination; gtm_gost_render > "$GTM_CONFIG_DIR/gtm-gost-destination-edge.yaml"
gtm_gost_uses "$GTM_CONFIG_DIR/gtm-gost-entrance-edge.yaml" | sort -u
echo --
gtm_gost_uses "$GTM_CONFIG_DIR/gtm-gost-destination-edge.yaml" | sort -u
systemctl() { return 3; }
gtm_reverse_readdress gtm-gost-entrance-edge 192.0.2.10 192.0.2.99 local || exit 10
gtm_reverse_readdress gtm-gost-destination-edge 192.0.2.10 192.0.2.99 remote || exit 11
gtm_reverse_readdress gtm-gost-destination-edge 127.0.0.1 127.0.0.2 remote && exit 12
echo --
cat "$GTM_CONFIG_DIR/gtm-gost-entrance-edge.yaml" "$GTM_CONFIG_DIR/gtm-gost-destination-edge.yaml" | grep -c 192.0.2.99
grep -c 192.0.2.10 "$GTM_CONFIG_DIR"/*.yaml || true
''')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            uses, rest = result.stdout.split('--\n', 1)
            self.assertEqual(uses.split(), ['local', '192.0.2.10'])
            remote, counts = rest.split('--\n', 1)
            self.assertEqual(remote.split(), ['remote', '192.0.2.10'])
            # Entrance: comment, relay and matcher; destination: service and chain node.
            self.assertEqual(counts.split()[0], '5')

    def test_rathole_websocket_and_frp_tcp_udp(self):
        result = bash('''RATH_ROLE=destination; RATH_HOST=192.0.2.10; RATH_LOCAL_IP=203.0.113.20
RATH_NAME=example; RATH_CONTROL=2333; RATH_PUBLIC=443; RATH_LOCAL_PORT=8443
RATH_PROTO=both; RATH_TOKEN=abcdefghijklmnopqrstuvwx; RATH_KEY=-; RATH_TRANSPORT=websocket
gtm_rathole_render
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        config = tomllib.loads(result.stdout)['client']
        self.assertEqual(config['transport']['type'], 'websocket')
        self.assertIs(config['transport']['websocket']['tls'], False)
        self.assertNotIn('noise', config['transport'])
        result = bash('''P_ROLE=destination; P_NAME=vpn; P_HOST=192.0.2.10; P_LOCAL_IP=127.0.0.1; P_CONTROL=7000; P_PUBLIC=443
P_LOCAL_PORT=8443; P_TRANSPORT=tcp; P_PROTO=both; P_MUX=true; P_TOKEN=abcdefghijklmnopqrstuvwx; P_GROUP=vpn
gtm_frp_render
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        proxies = tomllib.loads(result.stdout)['proxies']
        self.assertEqual([(p['name'], p['type'], p['remotePort']) for p in proxies], [('vpn', 'tcp', 443), ('vpn-udp', 'udp', 443)])
        self.assertIn('loadBalancer', proxies[0])
        self.assertNotIn('loadBalancer', proxies[1])

    def test_removed_failed_units_are_cleared_only_for_owned_names(self):
        result = bash(r'''
systemctl() {
    case $1 in
        list-units) printf '%s\n' \
            'gtm-F000009.service not-found failed failed gtm-F000009.service' \
            'gre-tun-8.service not-found failed failed gre-tun-8.service' \
            'gtm-rathole-entrance-web.service not-found failed failed x' \
            'gtm-F000002.service loaded failed failed Forwarding F000002' \
            'gtm-other.service not-found failed failed gtm-other.service' \
            'gre-tun-1;x.service not-found failed failed injected';;
        reset-failed) printf '%s\n' "$2" >> "$CALLS";;
    esac
}
CALLS=$(mktemp); gtm_units_reset_stale || exit 9
printf '%s\n' gtm-F000009.service gre-tun-8.service gtm-rathole-entrance-web.service | cmp -s - "$CALLS" || { cat "$CALLS"; exit 10; }
rm -f "$CALLS"
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_rathole_existing_name_is_never_overwritten(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            config = folder/'gtm-rathole-entrance-example.toml'
            config.write_text('keep this key')
            result = bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; GTM_SERVICE_DIR=$GTM_CONFIG_DIR\n'
                          'RATH_ROLE=entrance; RATH_NAME=example\n'
                          'systemctl() { exit 90; }; gtm_rathole_create')
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(config.read_text(),'keep this key')

    def test_build_is_current(self):
        result = subprocess.run([shutil.which('python3') or shutil.which('python'), 'tools/build.py', '--check'], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_semantic_manager_version(self):
        result=bash('gtm_main --version')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),'v1.9.0')

    def test_deleted_connection_ids_are_not_reused(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder=Path(directory)
            (folder/'id-counter').write_text('11\n',newline='\n')
            result=bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; GTM_RECORDS=(); gtm_new_id')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,'F000012')

    def test_shell_syntax(self):
        for path in [ROOT / 'gre.sh', *sorted((ROOT / 'src').glob('*.sh'))]:
            result = subprocess.run([BASH, '-n'], input=path.read_bytes(), capture_output=True)
            self.assertEqual(result.returncode, 0, (path, result.stderr))

    def test_embedded_shell_syntax(self):
        source = (ROOT / 'gre.sh').read_text(encoding='utf-8')
        for body in re.findall(r"cat <<'?EOF'?[^\n]*\n(.*?)^EOF$", source, re.M | re.S):
            if body.startswith('#!/bin/bash') or body.startswith('# Tunnel Setup'):
                result = subprocess.run([BASH, '-n'], input=body.encode(), capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_ports_overflow_and_shell_input_rejected(self):
        result = bash('for value in 0 65536 18446744073709551617 "1;id" "$(printf nope)" -1; do gtm_port "$value" && exit 9; done\ngtm_port 00080 && gtm_port 65535')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_ip_validation_is_not_a_route_probe(self):
        result = bash('ip() { return 99; }; for ip in 0.0.0.0 192.0.2.1 ::1 fd00::10 2001:db8:0:0:0:0:0:1; do gtm_ip "$ip" || exit 8; done\nfor ip in 010.0.0.1 256.0.0.1 :1 1: 1::2::3 ::: ::ffff:192.0.2.1 :1::2 1::2: :1:: ::2:; do gtm_ip "$ip" && exit 9; done\ntrue')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_record_cannot_reach_renderer(self):
        for value in [record(name='$(id)'), record(protocol='icmp'), record(engine='eval'),
                      record(engine='haproxy', protocol='udp'), record(strategy='leastconn'),
                      record(targets='203.0.113.20:443@0'), record(bind='0.0.0.0', targets='[2001:db8::2]:443'), record(version='2'),
                      record(engine='haproxy', strategy='random'),
                      record(bind='0:0:0:0:0:0:0:0',targets='203.0.113.20:443'),
                      record(targets='[:1::2]:443'),
                      record(bind='192.0.2.10', targets='192.0.2.10:443'),
                      record(strategy='random', targets='203.0.113.20:443@1,203.0.113.20:0443@2')]:
            result = bash('IFS= read -r row\ngtm_record_validate "$row"', value+'\n')
            self.assertNotEqual(result.returncode, 0, value)

    def test_ipv6_keys_match_standard_library(self):
        addresses=['::', '::1', 'fd00:10::2', '2001:DB8:0:0:0:1:0:0', 'ffff::abcd',
                   '1:2:3:4:5:6:7:8', '1::', '::0001:00AB']
        addresses += [str(ipaddress.IPv6Address(n)) for n in [1, 65536, 2**64, 2**127, 2**128-1]]
        for address in addresses:
            result=bash('gtm_ip_key '+shlex.quote(address))
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,ipaddress.IPv6Address(address).packed.hex())

    def test_equivalent_ipv6_listeners_and_targets_are_rejected(self):
        first=record(bind='2001:db8::1',targets='[2001:db8::2]:443')
        second=record(id='F000002',bind='2001:0DB8:0:0:0:0:0:1',targets='[2001:db8::3]:443')
        result=load_state(first+'\n'+second+'\n')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Listener conflicts', result.stderr)
        for targets in ['[2001:0db8:0:0:0:0:0:1]:443',
                        '[2001:db8::2]:443,[2001:0DB8:0:0:0:0:0:2]:443@2']:
            result=bash('IFS= read -r row; gtm_record_validate "$row"',record(bind='2001:db8::1',strategy='random',targets=targets)+'\n')
            self.assertNotEqual(result.returncode,0)

    def test_relays_cannot_hide_conflicts_behind_interfaces(self):
        rows=[record(engine='realm',interface='eth0'),record(engine='haproxy',id='F000002',interface='eth1')]
        result=load_state('\n'.join(rows)+'\n')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Listener conflicts', result.stderr)

    def test_offline_cli_validates_and_previews_without_mutations(self):
        code=r'''
gtm_prepare() { exit 81; }; gtm_lock() { exit 82; }; gtm_preflight() { exit 83; }
systemctl() { exit 84; }; nft() { exit 85; }; iptables() { exit 86; }
'''
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            state=Path(directory)/'state.tsv'; state.write_text(record()+'\n',newline='\n')
            previous=state.read_bytes()
            for action in ['--validate','--plan']:
                result=bash(code+'gtm_main '+action+' --state-file '+shlex.quote(state.as_posix()))
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(state.read_bytes(),previous)
                if action == '--plan':
                    self.assertIn('nothing applied',result.stdout)
                    self.assertIn('add table inet gre_manager',result.stdout)
        result=bash('gtm_main --validate --state-file missing-state-file')
        self.assertNotEqual(result.returncode,0)
        result=bash('gtm_main --plan --doctor')
        self.assertEqual(result.returncode,2)

    def test_link_dependencies_include_disabled_and_ipv6_records(self):
        rows=[record(targets='10.0.10.2:443',enabled='0'),
              record(id='F000002',bind='2001:db8::1',targets='[FD00:0010:0:0::2]:443'),
              record(id='F000003',port='8443',interface='gre-out-10'),
              record(id='F000004',port='10443',targets='10.0.100.2:443')]
        code='IFS= read -r -d "" rows || :\ngtm_load_records() { mapfile -t GTM_RECORDS <<< "$rows"; }; gtm_link_dependents 10 || exit; printf "%s\\n" "${GTM_DEPENDENTS[@]}"'
        result=bash(code,'\n'.join(rows))
        self.assertEqual(result.returncode,0,result.stderr)
        for connection_id in ['F000001','F000002','F000003']: self.assertIn(connection_id,result.stdout)
        self.assertNotIn('F000004',result.stdout)

    def test_local_listener_check_respects_bind_address_and_wildcards(self):
        code=r'''
IFS= read -r listener
ss() { printf '%s\n' "$listener"; }
gtm_listener_check tcp 192.0.2.10 443
'''
        for address, expected in [('127.0.0.1',0),('192.0.2.10',1),('0.0.0.0',1),('*',1),('[::]',1)]:
            result=bash(code,f'LISTEN 0 4096 {address}:443 0.0.0.0:*\n')
            self.assertEqual(result.returncode,expected,(address,result.stderr))

    def test_nft_owns_only_its_table_and_scopes_snat(self):
        result = render('nftables', 'GTM_RECORDS=("$line"); gtm_nft_render', protocol='both', strategy='random', targets='203.0.113.20:443@2,203.0.113.21:8443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('flush ruleset', result.stdout)
        self.assertNotIn('flush table', result.stdout)
        # One batch recreates the owned table, so stale balancing chains vanish.
        self.assertTrue(result.stdout.startswith(
            'add table inet gre_manager\ndelete table inet gre_manager\nadd table inet gre_manager\n'))
        self.assertIn('numgen random mod 3 vmap', result.stdout)
        self.assertIn('ct original ip daddr 192.0.2.10', result.stdout)
        # Balancing chains count each destination's new flows (NAT hook).
        self.assertIn('meta l4proto udp counter dnat ip to 203.0.113.21:8443', result.stdout)

    def test_disabled_forward_has_no_rules(self):
        result = render('nftables', 'GTM_RECORDS=("$line"); gtm_nft_render', enabled='0')
        self.assertEqual(result.returncode, 0)
        self.assertNotIn('203.0.113.20', result.stdout)
        # The owned table is removed entirely, not left with empty base chains.
        self.assertEqual(result.stdout, 'add table inet gre_manager\ndelete table inet gre_manager\n')

    def test_wildcard_kernel_bind_matches_every_local_address(self):
        # Additional IPs: an unspecified bind must not pin one destination address.
        result = render('nftables', 'GTM_RECORDS=("$line"); gtm_nft_render', bind='0.0.0.0', strategy='random',
                        targets='203.0.113.20:443@1,203.0.113.21:443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('add rule inet gre_manager pre meta nfproto ipv4 fib daddr type local tcp dport 443 counter numgen', result.stdout)
        self.assertNotIn('daddr 0.0.0.0', result.stdout)
        self.assertNotIn('ct original ip daddr', result.stdout)
        self.assertIn('ct status dnat ct original proto-dst 443 counter masquerade', result.stdout)
        result = render('nftables', 'GTM_RECORDS=("$line"); gtm_nft_render', bind='::', targets='[2001:db8::20]:443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('pre meta nfproto ipv6 fib daddr type local tcp dport 443 counter dnat ip6 to [2001:db8::20]:443', result.stdout)
        for table in ['nat', 'filter', 'mangle']:
            result = render('iptables', 'GTM_RECORDS=("$line"); gtm_iptables_render 4 ' + table, bind='0.0.0.0', interface='eth1')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('0.0.0.0', result.stdout)
            self.assertNotIn('--ctorigdst ', result.stdout)
        result = render('iptables', 'GTM_RECORDS=("$line"); gtm_iptables_render 4 nat', bind='0.0.0.0', interface='eth1')
        self.assertIn('-A GTM_PRE -m addrtype --dst-type LOCAL -i eth1 -p tcp --dport 443 ', result.stdout)
        self.assertIn('--ctdir ORIGINAL --ctorigdstport 443 ', result.stdout)

    def test_kernel_ipv4_and_ipv6_listeners_share_a_port(self):
        # Kernel rules are family-specific, so dual-stack forwards may reuse a port.
        four = record(bind='0.0.0.0')
        six = record(id='F000002', bind='::', targets='[2001:db8::20]:443')
        result = load_state(four+'\n'+six+'\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = load_state(four+'\n'+record(id='F000002', engine='iptables', bind='2001:db8::1', targets='[2001:db8::20]:443')+'\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        # A relay socket on :: may accept IPv4 too, so mixed engines stay strict.
        result = load_state(four+'\n'+record(id='F000002', engine='realm', bind='::', targets='[2001:db8::20]:443')+'\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Listener conflicts', result.stderr)

    def test_return_routes_detect_policy_routed_addresses(self):
        code = r'''
ip() {
    case "$*" in
        '-o -4 address show scope global') printf '2: eth0    inet 192.0.2.10/24 brd x\n3: eth1    inet 198.51.100.10/24 brd x\n3: eth1    inet 198.51.100.11/32 brd x\n';;
        '-o -6 address show scope global') printf '3: eth1    inet6 2001:db8:5::10/64 scope global\n';;
        *'from 192.0.2.10') printf '1.1.1.1 from 192.0.2.10 via 192.0.2.1 dev eth0 uid 0 \\    cache\n';;
        *'from 198.51.100.1'?) printf '1.1.1.1 from %s via 198.51.100.1 dev eth1 table 200 uid 0 \\    cache\n' "${*: -1}";;
        *'from 2001:db8:5::10') printf '2606:4700:4700::1111 from :: via fe80::1 dev eth1 table isp2 proto ra uid 0 pref medium\n';;
        *) return 1;;
    esac
}
gtm_return_routes_detect
printf '%s\n' "${GTM_RT_ADDRS[@]}" -- "${GTM_RT_RULES[@]}"
'''
        result = bash(code)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Sorted table names give stable marks: "200" < "isp2".
        self.assertEqual(result.stdout.split('\n'), [
            '4|198.51.100.10|0x1000000|200|eth1', '4|198.51.100.11|0x1000000|200|eth1',
            '6|2001:db8:5::10|0x2000000|isp2|eth1', '--',
            '4|31001|0x1000000|200', '6|31002|0x2000000|isp2', ''])

    def test_return_route_marks_render_only_for_policy_routed_entrances(self):
        marks = ('GTM_RT_ADDRS=("4|198.51.100.10|0x1000000|200|eth1" "6|2001:db8:5::10|0x2000000|isp2|eth1"); '
                 'GTM_RT_RULES=("4|31001|0x1000000|200" "6|31002|0x2000000|isp2"); GTM_RECORDS=("$line"); ')
        result = render('nftables', marks + 'gtm_nft_render', bind='0.0.0.0', interface='eth1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('add chain inet gre_manager rtmark { type filter hook prerouting priority -150; policy accept; }', result.stdout)
        self.assertIn('rtmark ct direction reply ct mark and 0xf000000 == 0x2000000 meta mark set meta mark and 0xf0ffffff or 0x2000000', result.stdout)
        mark = 'add rule inet gre_manager pre ip daddr 198.51.100.10 iifname "eth1" tcp dport 443 ct mark set ct mark and 0xf0ffffff or 0x1000000 comment "gtm-F000001"\n'
        self.assertIn(mark + 'add rule inet gre_manager pre meta nfproto ipv4 fib daddr type local', result.stdout)
        self.assertNotIn('ip6 daddr 2001:db8:5::10', result.stdout)
        # An explicit bind marks only its own address.
        result = render('nftables', marks + 'gtm_nft_render', bind='192.0.2.10')
        self.assertNotIn('ct mark set', result.stdout)
        result = render('iptables', marks + 'gtm_iptables_render 4 nat', bind='198.51.100.10', strategy='random',
                        targets='203.0.113.20:443@1,203.0.113.21:443@1')
        self.assertEqual(result.stdout.count('-j CONNMARK --set-xmark 0x1000000/0xf000000'), 1, result.stdout)
        self.assertIn('-A GTM_PRE -d 198.51.100.10 -p tcp --dport 443 -m comment --comment gtm-F000001 -j CONNMARK', result.stdout)
        result = render('iptables', marks + 'gtm_iptables_render 4 mangle')
        self.assertIn(':GTM_RTM - [0:0]\n-F GTM_RTM\n-A GTM_RTM -m conntrack --ctdir REPLY -m connmark --mark 0x1000000/0xf000000 -m comment --comment gtm-return -j MARK --set-xmark 0x1000000/0xf000000\n', result.stdout)
        self.assertNotIn('0x2000000', result.stdout)
        # Offline previews never probe routes, so they render no marks.
        result = render('nftables', 'GTM_RECORDS=("$line"); gtm_nft_render', bind='0.0.0.0')
        self.assertNotIn('rtmark', result.stdout)
        self.assertNotIn('ct mark', result.stdout)

    def test_return_rules_reconcile_only_owned_fwmark_rules(self):
        code = r'''
calls=()
ip() {
    case "$*" in
        '-4 rule show') printf '0:\tfrom all lookup local\n1000:\tfrom 198.51.100.10 lookup 200\n31001:\tfrom all fwmark 0x1000000/0xf000000 lookup 200\n31003:\tfrom all fwmark 0x3000000/0xf000000 lookup old\n31005:\tfrom all fwmark 0x5 lookup foreign\n32766:\tfrom all lookup main\n';;
        '-6 rule show') printf '0:\tfrom all lookup local\n32766:\tfrom all lookup main\n';;
        *) calls+=("$*");;
    esac
}
GTM_RT_RULES=("4|31001|0x1000000|200" "6|31002|0x2000000|isp2")
gtm_return_rules_apply
printf '%s\n' "${calls[@]}"
'''
        result = bash(code)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            '-4 rule del pref 31003 fwmark 0x3000000/0xf000000 lookup old',
            '-6 rule add pref 31002 fwmark 0x2000000/0xf000000 lookup isp2'])

    def test_flows_reset_deletes_only_one_forwards_dnat_flows(self):
        wildcard = record(protocol='both', bind='0.0.0.0', strategy='roundrobin', targets='203.0.113.20:443@1,203.0.113.21:8443@1')
        explicit = record(id='F000002', engine='iptables', bind='192.0.2.11', port='9000', targets='203.0.113.30:9001@1')
        relay = record(id='F000003', engine='haproxy', port='7000', targets='203.0.113.40:7000@1')
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            state = Path(directory) / 'state.tsv'
            state.write_text('\n'.join([wildcard, explicit, relay]) + '\n', newline='\n')
            stub = ('GTM_STATE=' + shlex.quote(state.as_posix()) + '\n'
                    'conntrack() { printf "%s\\n" "$*" >> "$GTM_STATE.calls"; '
                    'printf "conntrack v1.4.8 (conntrack-tools): 2 flow entries have been deleted.\\n" >&2; return 1; }\n')
            result = bash(stub + 'gtm_flows_reset F000001 && gtm_flows_reset F000002 && cat "$GTM_STATE.calls"')
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertIn('Cleared 8 tracked flow(s) for F000001; TCP clients must reconnect.', lines)
            self.assertIn('Cleared 2 tracked flow(s) for F000002; TCP clients must reconnect.', lines)
            self.assertEqual([line for line in lines if line.startswith('-D')], [
                '-D -f ipv4 -p tcp --orig-port-dst 443 --reply-src 203.0.113.20 --reply-port-src 443',
                '-D -f ipv4 -p tcp --orig-port-dst 443 --reply-src 203.0.113.21 --reply-port-src 8443',
                '-D -f ipv4 -p udp --orig-port-dst 443 --reply-src 203.0.113.20 --reply-port-src 443',
                '-D -f ipv4 -p udp --orig-port-dst 443 --reply-src 203.0.113.21 --reply-port-src 8443',
                '-D -f ipv4 -p tcp --orig-port-dst 9000 --reply-src 203.0.113.30 --reply-port-src 9001 --orig-dst 192.0.2.11'])
            for code, message in [('gtm_flows_reset F000003', 'Only kernel forwards keep conntrack mappings.'),
                                  ('gtm_flows_reset F000009', 'Connection not found.'),
                                  ('gtm_flows_reset "F1;reboot"', 'Invalid connection ID.')]:
                result = bash(stub + code)
                self.assertNotEqual(result.returncode, 0, code)
                self.assertIn(message, result.stderr)
            failing = ('GTM_STATE=' + shlex.quote(state.as_posix()) + '\n'
                       'conntrack() { printf "conntrack v1.4.8: Operation not permitted\\n" >&2; return 1; }\n')
            result = bash(failing + 'gtm_flows_reset F000001')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('conntrack failed', result.stderr)

    def test_api_allowlists_maintenance_operations(self):
        source = (ROOT / 'src' / 'api.sh').read_text()
        self.assertIn('kernel-refresh) (($#==0))', source)
        self.assertIn('flows-reset) (($#==1))', source)
        result = bash('gtm_api flows-reset')
        self.assertEqual(result.returncode, 2)
        self.assertIn('forward-exclude) (($#==2))', source)
        for code in ['gtm_api forward-exclude F000001', 'gtm_api tuning-plan', 'gtm_api tuning-status extra']:
            self.assertEqual(bash(code).returncode, 2, code)

    def test_failover_exclusions_send_new_flows_only_to_live_destinations(self):
        targets = '203.0.113.20:443@2,203.0.113.21:8443@1,203.0.113.22:443@1'
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            run = shlex.quote(Path(directory).as_posix())
            def nft(listing):
                write = ('printf %s ' + shlex.quote(listing) + ' > "$GTM_RUN_DIR/excluded.tsv"\n' if listing
                         else 'rm -f "$GTM_RUN_DIR/excluded.tsv"\n')
                return render('nftables', 'GTM_RUN_DIR=' + run + '\n' + write + 'GTM_RECORDS=("$line"); gtm_nft_render',
                              strategy='random', targets=targets)
            result = nft('F000001\t' + targets + '\t2\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('numgen random mod 3 vmap { 0-1 : jump b_F000001_tcp_0, 2 : jump b_F000001_tcp_2 }', result.stdout)
            # The excluded destination keeps its chain and accept rules for established flows.
            self.assertIn('add rule inet gre_manager b_F000001_tcp_1 meta l4proto tcp counter dnat ip to 203.0.113.21:8443', result.stdout)
            self.assertIn('ip saddr 203.0.113.21 tcp sport 8443 ct state established', result.stdout)
            full = 'numgen random mod 4 vmap { 0-1 : jump b_F000001_tcp_0, 2 : jump b_F000001_tcp_1, 3 : jump b_F000001_tcp_2 }'
            # Invalid positions, another record or excluding everything keeps the full map.
            for listing in ['', 'F000001\t203.0.113.20:443@2\t2\n', 'F000002\t' + targets + '\t2\n', 'F000001\t' + targets + '\t1,2,3\n']:
                result = nft(listing)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(full, result.stdout, listing)
            # Reordering, replacing a sibling and changing weights keep the
            # same failed endpoint out. A different port has a different identity.
            old = '203.0.113.21:8443@6,203.0.113.99:443@1'
            result = nft('F000001\t' + old + '\t1\n')
            self.assertIn('numgen random mod 3 vmap { 0-1 : jump b_F000001_tcp_0, 2 : jump b_F000001_tcp_2 }', result.stdout)
            result = nft('F000001\t' + old.replace('8443','8444') + '\t1\n')
            self.assertIn(full, result.stdout)
            write = 'printf "F000001\\t%s\\t1\\n" ' + shlex.quote(targets) + ' > "$GTM_RUN_DIR/excluded.tsv"\n'
            result = render('iptables', 'GTM_RUN_DIR=' + run + '\n' + write + 'GTM_RECORDS=("$line"); gtm_iptables_render 4 nat',
                            strategy='random', targets=targets)
            self.assertEqual(result.returncode, 0, result.stderr)
            dnat = [line for line in result.stdout.splitlines() if '-j DNAT' in line]
            self.assertEqual(len(dnat), 2, result.stdout)
            self.assertIn('--probability 0.5000000000 -j DNAT --to-destination 203.0.113.21:8443', dnat[0])
            self.assertNotIn('statistic', dnat[1])
            self.assertIn('203.0.113.22:443', dnat[1])

    def test_failover_reports_missing_and_partial_cleanup_without_undoing_exclusion(self):
        forward = record(strategy='source', targets='203.0.113.20:443@1,203.0.113.21:8443@1')
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            (folder / 'state.tsv').write_text(forward + '\n', newline='\n')
            stub = ('GTM_RUN_DIR=' + shlex.quote(folder.as_posix()) + '\n'
                    'GTM_STATE="$GTM_RUN_DIR/state.tsv"\n'
                    'gtm_kernel_apply() { :; }\n')
            for status, tool in [
                    ('missing', 'command() { [[ $2 != conntrack ]] && builtin command "$@"; }'),
                    ('partial', 'conntrack() { return 1; }')]:
                result = bash(stub + tool + '\ngtm_forward_exclude F000001 2')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('flow-reset\t' + status, result.stdout)
                self.assertTrue((folder / 'excluded.tsv').read_text().endswith('\t2\n'))
                (folder / 'excluded.tsv').unlink()

    def test_forward_exclude_updates_runtime_list_and_clears_dead_flows(self):
        forward = record(strategy='roundrobin', targets='203.0.113.20:443@1,203.0.113.21:8443@1')
        relay = record(id='F000003', engine='haproxy', port='7000', targets='203.0.113.40:7000@1')
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder = Path(directory)
            state = folder / 'state.tsv'
            state.write_text('\n'.join([forward, relay]) + '\n', newline='\n')
            stub = ('GTM_STATE=' + shlex.quote(state.as_posix()) + '; GTM_RUN_DIR=' + shlex.quote(folder.as_posix()) + '\n'
                    'gtm_kernel_apply() { printf "apply\\n" >> "$GTM_RUN_DIR/calls"; }\n'
                    'conntrack() { printf "%s\\n" "$*" >> "$GTM_RUN_DIR/calls"; '
                    'printf "1 flow entries have been deleted.\\n" >&2; return 0; }\n')
            result = bash(stub + 'gtm_forward_exclude F000001 2 && gtm_forward_exclude F000001 2 && cat "$GTM_RUN_DIR/excluded.tsv"')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('F000001\t203.0.113.20:443@1,203.0.113.21:8443@1\t2', result.stdout)
            self.assertEqual(result.stdout.count('flow-reset\t1\n'), 1)
            calls = (folder / 'calls').read_text().splitlines()
            # Flows are cleared once, for the newly excluded destination only.
            self.assertEqual(calls, ['apply', '-D -f ipv4 -p tcp --orig-port-dst 443 --reply-src 203.0.113.21 --reply-port-src 8443 --orig-dst 192.0.2.10', 'apply'])
            stale = bash(stub + 'gtm_forward_exclude F000001 1 "203.0.113.21:8443@1,203.0.113.20:443@1"')
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn('changed since the probe', stale.stderr)
            previous = (folder / 'excluded.tsv').read_bytes()
            failed = bash(stub + 'gtm_kernel_apply() { return 1; }; gtm_forward_exclude F000001 1')
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual((folder / 'excluded.tsv').read_bytes(), previous)
            self.assertEqual((folder / 'calls').read_text().splitlines(), calls)
            result = bash(stub + 'gtm_forward_exclude F000001 - && cat "$GTM_RUN_DIR/excluded.tsv"')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('F000001', result.stdout.replace('All destinations of F000001', ''))
            for code, message in [('gtm_forward_exclude F000001 1,2', 'At least one destination'),
                                  ('gtm_forward_exclude F000001 5', 'not part of this connection'),
                                  ('gtm_forward_exclude F000003 1', 'enabled kernel forwards'),
                                  ('gtm_forward_exclude F000001 "1;id"', 'Invalid failover request')]:
                result = bash(stub + code)
                self.assertNotEqual(result.returncode, 0, code)
                self.assertIn(message, result.stderr)

    def test_wildcard_kernel_bind_conflicts_with_specific_listener_on_its_port(self):
        wildcard = record(bind='0.0.0.0')
        specific = record(id='F000002', engine='iptables', bind='192.0.2.11', targets='203.0.113.30:443')
        other_port = record(id='F000003', bind='192.0.2.11', port='8443')
        # The loader accepts regular files only, so stage stdin in a file.
        (ROOT / '.work').mkdir(exist_ok=True)
        load = 'state=$(mktemp "$PWD/.work/state.XXXXXX"); cat > "$state"; gtm_load_records "$state"; loaded=$?; rm -f "$state"\n'
        result = bash(load + 'exit "$loaded"', wildcard+'\n'+specific+'\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Listener conflicts: F000002 and F000001', result.stderr)
        result = bash(load + '((loaded == 0)) && printf "%s\\n" "${#GTM_RECORDS[@]}"', wildcard+'\n'+other_port+'\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '2')

    def test_restore_points_keep_only_newest_generated_files(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            backups = Path(directory) / 'backups'
            backups.mkdir()
            names = [f'2026010{day}T000000-1-1.tsv' for day in range(1, 6)]
            for name in names + ['cleanup-20260101T000000-1-1.tsv', 'manual.tsv']:
                (backups / name).write_text('# state\n')
            result = bash('GTM_CONFIG_DIR=' + shlex.quote(Path(directory).as_posix()) + '\nGTM_RESTORE_POINTS=2 gtm_prune_restore_points')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(p.name for p in backups.iterdir()),
                             sorted(names[-2:] + ['cleanup-20260101T000000-1-1.tsv', 'manual.tsv']))
            result = bash('GTM_CONFIG_DIR=' + shlex.quote(Path(directory).as_posix()) + '\nGTM_RESTORE_POINTS=x gtm_prune_restore_points')
            self.assertNotEqual(result.returncode, 0)

    def test_iptables_probability_preserves_weight_and_groups(self):
        result = render('iptables', 'GTM_RECORDS=("$line"); gtm_iptables_render 4 nat', strategy='random', targets='203.0.113.20:443@3,203.0.113.21:443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--probability 0.7500000000', result.stdout)
        self.assertEqual(result.stdout.count(' -j DNAT '), 2)
        self.assertIn('--ctorigdst 192.0.2.10 --ctorigdstport 443', result.stdout)

    def test_realm_config_has_real_endpoints_and_logging(self):
        result = render('realm', 'gtm_realm_render', protocol='both', strategy='roundrobin', targets='203.0.113.20:443@2,[2001:db8::1]:8443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = tomllib.loads(result.stdout)
        self.assertEqual(parsed['log']['level'], 'warn')
        self.assertTrue(parsed['network']['use_udp'])
        self.assertFalse(parsed['network']['no_tcp'])
        self.assertEqual(parsed['endpoints'][0]['balance'], 'roundrobin: 2, 1')
        self.assertEqual(parsed['endpoints'][0]['extra_remotes'], ['[2001:db8::1]:8443'])

    def test_haproxy_failover_and_checks(self):
        result = render('haproxy', 'gtm_haproxy_render', strategy='failover', targets='203.0.113.20:443@1,203.0.113.21:443@1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('mode tcp', result.stdout)
        self.assertIn('target1 203.0.113.20:443 weight 1 check', result.stdout)
        self.assertIn('target2 203.0.113.21:443 weight 1 check inter 3s fall 3 rise 2 backup', result.stdout)

    def test_frp_transports_have_valid_toml_and_authenticated_sides(self):
        for role in ['entrance', 'destination']:
            for transport in ['tcp', 'websocket', 'wss', 'quic']:
                result = bash(f'P_ROLE={role}; P_NAME=site-a; P_HOST=192.0.2.10; P_CONTROL=7000; P_PUBLIC=443; P_LOCAL_IP=127.0.0.1; P_LOCAL_PORT=8443; P_TRANSPORT={transport}; P_PROTO=tcp; P_MUX=true; P_TOKEN=abcdefghijklmnopqrstuvwx; P_GROUP=sites; P_INTERNAL=7001; P_GATEWAY_CERT=/etc/ssl/site.pem; P_TLS_CA=/etc/ssl/site.crt; gtm_frp_render')
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = tomllib.loads(result.stdout)
                self.assertEqual(parsed['auth']['method'], 'token')
                self.assertEqual(parsed['log']['to'], 'console')
                if role == 'destination':
                    self.assertEqual(parsed['transport']['protocol'], transport)
                    self.assertTrue(parsed['transport']['tls']['enable'])
                    self.assertEqual(parsed['proxies'][0]['loadBalancer']['group'], 'sites')
                else:
                    self.assertEqual(parsed['allowPorts'], [{'single':443}])

    def test_duplicate_listener_is_rejected_before_mutation(self):
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            source = Path(directory) / 'connections.tsv'
            source.write_text(record()+'\n'+record(id='F000002',engine='realm')+'\n', newline='\n')
            result = bash('gtm_load_records '+shlex.quote(source.as_posix()))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Listener conflicts', result.stderr)

    def test_failed_apply_restores_previous_state(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder=Path(directory)
            (folder/'backups').mkdir()
            state=folder/'connections.tsv'
            previous=record(name='Previous')+'\n'
            state.write_text(previous,encoding='utf-8',newline='\n')
            result=bash('GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; gtm_paths\n'
                        'gtm_preflight() { return 0; }\n'
                        'gtm_install_runner() { return 0; }\n'
                        'gtm_kernel_apply() { gtm_load_records || return; [[ ${GTM_RECORDS[0]} == *Previous* ]]; }\n'
                        'gtm_relays_apply() { return 0; }\n'
                        'IFS= read -r row; GTM_RECORDS=("$row"); gtm_commit',record(name='Replacement')+'\n')
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(state.read_text(encoding='utf-8'),previous)
            self.assertEqual(len(list((folder/'backups').glob('*.tsv'))),1)

    def test_preflight_failure_keeps_state_and_skips_apply(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder=Path(directory); (folder/'backups').mkdir()
            previous=record(name='Previous')+'\n'
            state=folder/'connections.tsv'; state.write_text(previous,newline='\n')
            code='GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; gtm_paths\n'+r'''
gtm_preflight() { return 1; }
gtm_install_runner() { exit 91; }; gtm_kernel_apply() { exit 92; }; gtm_relays_apply() { exit 93; }
IFS= read -r row; GTM_RECORDS=("$row"); gtm_commit
'''
            result=bash(code,record(name='Replacement')+'\n')
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertEqual(state.read_text(),previous)
            self.assertEqual(sorted(p.name for p in folder.iterdir()),['backups','connections.tsv'])

    def test_relay_recovery_is_attempted_even_when_kernel_recovery_fails(self):
        (ROOT / '.work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.work') as directory:
            folder=Path(directory); (folder/'backups').mkdir()
            previous=record(name='Previous')+'\n'
            state=folder/'connections.tsv'; state.write_text(previous,newline='\n')
            code='GTM_CONFIG_DIR='+shlex.quote(folder.as_posix())+'; gtm_paths\n'+r'''
gtm_preflight() { :; }; gtm_install_runner() { :; }
gtm_kernel_apply() { return 1; }
gtm_relays_apply() { [[ ${GTM_RECORDS[0]} == *Previous* ]] || return 1; printf 'restored\n' > "$GTM_CONFIG_DIR/relay-recovery"; }
IFS= read -r row; GTM_RECORDS=("$row"); gtm_commit
'''
            result=bash(code,record(name='Replacement')+'\n')
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertEqual(state.read_text(),previous)
            self.assertEqual((folder/'relay-recovery').read_text(),'restored\n')
            self.assertIn('Recovery needs attention',result.stderr)

    def test_wildcard_relay_cannot_loop_to_its_own_local_port(self):
        for target, expected in [('192.0.2.10:443@1', False), ('203.0.113.20:443@1', True), ('192.0.2.10:8443@1', True), ('[::ffff:c000:20a]:443@1', False), ('[::ffff:cb00:7114]:443@1', True)]:
            result = bash('ip() { printf "2: eth0 inet 192.0.2.10/24 scope global eth0\\n"; }\nIFS= read -r row; gtm_record_validate "$row" || exit 8\ngtm_relay_loop_check', record(engine='haproxy', bind='0.0.0.0', targets=target)+'\n')
            self.assertEqual(result.returncode == 0, expected, result.stderr)

    def test_dns_presets_match_the_panel(self):
        import json
        presets = json.loads((ROOT/'panel/internal/model/dns_presets.json').read_text(encoding='utf-8'))
        result = bash('printf "%s\\n" "${GTM_SYSDNS_PRESETS[@]}"')
        self.assertEqual(result.stdout.split('\n')[:-1], [p['name']+'|'+' '.join(p['servers']) for p in presets])
        self.assertEqual(bash(' && '.join(f'gtm_sysdns_server {s}' for p in presets for s in p['servers']+p['ipv6'])).returncode, 0)

    def test_without_arguments_the_script_installs_the_panel(self):
        result = bash('gtm_install_panel() { printf "INSTALL:%s\\n" "$*"; }\ngtm_main')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'INSTALL:')
        result = bash('gtm_install_panel() { printf "INSTALL:%s\\n" "$*"; }\ngtm_main --quick --port 8443')
        self.assertEqual(result.stdout.strip(), 'INSTALL:--quick --port 8443')
        # Inspection flags never reach the installer and still reject extras.
        result = bash('gtm_install_panel() { exit 9; }\ngtm_main --validate --state-file missing --quick')
        self.assertEqual(result.returncode, 2)
        result = bash('gtm_main --help')
        self.assertEqual(result.returncode, 0)
        self.assertIn('web panel', result.stdout)
        self.assertTrue(result.stdout.isascii())

    def test_terminal_menus_are_gone(self):
        script = (ROOT / 'gre.sh').read_text(encoding='utf-8')
        for name in ['gtm_modern_menu', 'gtm_new_forward', 'gtm_header', 'gtm_read', 'gtm_panel_menu', 'igre']:
            self.assertNotRegex(script, r'\b' + name + r'\b')
        result = bash('gtm_confirm </dev/null')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main(verbosity=2)
