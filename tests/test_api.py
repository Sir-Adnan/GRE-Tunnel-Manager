"""Noninteractive web/CLI boundary regressions without host mutation."""
import shlex
import tempfile
from pathlib import Path
import unittest
from test_manager import ROOT, bash, record


class APITests(unittest.TestCase):
    def test_readonly_state_never_installs_or_calls_network(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            path=Path(directory)/'connections.tsv'
            path.write_text(record()+'\n',encoding='utf-8',newline='\n')
            result=bash('GTM_STATE='+shlex.quote(path.as_posix())+'\n'
                        'gtm_prepare() { exit 90; }; ip() { exit 91; }; systemctl() { exit 92; }\n'
                        'gtm_api state')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),record())

    def test_stale_bulk_selection_does_not_commit(self):
        old=record(engine='realm')
        result=bash('gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }\n'
                    'gtm_load_records() { GTM_RECORDS=('+shlex.quote(old)+'); }\n'
                    'gtm_commit() { echo BAD_COMMIT; }\n'
                    'gtm_api_change delete', old.replace('Example service','Changed service')+'\n')
        self.assertNotEqual(result.returncode,0)
        self.assertNotIn('BAD_COMMIT',result.stdout)

    def test_delete_preserves_other_engines_and_realm_options(self):
        first=record(engine='haproxy')
        second=record(engine='realm',id='F000002',port='444',version='3')+'\tudp_timeout=60;send_proxy=false'
        result=bash('gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }\n'
                    'gtm_load_records() { GTM_RECORDS=('+shlex.quote(first)+' '+shlex.quote(second)+'); }\n'
                    'gtm_commit() { printf "%s\\n" "${GTM_RECORDS[@]}"; }\n'
                    'gtm_api_change delete', first+'\n')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),second)

    def split(self, directory, commit, replacement, *extra):
        old=record(engine='nftables',port='2000-2002')
        firewall=Path(directory)/'firewall.tsv'
        firewall.write_text('# Traffic Manager firewall v1\naccess\tF000001\tallow\t0\t0\t198.51.100.0/24\nufw\tF000001\naccess\tF000009\tdeny\t0\t0\t192.0.2.1\n',encoding='utf-8',newline='\n')
        result=bash('GTM_CONFIG_DIR='+shlex.quote(Path(directory).as_posix())+'\n'
                    'gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }\n'
                    'gtm_listener_check() { printf "check %s\\n" "$3"; }; gtm_legacy_listener_check() { :; }\n'
                    'gtm_load_records() { GTM_RECORDS=('+shlex.quote(old)+'); }\n'
                    'gtm_commit() { cat "$GTM_CONFIG_DIR/firewall.tsv"; printf "%s\\n" "${GTM_RECORDS[@]}"; '+commit+'; }\n'
                    'gtm_api_change update', '\n'.join([old,replacement,*extra])+'\n')
        return result,firewall.read_text(encoding='utf-8')

    def test_update_moves_a_range_to_a_relay_as_one_connection_per_port(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            parts=[record(engine='realm',id=i,port=p) for i,p in [('F000001','2000'),('F000000','2001'),('F000000','2002')]]
            result,firewall=self.split(directory,'return 0',*parts)
            self.assertEqual(result.returncode,0,result.stderr)
            rows=[line.split('\t') for line in result.stdout.splitlines() if line.startswith('F')]
            self.assertEqual([(r[0],r[2],r[5]) for r in rows],[('F000001','realm','2000'),('F000002','realm','2001'),('F000003','realm','2002')])
            # The access list is in place before the new listeners start.
            self.assertIn('access\tF000003\tallow\t0\t0\t198.51.100.0/24',result.stdout)
            self.assertIn('ufw\tF000002\n',firewall)
            self.assertEqual((Path(directory)/'id-counter').read_text().strip(),'3')

    def test_a_failed_split_leaves_no_firewall_rule_behind(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            parts=[record(engine='realm',id=i,port=p) for i,p in [('F000001','2000'),('F000000','2001')]]
            result,firewall=self.split(directory,'return 1',*parts)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(firewall.count('access'),2)
            self.assertNotIn('F000002',firewall)
            self.assertIn('F000009',firewall)

    def test_new_rows_are_accepted_only_by_an_update(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            result,_=self.split(directory,'return 0',record(engine='realm',id='F000000',port='2000'))
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('F000002',result.stdout)

    def test_realm_v3_rendering_and_injection_rejection(self):
        line=record(engine='realm',protocol='both',version='3')+'\tudp_timeout=60;tcp_keepalive=30;accept_proxy=true;log=error'
        result=bash('IFS= read -r line\ngtm_record_validate "$line" && gtm_realm_render',line+'\n')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('udp_timeout = 60',result.stdout)
        self.assertIn('accept_proxy = true',result.stdout)
        self.assertIn('level = "error"',result.stdout)
        for option in ['udp_timeout=0','log=$(id)','accept_proxy=yes','send_proxy_version=3','raw=exec','udp_timeout=60;udp_timeout=70']:
            result=bash('IFS= read -r line\ngtm_record_validate "$line"',record(engine='realm',version='3')+'\t'+option+'\n')
            self.assertNotEqual(result.returncode,0,option)

    def test_gre_creation_validates_and_keeps_wire_contract(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            path=Path(directory)
            result=bash('GTM_SERVICE_DIR='+shlex.quote(path.as_posix())+'; GTM_RUN_DIR=$GTM_SERVICE_DIR\n'
                        'gtm_local_address() { :; }; systemctl() { :; }; ip() { return 1; }\n'
                        'gtm_link_create 10 iran 203.0.113.20 192.0.2.10 1430\n')
            self.assertEqual(result.returncode,0,result.stderr)
            text=(path/'gre-tun-10.service').read_text()
            self.assertIn('key 10',text)
            self.assertIn('10.0.10.2/30',text)
            self.assertIn('fd00:10::2/64',text)
            self.assertIn('gre-out-10',text)
            before=text
            result=bash('GTM_SERVICE_DIR='+shlex.quote(path.as_posix())+'; GTM_RUN_DIR=$GTM_SERVICE_DIR\n'
                        'gtm_local_address() { :; }; systemctl() { :; }; ip() { return 1; }\n'
                        'gtm_link_create 10 iran 203.0.113.30 192.0.2.10 1430\n')
            self.assertNotEqual(result.returncode,0)
            self.assertEqual((path/'gre-tun-10.service').read_text(),before)
