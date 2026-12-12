"""v1.5.0 engine: kernel port ranges, domain destinations, server DNS and portfw coexistence."""
from pathlib import Path
import tempfile
import unittest

from test_manager import ROOT, bash, record, load_state
from test_advanced import paths

(ROOT / '.work').mkdir(exist_ok=True)

# Resolver stub: a.example has two IPv4 addresses, v6.example one IPv6 address.
LOOKUP = r'''
lookup() {
    [[ -f $GTM_CONFIG_DIR/dns-down ]] && return 2
    case $1/$2 in
        a.example/4) cat "$GTM_CONFIG_DIR/answer" 2>/dev/null || printf '203.0.113.11 STREAM a.example\n203.0.113.10 STREAM\n203.0.113.10 DGRAM\n127.0.0.1 STREAM\n';;
        v6.example/6) printf '2001:db8::7 STREAM v6.example\n';;
        *) return 2;;
    esac
}
GTM_DNS_LOOKUP=lookup
'''


class RangeTests(unittest.TestCase):
    def test_range_records_validate_by_engine_and_mapping(self):
        ok = [
            record(port='2000-2999', targets='203.0.113.20:2000-2999@1'),
            record(port='2000-2999', targets='203.0.113.20:3000-3999@1'),
            record(port='2000-2999', targets='203.0.113.20:443@1'),
            record(engine='iptables', port='2000-2999', targets='203.0.113.20:2000-2999@1'),
            record(engine='iptables', port='2000-2999', targets='203.0.113.20:443@1'),
            record(port='1-4096', targets='203.0.113.20:1-4096@1'),
        ]
        bad = [
            record(engine='realm', port='2000-2001', targets='203.0.113.20:2000-2001@1'),
            record(engine='haproxy', port='2000-2001', targets='203.0.113.20:443@1'),
            record(engine='iptables', port='2000-2999', targets='203.0.113.20:3000-3999@1'),
            record(port='2000-2999', targets='203.0.113.20:3000-3500@1'),
            record(port='443', targets='203.0.113.20:443-444@1'),
            record(port='2000-1999'), record(port='1-4097', targets='203.0.113.20:1-4097@1'),
            record(port='2000-2001', bind='192.0.2.10', targets='192.0.2.10:2001-2002@1'),
        ]
        for line in ok:
            self.assertEqual(bash(f'gtm_record_validate {sh(line)}').returncode, 0, line)
        for line in bad:
            self.assertNotEqual(bash(f'gtm_record_validate {sh(line)}').returncode, 0, line)

    def test_range_listeners_conflict_with_ports_inside_them(self):
        base = record(port='2000-2999', targets='203.0.113.20:2000-2999@1')
        self.assertNotEqual(load_state(base+'\n'+record(id='F000002', port='2500')+'\n').returncode, 0)
        self.assertNotEqual(load_state(record(id='F000002', port='2999')+'\n'+base+'\n').returncode, 0)
        self.assertNotEqual(load_state(base+'\n'+record(id='F000002', port='2990-3010', targets='203.0.113.21:443@1')+'\n').returncode, 0)
        self.assertEqual(load_state(base+'\n'+record(id='F000002', port='3000-3010', targets='203.0.113.21:443@1')+'\n'+record(id='F000003', port='1999')+'\n').returncode, 0)
        # UDP beside TCP and disabled records do not conflict.
        self.assertEqual(load_state(base+'\n'+record(id='F000002', protocol='udp', port='2500')+'\n'+record(id='F000003', port='2500', enabled='0')+'\n').returncode, 0)

    def test_range_rules_render_maps_same_port_and_fixed_port(self):
        rows = [record(port='2000-2002', targets='203.0.113.5:3000-3002@1'),
                record(id='F000002', port='4000-4999', targets='203.0.113.5:4000-4999@1'),
                record(id='F000003', port='5000-5010', protocol='udp', targets='203.0.113.5:443@1'),
                record(id='F000004', engine='iptables', port='6000-6999', targets='203.0.113.6:6000-6999@1')]
        result = bash('GTM_RECORDS=("$@"); gtm_return_marks() { :; }; gtm_return_family_marks() { :; }\n'
                      'gtm_nft_render; printf -- "--\\n"; gtm_iptables_render 4 nat; gtm_iptables_render 4 filter'.replace('"$@"', ' '.join(sh(r) for r in rows)))
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertIn('tcp dport 2000-2002 counter dnat ip to tcp dport map { 2000 : 203.0.113.5 . 3000, 2001 : 203.0.113.5 . 3001, 2002 : 203.0.113.5 . 3002 }', out)
        self.assertIn('tcp dport 4000-4999 counter dnat ip to 203.0.113.5 comment', out)
        self.assertIn('udp dport 5000-5010 counter dnat ip to 203.0.113.5:443', out)
        self.assertIn('ct original proto-dst 2000-2002', out)
        self.assertIn('--dport 6000:6999 -m comment --comment gtm-F000004 -j DNAT --to-destination 203.0.113.6\n', out)
        self.assertIn('--ctorigdstport 6000:6999', out)


def sh(value):
    return "$'" + value.replace('\\', '\\\\').replace("'", "\\'").replace('\t', '\\t') + "'"


# A host like a Hetzner Cloud server: eth0 holds the DHCP address and, first in
# the list, an additional/old address. Route lookups name the DHCP source.
MULTI_ADDRESS_HOST = r'''
ip() {
    case "$*" in
        '-o -4 route get 203.0.113.5') printf '203.0.113.5 via 172.31.1.1 dev eth0 src 78.47.250.5 uid 0 \\    cache\n';;
        '-o -4 route get 198.51.100.7') printf '198.51.100.7 via 10.0.0.1 dev eth1 src 10.0.0.2 uid 0 \\    cache\n';;
        '-o -4 address show dev eth0 scope global') cat "$GTM_CONFIG_DIR/eth0" 2>/dev/null || printf '2: eth0    inet 192.0.2.99/32 scope global eth0\n2: eth0    inet 78.47.250.5/32 scope global dynamic eth0\n';;
        '-o -4 address show dev eth1 scope global') printf '3: eth1    inet 10.0.0.2/24 scope global eth1\n';;
        *) return 1;;
    esac
}
'''


class SourceAddressTests(unittest.TestCase):
    def run_in(self, code, rows):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            folder = Path(directory)
            (folder/'connections.tsv').write_text('\n'.join(rows)+'\n', newline='\n')
            return bash(paths(folder)+MULTI_ADDRESS_HOST+code)

    def test_masquerade_pins_the_route_source_only_on_multi_address_interfaces(self):
        rows = [record(bind='0.0.0.0', targets='203.0.113.5:443@1'),
                record(id='F000002', engine='iptables', bind='0.0.0.0', port='8443', targets='198.51.100.7:443@1'),
                record(id='F000003', bind='0.0.0.0', port='9443', snat='preserve', targets='203.0.113.5:9443@1')]
        result = self.run_in(r'''
gtm_load_records && gtm_snat_detect || exit 9
[[ $(gtm_snat_list) == $'203.0.113.5\t78.47.250.5' ]] || exit 10
gtm_return_marks() { :; }; gtm_return_family_marks() { :; }
out=$(gtm_nft_render; gtm_iptables_render 4 nat) || exit 11
grep -q 'ct original proto-dst 443 counter snat ip to 78.47.250.5 comment "gtm-F000001"' <<< "$out" || exit 12
grep -q -- '-d 198.51.100.7 .* -j MASQUERADE$' <<< "$out" || exit 13
# Preserve keeps the client's address: no SNAT at all.
grep -q 'post .*"gtm-F000003"' <<< "$out" && exit 14
# Offline previews never probe routes and keep masquerade.
unset GTM_SNAT_SRC
gtm_nft_render | grep -q 'proto-dst 443 counter masquerade comment "gtm-F000001"' || exit 15
exit 0
''', rows)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_address_changes_are_detected_as_drift(self):
        result = self.run_in(r'''
gtm_load_records || exit 9
gtm_snat_drift || exit 10
gtm_snat_save || exit 11
gtm_snat_drift && exit 12
# The additional address is removed: masquerade is right again.
printf '2: eth0    inet 78.47.250.5/32 scope global dynamic eth0\n' > "$GTM_CONFIG_DIR/eth0"
gtm_snat_drift || exit 13
gtm_snat_save && ! gtm_snat_drift || exit 14
exit 0
''', [record(bind='0.0.0.0', targets='203.0.113.5:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_refresh_reapplies_kernel_rules_after_an_address_change(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
gtm_kernel_apply() { printf 'kernel\n' >> "$GTM_CONFIG_DIR/applied"; gtm_snat_detect && gtm_snat_save; }
gtm_dns_refresh 2>/dev/null || exit 9
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 1 ]] || exit 10
gtm_dns_refresh || exit 11
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 1 ]] || exit 12
# A pinned source keeps the refresh timer even without domain destinations.
systemctl() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/calls"; }
gtm_dns_timer_sync && grep -qx 'enable --now gre-manager-dns.timer' "$GTM_CONFIG_DIR/calls" || exit 13
exit 0
''', [record(bind='0.0.0.0', targets='203.0.113.5:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_nftables_forwards_get_an_iptables_forward_accept(self):
        rows = [record(bind='0.0.0.0', port='2000-2002', targets='203.0.113.5:3000-3002@1'),
                record(id='F000002', bind='2001:db8::1', port='443', targets='[2001:db8::20]:443@1')]
        result = self.run_in(r'''
gtm_load_records || exit 9
gtm_return_marks() { :; }; gtm_return_family_marks() { :; }
filter=$(gtm_iptables_render 4 filter) && nat=$(gtm_iptables_render 4 nat) || exit 10
grep -q -- '-A GTM_FWD -p tcp -d 203.0.113.5 --dport 3000:3002 -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport 2000:2002 -m comment --comment gtm-F000001 -j ACCEPT' <<< "$filter" || exit 11
grep -q -- '-A GTM_FWD -p tcp -s 203.0.113.5 --sport 3000:3002 -m conntrack --ctstate ESTABLISHED --ctdir REPLY' <<< "$filter" || exit 12
# nftables keeps NAT, MSS and IPv6 to itself.
grep -q 'gtm-F000001' <<< "$nat" && exit 13
gtm_iptables_render 4 filter | grep -q 'F000002' && exit 14
gtm_iptables_render 6 filter | grep -q 'gtm-F000002 -j ACCEPT' || exit 15
# The guard is wanted while the tools exist; without them nothing is required.
iptables() { return 1; }; iptables-restore() { :; }
gtm_iptables_wanted 4 || exit 16
GTM_RECORDS=(); gtm_iptables_wanted 4 && exit 17
exit 0
''', rows)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    # UFW can keep its FORWARD DROP in iptables-legacy while "iptables" is the
    # nf_tables variant; packets pass both, so both need the owned accept.
    LEGACY_DROP = r'''
GTM_PROC_NET=$GTM_CONFIG_DIR/proc; mkdir -p "$GTM_PROC_NET"; printf 'filter\nnat\n' > "$GTM_PROC_NET/ip_tables_names"
log() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/calls"; }
backend() { # name policy: an iptables stub that remembers hooked chains
    local name=$1 policy=$2; shift 2
    case $* in
        -V) [[ $name == iptables ]] && printf 'iptables v1.8.10 (nf_tables)\n' || printf 'iptables v1.8.10 (legacy)\n';;
        '-w 5 -S FORWARD') printf -- '-P FORWARD %s\n' "$policy";;
        '-w 5 -S GTM_FWD') [[ -f $GTM_CONFIG_DIR/$name.loaded ]] && cat "$GTM_CONFIG_DIR/$name.loaded";;
        *' -C '*) [[ -f "$GTM_CONFIG_DIR/$name.hook.${*: -1}" ]];;
        *' -I '*) log "$name $*"; touch "$GTM_CONFIG_DIR/$name.hook.${*: -1}";;
        *) return 1;;
    esac
}
restore() { local name=$1; shift; [[ $* == *--test* ]] && { cat > /dev/null; return 0; }; tee -a "$GTM_CONFIG_DIR/$name.loaded" > /dev/null; log "$name-restore"; }
iptables() { backend iptables ACCEPT "$@"; }; iptables-restore() { restore iptables "$@"; }
iptables-legacy() { backend iptables-legacy DROP "$@"; }; iptables-legacy-restore() { restore iptables-legacy "$@"; }
ip6tables() { return 1; }
gtm_return_marks() { :; }; gtm_return_family_marks() { :; }
'''

    def test_every_dropping_iptables_backend_gets_the_forward_accept(self):
        result = self.run_in(self.LEGACY_DROP+r'''
gtm_load_records || exit 9
[[ $(gtm_forward_guards 4) == $'iptables ACCEPT\niptables-legacy DROP' ]] || exit 10
gtm_forward_guard_missing || exit 11
[[ $(gtm_forward_guard_drops) == iptables-legacy ]] || exit 12
gtm_iptables_apply 4 || exit 13
# The default backend gets every table; the legacy one the filter accept only.
grep -q 'gtm-F000001 -j ACCEPT' "$GTM_CONFIG_DIR/iptables-legacy.loaded" || exit 14
grep -q '^\*nat' "$GTM_CONFIG_DIR/iptables-legacy.loaded" && exit 15
grep -q '^\*nat' "$GTM_CONFIG_DIR/iptables.loaded" || exit 16
grep -qx 'iptables-legacy -w 5 -t filter -I FORWARD 1 -j GTM_FWD' "$GTM_CONFIG_DIR/calls" || exit 17
gtm_forward_guard_missing && exit 18
# A firewall reload that flushes FORWARD is noticed.
rm "$GTM_CONFIG_DIR/iptables-legacy.hook.GTM_FWD"
gtm_forward_guard_missing || exit 19
# Without loaded legacy tables nothing is probed there.
: > "$GTM_PROC_NET/ip_tables_names"
[[ $(gtm_forward_guards 4) == 'iptables ACCEPT' ]] || exit 20
gtm_forward_guard_missing && exit 21
exit 0
''', [record(bind='0.0.0.0', port='2000', targets='203.0.113.5:3000@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_refresh_restores_a_flushed_forward_accept(self):
        result = self.run_in(self.LEGACY_DROP+r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
gtm_kernel_apply() { printf 'kernel\n' >> "$GTM_CONFIG_DIR/applied"; gtm_snat_detect && gtm_snat_save && gtm_iptables_apply 4; }
gtm_dns_refresh 2>/dev/null && gtm_dns_refresh || exit 9
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 1 ]] || exit 10
# "ufw reload" flushes the legacy FORWARD chain; the next refresh restores it.
rm "$GTM_CONFIG_DIR/iptables-legacy.hook.GTM_FWD"
gtm_dns_refresh 2> "$GTM_CONFIG_DIR/err" || exit 11
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 2 && -f $GTM_CONFIG_DIR/iptables-legacy.hook.GTM_FWD ]] || exit 12
grep -q 'forward accept was removed' "$GTM_CONFIG_DIR/err" || exit 13
# The dropping backend alone keeps the refresh timer.
gtm_snat_list() { :; }
systemctl() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/calls"; }
gtm_dns_timer_sync && grep -qx 'enable --now gre-manager-dns.timer' "$GTM_CONFIG_DIR/calls" || exit 14
exit 0
''', [record(bind='0.0.0.0', port='2000', targets='203.0.113.5:3000@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_forward_policy_diagnosis_names_the_dropping_backend(self):
        result = self.run_in(self.LEGACY_DROP+r'''
gtm_load_records && gtm_record_validate "${GTM_RECORDS[0]}" || exit 9
gtm_diag_forward_policy 4 | grep -qx $'check\tforward-policy\tfail\tDROP (iptables-legacy)' || exit 10
gtm_iptables_apply 4 && gtm_record_validate "${GTM_RECORDS[0]}" || exit 11
gtm_diag_forward_policy 4 | grep -qx $'check\tforward-policy\tok\tDROP (iptables-legacy), owned accept installed' || exit 12
exit 0
''', [record(bind='0.0.0.0', port='2000', targets='203.0.113.5:3000@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


class DomainTests(unittest.TestCase):
    def run_in(self, code, rows=()):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            folder = Path(directory)
            if rows:
                (folder/'connections.tsv').write_text('\n'.join(rows)+'\n', newline='\n')
            return bash(paths(folder)+LOOKUP+code)

    def test_domain_targets_validate_and_reject_lookalikes(self):
        for target in ('a.example:443@1', 'api-1.svc.example.org:8443@2', 'a.example:2000-2999@1'):
            port = '2000-2999' if '-2999' in target else '443'
            self.assertEqual(bash(f'gtm_record_validate {sh(record(targets=target, port=port))}').returncode, 0, target)
        for target in ('A.example:443@1', '1.2.3:443@1', 'localhost:443@1', 'a..example:443@1', '-a.example:443@1', 'a.example.123:443@1', 'a_b.example:443@1'):
            self.assertNotEqual(bash(f'gtm_record_validate {sh(record(targets=target))}').returncode, 0, target)
        # HAProxy routing records name destinations by position.
        self.assertEqual(bash('gtm_hostname a.example && ! gtm_hostname 10.0.0.1 && ! gtm_hostname example').returncode, 0)

    def test_names_resolve_to_cached_addresses_and_expand_destinations(self):
        result = self.run_in(r'''
[[ $(gtm_dns_lookup a.example 4 | paste -sd, -) == 203.0.113.10,203.0.113.11 ]] || exit 9
gtm_dns_lookup nope.example 4 && exit 10
gtm_load_records || exit 11
gtm_dns_ensure || exit 12
grep -q $'^a.example\t4\t[0-9]*\t203.0.113.10,203.0.113.11$' "$GTM_CONFIG_DIR/dns-cache.tsv" || exit 13
gtm_record_validate "${GTM_RECORDS[0]}" && gtm_resolve_targets || exit 14
[[ $R_TARGETS == 203.0.113.10:443@2,203.0.113.11:443@2,198.51.100.9:443@1 && $R_STRATEGY == random ]] || exit 15
gtm_dns_policy_set a.example 10 first || exit 16
GTM_DNS_LOADED=''; gtm_record_validate "${GTM_RECORDS[0]}" && gtm_resolve_targets || exit 17
[[ $R_TARGETS == 203.0.113.10:443@2,198.51.100.9:443@1 ]] || exit 18
gtm_record_validate "${GTM_RECORDS[1]}" && gtm_resolve_targets || exit 19
[[ $R_TARGETS == '[2001:db8::7]:8443@1' && $R_STRATEGY == single ]] || exit 20
GTM_RECORDS+=($'F000003\tx\tnftables\ttcp\t0.0.0.0\t9000\tsingle\t1\tmasquerade\tany\tmissing.example:443@1\t1')
gtm_dns_ensure 2> "$GTM_CONFIG_DIR/err" && exit 21
grep -q 'Cannot resolve missing.example' "$GTM_CONFIG_DIR/err" || exit 22
exit 0
''', [record(strategy='random', targets='a.example:443@2,198.51.100.9:443@1'),
      record(id='F000002', bind='::', port='8443', targets='v6.example:8443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_refresh_keeps_last_answer_and_reapplies_only_on_change(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
gtm_preflight() { :; }
gtm_kernel_apply() { printf 'kernel\n' >> "$GTM_CONFIG_DIR/applied"; }; gtm_relays_apply() { :; }
gtm_dns_refresh --force | grep -q $'^a.example\t4\tchanged\t203.0.113.10,203.0.113.11$' || exit 9
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 1 ]] || exit 10
gtm_dns_refresh | grep -q $'\tcached\t' || exit 11
gtm_dns_refresh --force | grep -q $'\tsame\t' || exit 12
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 1 ]] || exit 13
touch "$GTM_CONFIG_DIR/dns-down"
gtm_dns_refresh --force | grep -q $'^a.example\t4\tfailed\t203.0.113.10,203.0.113.11$' || exit 14
rm "$GTM_CONFIG_DIR/dns-down"; printf '203.0.113.12 STREAM\n' > "$GTM_CONFIG_DIR/answer"
gtm_dns_refresh --force | grep -q $'\tchanged\t203.0.113.12$' || exit 15
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 2 ]] || exit 16
gtm_dns_view | grep -qx $'record\tF000001\t203.0.113.12:443@1' || exit 17
exit 0
''', [record(targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_failed_refresh_restores_cache_and_retries_unchanged_answer(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }; gtm_preflight() { :; }
gtm_relays_apply() { :; }
gtm_kernel_apply() { printf 'apply\n' >> "$GTM_CONFIG_DIR/applied"; [[ ! -e $GTM_CONFIG_DIR/fail ]]; }
gtm_load_records && gtm_dns_ensure || exit 10
printf '203.0.113.12 STREAM\n' > "$GTM_CONFIG_DIR/answer"
touch "$GTM_CONFIG_DIR/fail"
gtm_dns_refresh --force && exit 11
grep -q '203.0.113.10,203.0.113.11' "$GTM_CONFIG_DIR/dns-cache.tsv" || exit 12
[[ -f $GTM_CONFIG_DIR/dns-pending ]] || exit 13
rm "$GTM_CONFIG_DIR/fail"
gtm_dns_refresh --force || exit 14
grep -q '203.0.113.12' "$GTM_CONFIG_DIR/dns-cache.tsv" && [[ ! -e $GTM_CONFIG_DIR/dns-pending ]] || exit 15
[[ $(wc -l < "$GTM_CONFIG_DIR/applied") == 3 ]] || exit 16
''', [record(targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_dns_policy_reconciles_even_when_addresses_are_unchanged(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }; gtm_preflight() { :; }
gtm_kernel_apply() { gtm_record_validate "${GTM_RECORDS[0]}" && gtm_resolve_targets; printf '%s\n' "$R_TARGETS" > "$GTM_CONFIG_DIR/applied"; }
gtm_relays_apply() { :; }
gtm_load_records && gtm_dns_ensure || exit 10
gtm_api dns-policy a.example 5 first || exit 11
[[ $(cat "$GTM_CONFIG_DIR/applied") == 203.0.113.10:443@1 ]] || exit 12
gtm_api dns-policy a.example 5 all || exit 13
[[ $(cat "$GTM_CONFIG_DIR/applied") == 203.0.113.10:443@1,203.0.113.11:443@1 ]] || exit 14
''', [record(strategy='roundrobin', targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_refresh_rejects_a_dns_change_back_to_its_listener(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
gtm_preflight() { gtm_record_validate "${GTM_RECORDS[0]}" && gtm_resolve_targets && gtm_relay_loop_check; }
gtm_kernel_apply() { touch "$GTM_CONFIG_DIR/applied"; }; gtm_relays_apply() { :; }
gtm_load_records && gtm_dns_ensure || exit 10
printf '192.0.2.10 STREAM\n' > "$GTM_CONFIG_DIR/answer"
gtm_dns_refresh --force && exit 11
[[ ! -e $GTM_CONFIG_DIR/applied ]] || exit 12
grep -q '203.0.113.10,203.0.113.11' "$GTM_CONFIG_DIR/dns-cache.tsv" || exit 13
''', [record(engine='realm', targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_refresh_follows_the_answer_ttl_unless_an_interval_is_set(self):
        result = self.run_in(r'''
gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }; gtm_preflight() { :; }
gtm_kernel_apply() { :; }; gtm_relays_apply() { :; }
ttl() { cat "$GTM_CONFIG_DIR/ttl" 2>/dev/null; }
GTM_DNS_TTL_LOOKUP=ttl
printf '120\n' > "$GTM_CONFIG_DIR/ttl"
gtm_load_records && gtm_dns_ensure || exit 10
grep -qx $'a.example\t4\t120' "$GTM_CONFIG_DIR/dns-ttl.tsv" || exit 11
# The cache keeps the four-column format earlier releases read.
[[ $(awk -F'\t' '{print NF}' "$GTM_CONFIG_DIR/dns-cache.tsv") == 4 ]] || exit 12
gtm_dns_view | grep -qx $'name\ta.example\t4\t[0-9]*\t0\tall\t203.0.113.10,203.0.113.11\t120' || exit 13
# A TTL of two minutes: not due after one minute, due after three.
gtm_dns_refresh | grep -q $'\tcached\t' || exit 14
sed -i "s/^a.example\t4\t[0-9]*\t/a.example\t4\t$(( $(date +%s) - 180 ))\t/" "$GTM_CONFIG_DIR/dns-cache.tsv"
printf '3600\n' > "$GTM_CONFIG_DIR/ttl"
gtm_dns_refresh | grep -q $'\tsame\t' || exit 15
grep -qx $'a.example\t4\t3600' "$GTM_CONFIG_DIR/dns-ttl.tsv" || exit 16
# Long TTLs are checked at least every 15 minutes; a failed TTL lookup keeps the last.
rm "$GTM_CONFIG_DIR/ttl"
GTM_DNS_LOADED=''; gtm_dns_load && [[ $(gtm_dns_interval a.example 4) == 15 ]] || exit 17
gtm_dns_ttl_update a.example 4 && [[ ${GTM_DNS_TTL[a.example/4]} == 3600 ]] || exit 18
# A fixed interval wins over the TTL; an unknown TTL means five minutes.
gtm_api dns-policy a.example 2 all > /dev/null || exit 19
GTM_DNS_LOADED=''; gtm_dns_load && [[ $(gtm_dns_interval a.example 4) == 2 ]] || exit 20
gtm_api dns-policy a.example 0 all > /dev/null || exit 21
GTM_DNS_LOADED=''; gtm_dns_load && unset 'GTM_DNS_TTL[a.example/4]' && [[ $(gtm_dns_interval a.example 4) == 5 ]] || exit 22
gtm_api dns-policy a.example 61 all 2> /dev/null && exit 23
exit 0
''', [record(targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_timer_follows_domain_records(self):
        result = self.run_in(r'''
systemctl() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/calls"; }
gtm_load_records && gtm_dns_timer_sync || exit 9
grep -q -- '--dns-refresh' "$GTM_CONFIG_DIR/gre-manager-dns.service" && grep -qx 'enable --now gre-manager-dns.timer' "$GTM_CONFIG_DIR/calls" || exit 10
GTM_RECORDS=(); gtm_dns_timer_sync || exit 11
[[ ! -e $GTM_CONFIG_DIR/gre-manager-dns.timer ]] && grep -qx 'disable --now gre-manager-dns.timer' "$GTM_CONFIG_DIR/calls" || exit 12
gtm_dns_timer_sync || exit 13
exit 0
''', [record(targets='a.example:443@1')])
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


class ServerDNSTests(unittest.TestCase):
    def run_in(self, code):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            folder = Path(directory)
            return bash(paths(folder)+r'''
GTM_RESOLV=$GTM_CONFIG_DIR/resolv.conf GTM_RESOLVED_DIR=$GTM_CONFIG_DIR/resolved.conf.d GTM_RESOLVED_UPSTREAM=$GTM_CONFIG_DIR/upstream
GTM_RUNTIME=$GTM_CONFIG_DIR/lib/apply.sh
gtm_root() { :; }; gtm_prepare() { :; }; gtm_lock() { :; }; gtm_unlock() { :; }
systemctl() { printf '%s\n' "$*" >> "$GTM_CONFIG_DIR/calls"; [[ $* != 'is-active --quiet systemd-resolved' ]] || [[ -f $GTM_CONFIG_DIR/resolved-on ]]; }
gtm_sysdns_resolved_query() { awk -F= '$1 == "DNS" && $2 != "" {print $2}' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" 2>/dev/null; }
'''+code)

    def test_plain_file_is_rewritten_kept_at_boot_and_restored(self):
        result = self.run_in(r'''
printf 'nameserver 10.0.0.2\nsearch corp.example\noptions edns0\n' > "$GTM_RESOLV"
cp "$GTM_RESOLV" "$GTM_CONFIG_DIR/before"
gtm_api dns-status | grep -qx $'mode\tfile' || exit 9
gtm_api dns-apply 127.0.0.1 && exit 10
gtm_api dns-apply 1.1.1.1 1.1.1.1 8.8.8.8 2606:4700:4700::1111 || exit 11
grep -qx 'nameserver 1.1.1.1' "$GTM_RESOLV" && grep -qx 'nameserver 2606:4700:4700::1111' "$GTM_RESOLV" && grep -qx 'search corp.example' "$GTM_RESOLV" || exit 12
[[ $(grep -c nameserver "$GTM_RESOLV") == 3 ]] || exit 13
grep -q 'nameserver 8.8.8.8' "$GTM_CONFIG_DIR/lib/resolv.sh" && grep -qx 'enable gre-manager-resolv.service' "$GTM_CONFIG_DIR/calls" || exit 14
gtm_api dns-status | grep -qx $'original\t10.0.0.2' || exit 15
# A second apply keeps the first original.
gtm_api dns-apply 9.9.9.9 && gtm_api dns-status | grep -qx $'original\t10.0.0.2' || exit 16
gtm_api dns-restore || exit 17
cmp -s "$GTM_RESOLV" "$GTM_CONFIG_DIR/before" && [[ ! -e $GTM_CONFIG_DIR/gre-manager-resolv.service ]] || exit 18
gtm_api dns-status | grep -qx $'managed\t0' || exit 19
exit 0
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_resolved_uses_a_drop_in_and_other_managers_are_left_alone(self):
        result = self.run_in(r'''
mkdir -p "$GTM_CONFIG_DIR/run/systemd/resolve"; touch "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_CONFIG_DIR/resolved-on"
ln -s "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_RESOLV"
printf 'nameserver 10.0.0.53\n' > "$GTM_RESOLVED_UPSTREAM"
gtm_api dns-status | grep -qx $'mode\tresolved' || exit 9
gtm_api dns-apply 1.1.1.1 1.0.0.1 || exit 10
grep -qx 'DNS=1.1.1.1 1.0.0.1' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" && grep -qx 'Domains=~.' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" || exit 11
grep -qx 'restart systemd-resolved' "$GTM_CONFIG_DIR/calls" || exit 12
gtm_api dns-restore && [[ ! -e $GTM_RESOLVED_DIR/zz-gre-manager.conf && -L $GTM_RESOLV ]] || exit 13
rm "$GTM_RESOLV"; mkdir -p "$GTM_CONFIG_DIR/run/resolvconf"; touch "$GTM_CONFIG_DIR/run/resolvconf/resolv.conf"
ln -s "$GTM_CONFIG_DIR/run/resolvconf/resolv.conf" "$GTM_RESOLV"
gtm_api dns-apply 1.1.1.1 2> "$GTM_CONFIG_DIR/err" && exit 14
grep -q 'managed by resolvconf' "$GTM_CONFIG_DIR/err" || exit 15
exit 0
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_resolved_drop_in_directory_is_readable_under_the_engine_umask(self):
        result = self.run_in(r'''
touch "$GTM_CONFIG_DIR/mode-probe"; chmod 640 "$GTM_CONFIG_DIR/mode-probe"
[[ $(stat -c %a "$GTM_CONFIG_DIR/mode-probe") == 640 ]] || exit 77
umask 077
mkdir -p "$GTM_CONFIG_DIR/run/systemd/resolve"
touch "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_CONFIG_DIR/resolved-on"
ln -s "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_RESOLV"
printf 'nameserver 10.0.0.53\n' > "$GTM_RESOLVED_UPSTREAM"
# resolved runs unprivileged: a new directory must be world-searchable.
gtm_api dns-apply 1.1.1.1 || exit 10
[[ $(stat -c %a "$GTM_RESOLVED_DIR") == 755 && $(stat -c %a "$GTM_RESOLVED_DIR/zz-gre-manager.conf") == 644 ]] || exit 11
gtm_api dns-restore || exit 12
# A directory an earlier release left unreadable, holding only our files, is repaired.
chmod 700 "$GTM_RESOLVED_DIR"
gtm_api dns-apply 1.1.1.1 && [[ $(stat -c %a "$GTM_RESOLVED_DIR") == 755 ]] || exit 13
gtm_api dns-restore || exit 14
# Another unreadable directory with files we do not own is reported, not changed.
printf '[Resolve]\n' > "$GTM_RESOLVED_DIR/custom.conf"; chmod 700 "$GTM_RESOLVED_DIR"
gtm_api dns-apply 1.1.1.1 2> "$GTM_CONFIG_DIR/err" && exit 15
grep -q 'not readable by systemd-resolved' "$GTM_CONFIG_DIR/err" && [[ $(stat -c %a "$GTM_RESOLVED_DIR") == 700 ]] || exit 16
exit 0
''')
        if result.returncode == 77:
            self.skipTest('the work directory does not keep POSIX file modes')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_resolved_resets_inherited_lists_and_recovers_failed_restart(self):
        result = self.run_in(r'''
mkdir -p "$GTM_CONFIG_DIR/run/systemd/resolve" "$GTM_RESOLVED_DIR"
touch "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_CONFIG_DIR/resolved-on"
ln -s "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_RESOLV"
printf 'nameserver 10.0.0.53\n' > "$GTM_RESOLVED_UPSTREAM"
printf '[Resolve]\nDNS=10.0.0.53\n' > "$GTM_RESOLVED_DIR/zz-gre-manager.conf"
cp "$GTM_RESOLVED_DIR/zz-gre-manager.conf" "$GTM_CONFIG_DIR/before"
systemctl() {
    if [[ $* == 'restart systemd-resolved' && ! -f $GTM_CONFIG_DIR/retried ]]; then touch "$GTM_CONFIG_DIR/retried"; return 1; fi
    return 0
}
gtm_api dns-apply 1.1.1.1 && exit 10
cmp -s "$GTM_RESOLVED_DIR/zz-gre-manager.conf" "$GTM_CONFIG_DIR/before" || exit 11
[[ ! -e $GTM_CONFIG_DIR/dns/servers ]] || exit 12
gtm_api dns-apply 1.1.1.1 || exit 13
grep -qx 'DNS=' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" && grep -qx 'Domains=' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" || exit 14
gtm_api dns-restore || exit 15
cmp -s "$GTM_RESOLVED_DIR/zz-gre-manager.conf" "$GTM_CONFIG_DIR/before" || exit 16
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_resolved_drop_in_sorts_last_and_migrates_the_old_name(self):
        result = self.run_in(r'''
mkdir -p "$GTM_CONFIG_DIR/run/systemd/resolve" "$GTM_RESOLVED_DIR" "$GTM_CONFIG_DIR/dns"
touch "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_CONFIG_DIR/resolved-on"
ln -s "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_RESOLV"
printf 'nameserver 10.0.0.53\n' > "$GTM_RESOLVED_UPSTREAM"
# A named drop-in (as DNS scripts write) sorts after 90- but before zz-.
printf '[Resolve]\nDNS=8.8.8.8\n' > "$GTM_RESOLVED_DIR/dns.conf"
[[ zz-gre-manager.conf > dns.conf && 90-gre-manager.conf < dns.conf ]] || exit 9
# An install managed by an earlier release.
printf '# Managed by Traffic Manager (Optimization -> DNS).\n[Resolve]\nDNS=\nDNS=9.9.9.9\n' > "$GTM_RESOLVED_DIR/90-gre-manager.conf"
printf '9.9.9.9\n' > "$GTM_CONFIG_DIR/dns/servers"; printf '0\n' > "$GTM_CONFIG_DIR/dns/resolved.conf.present"
gtm_api dns-apply 1.1.1.1 1.0.0.1 || exit 10
[[ ! -e $GTM_RESOLVED_DIR/90-gre-manager.conf ]] && grep -qx 'DNS=1.1.1.1 1.0.0.1' "$GTM_RESOLVED_DIR/zz-gre-manager.conf" || exit 11
cmp -s <(printf '[Resolve]\nDNS=8.8.8.8\n') "$GTM_RESOLVED_DIR/dns.conf" || exit 12
gtm_api dns-restore && [[ ! -e $GTM_RESOLVED_DIR/zz-gre-manager.conf && -f $GTM_RESOLVED_DIR/dns.conf ]] || exit 13
# A resolver that keeps other servers names the overriding drop-in and rolls back.
GTM_SYSDNS_SETTLE=0
gtm_sysdns_resolved_query() { printf '1.1.1.1 8.8.8.8#dns.google\n'; }
printf '[Resolve]\nDNS=8.8.8.8\n' > "$GTM_RESOLVED_DIR/zzz-other.conf"
gtm_api dns-apply 1.1.1.1 2> "$GTM_CONFIG_DIR/err" && exit 14
grep -q "zzz-other.conf" "$GTM_CONFIG_DIR/err" && grep -q 'previous configuration was restored' "$GTM_CONFIG_DIR/err" || exit 15
[[ ! -e $GTM_RESOLVED_DIR/zz-gre-manager.conf && ! -e $GTM_CONFIG_DIR/dns/servers ]] || exit 16
# Ports, interfaces and TLS names in newer resolvectl output still verify.
gtm_sysdns_resolved_query() { printf '1.1.1.1:53 1.0.0.1#cloudflare-dns.com\n'; }
gtm_api dns-apply 1.1.1.1 1.0.0.1 || exit 17
exit 0
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


    def test_encrypted_dns_needs_resolved_names_and_an_answer(self):
        result = self.run_in(r'''
mkdir -p "$GTM_CONFIG_DIR/run/systemd/resolve"; touch "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_CONFIG_DIR/resolved-on"
ln -s "$GTM_CONFIG_DIR/run/systemd/resolve/stub-resolv.conf" "$GTM_RESOLV"
printf 'nameserver 10.0.0.53\n' > "$GTM_RESOLVED_UPSTREAM"
drop=$GTM_RESOLVED_DIR/zz-gre-manager.conf
gtm_sysdns_resolves() { [[ ! -f $GTM_CONFIG_DIR/tls-down ]]; }
gtm_api dns-apply --tls=strict 1.1.1.1 2> "$GTM_CONFIG_DIR/err" && exit 10
grep -q 'certificate name' "$GTM_CONFIG_DIR/err" || exit 11
gtm_api dns-apply --tls=bogus 1.1.1.1 2> /dev/null && exit 12
gtm_api dns-apply --tls=strict '1.1.1.1#bad_name' 2> /dev/null && exit 13
gtm_api dns-apply --tls=strict 1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com || exit 14
grep -qx 'DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com' "$drop" && grep -qx 'DNSOverTLS=yes' "$drop" || exit 15
gtm_api dns-status > "$GTM_CONFIG_DIR/status"
grep -qx $'tls\tstrict' "$GTM_CONFIG_DIR/status" && grep -qx $'servers\t1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com' "$GTM_CONFIG_DIR/status" || exit 16
# No answer over TLS restores the previous drop-in.
cp "$drop" "$GTM_CONFIG_DIR/before"; touch "$GTM_CONFIG_DIR/tls-down"
gtm_api dns-apply --tls=opportunistic 9.9.9.9 2> "$GTM_CONFIG_DIR/err" && exit 17
grep -q 'port 853' "$GTM_CONFIG_DIR/err" && cmp -s "$drop" "$GTM_CONFIG_DIR/before" || exit 18
gtm_api dns-status | grep -qx $'tls\tstrict' || exit 19
# Plain DNS drops names and turns a host-wide TLS setting off for these servers.
gtm_api dns-apply 9.9.9.9#dns.quad9.net || exit 20
grep -qx 'DNS=9.9.9.9' "$drop" && grep -qx 'DNSOverTLS=no' "$drop" && gtm_api dns-status | grep -qx $'tls\toff' || exit 21
gtm_api dns-restore && [[ ! -e $GTM_CONFIG_DIR/dns/tls ]] && gtm_api dns-status | grep -qx $'tls\toff' || exit 22
# A plain resolv.conf cannot encrypt.
rm "$GTM_RESOLV"; printf 'nameserver 10.0.0.2\n' > "$GTM_RESOLV"
gtm_api dns-apply --tls=strict 1.1.1.1#cloudflare-dns.com 2> "$GTM_CONFIG_DIR/err" && exit 23
grep -q 'needs systemd-resolved' "$GTM_CONFIG_DIR/err" && grep -qx 'nameserver 10.0.0.2' "$GTM_RESOLV" || exit 24
exit 0
''')
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


class PortfwTests(unittest.TestCase):
    def test_rules_are_read_and_active_ports_are_reserved(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.work') as directory:
            folder = Path(directory)
            (folder/'portfw').mkdir()
            (folder/'portfw'/'rules.db').write_text('1|2001-2003,2010|203.0.113.50|3001-3003,8080|both\n2|443|backend.example|443|tcp\n3|bad;rm|x|1|tcp\n', newline='\n')
            result = bash(paths(folder)+r'''
GTM_PORTFW_DIR=$GTM_CONFIG_DIR/portfw FW_SCRIPT=$GTM_CONFIG_DIR/none
gtm_api portfw-rules > "$GTM_CONFIG_DIR/out" || exit 9
[[ $(wc -l < "$GTM_CONFIG_DIR/out") == 2 ]] && grep -qx $'2\t443\tbackend.example\t443\ttcp' "$GTM_CONFIG_DIR/out" || exit 10
gtm_portfw_active() { return 1; }
gtm_legacy_listener_check udp 0.0.0.0 2002 || exit 11
gtm_portfw_active() { return 0; }
gtm_legacy_listener_check udp 0.0.0.0 2002 2> "$GTM_CONFIG_DIR/err" && exit 12
grep -q 'portfw) rule 1 already forwards 2001-2003' "$GTM_CONFIG_DIR/err" || exit 13
gtm_legacy_listener_check tcp 0.0.0.0 2005-2009 || exit 14
gtm_legacy_listener_check tcp 0.0.0.0 400-500 && exit 15
gtm_legacy_listener_check tcp :: 443 || exit 16
exit 0
''')
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


if __name__ == '__main__':
    unittest.main()
