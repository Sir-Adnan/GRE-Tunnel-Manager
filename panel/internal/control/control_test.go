package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

type fakeRunner struct {
	calls     []string
	state     string
	failApply bool
	counter   uint64
	exists    bool
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, input string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " ")+"\n"+input)
	if name == "/bin/bash" {
		if len(args) > 2 && args[2] == "state" {
			return f.state, nil
		}
		return "applied", nil
	}
	if name == "nft" {
		if len(args) > 0 && args[0] == "-j" {
			if !f.exists {
				return "", errors.New("missing")
			}
			return `{ "nftables": [{"counter":{"name":"F000001_rx","bytes":` + fmtUint(f.counter) + `}}, {"counter":{"name":"F000001_tx","bytes":50}}]}`, nil
		}
		if len(args) > 0 && args[0] == "list" {
			if !f.exists {
				return "", errors.New("missing")
			}
			return "table", nil
		}
		if f.failApply {
			return "bad native syntax", errors.New("rejected")
		}
		if args[0] == "-f" {
			f.exists = strings.Contains(input, "table inet "+metricsTable+" {")
			f.counter = 0
		}
		return "", nil
	}
	return "", nil
}
func fmtUint(n uint64) string { b, _ := json.Marshal(n); return string(b) }
func stateFixture() string {
	return "F000001\tExample\tnftables\tboth\t192.0.2.10\t28443\tsingle\t1\tmasquerade\ttm_in\t203.0.113.20:28001@1\t1"
}
func TestChangesUseRevisionsAndFixedCommands(t *testing.T) {
	runner := &fakeRunner{state: stateFixture()}
	m := &Manager{Runner: runner}
	_, e := m.Execute(context.Background(), Request{Action: "delete", Selected: []Selection{{ID: "F000001", Revision: "stale"}}})
	if e == nil || len(runner.calls) != 1 {
		t.Fatal("stale change mutated", e, runner.calls)
	}
	runner.calls = nil
	_, e = m.Execute(context.Background(), Request{Action: "delete", Selected: []Selection{{ID: "F000001", Revision: model.Revision(stateFixture())}}})
	if e != nil || len(runner.calls) != 2 || !strings.Contains(runner.calls[1], "--api delete\n"+stateFixture()) {
		t.Fatal(e, runner.calls)
	}
	_, e = m.Execute(context.Background(), Request{Action: "service", Service: "ssh", Verb: "stop"})
	if e == nil {
		t.Fatal("unmanaged service accepted")
	}
	_, e = m.Execute(context.Background(), Request{Action: "install", Components: []string{"haproxy;id"}})
	if e == nil {
		t.Fatal("shell input accepted")
	}
	runner.calls = nil
	_, e = m.Execute(context.Background(), Request{Action: "install", Components: []string{"conntrack"}})
	if e != nil || len(runner.calls) != 1 || !strings.Contains(runner.calls[0], "--api install conntrack\n") {
		t.Fatal(e, runner.calls)
	}
}
func TestMetricsNativeRulesAndOffPath(t *testing.T) {
	connections, _, e := model.ParseState(stateFixture())
	if e != nil {
		t.Fatal(e)
	}
	inventory := Inventory{Connections: connections}
	rules := MetricsRules(inventory, MetricsSettings{Enabled: true, Interval: 60})
	for _, text := range []string{"ct direction original", "ct direction reply", "ct original ip daddr 192.0.2.10", "proto-dst 28443", "iifname \"tm_in\"", "oifname \"tm_in\"", "counter name F000001_rx"} {
		if !strings.Contains(rules, text) {
			t.Fatal(text, rules)
		}
	}
	if strings.Contains(rules, "flush ruleset") {
		t.Fatal("host flush")
	}
	runner := &fakeRunner{}
	metrics, e := NewMetrics(runner, filepath.Join(t.TempDir(), "metrics.json"))
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 5; i++ {
		if e = metrics.Tick(context.Background(), inventory); e != nil {
			t.Fatal(e)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatal("disabled metrics ran commands", runner.calls)
	}
}
func TestMetricsTotalsSurviveResetDisableAndRestart(t *testing.T) {
	connections, _, _ := model.ParseState(stateFixture())
	inventory := Inventory{Connections: connections}
	runner := &fakeRunner{}
	path := filepath.Join(t.TempDir(), "metrics.json")
	m, _ := NewMetrics(runner, path)
	if _, e := m.Configure(context.Background(), MetricsSettings{Enabled: true, Interval: 15, IDs: []string{}}, inventory); e != nil {
		t.Fatal(e)
	}
	runner.counter = 100

	if e := m.Tick(context.Background(), inventory); e != nil {
		t.Fatal(e)
	}
	v := m.View()
	if v.Counters["F000001"].Received != 100 {
		t.Fatal(v)
	}
	runner.counter = 130

	_ = m.Tick(context.Background(), inventory)
	if m.View().Counters["F000001"].Received != 130 {
		t.Fatal(m.View())
	}
	restarted, e := NewMetrics(runner, path)
	if e != nil {
		t.Fatal(e)
	}
	runner.counter = 150

	if e = restarted.Tick(context.Background(), inventory); e != nil {
		t.Fatal(e)
	}
	if restarted.View().Counters["F000001"].Received != 150 {
		t.Fatal("restart lost or doubled totals", restarted.View())
	}
	runner.counter = 20

	_ = restarted.Tick(context.Background(), inventory)
	if restarted.View().Counters["F000001"].Received != 170 {
		t.Fatal("reset lost totals", restarted.View())
	}
	if _, e = restarted.Configure(context.Background(), MetricsSettings{Enabled: false, Interval: 60, IDs: []string{}}, inventory); e != nil {
		t.Fatal(e)
	}
	calls := len(runner.calls)
	_ = restarted.Tick(context.Background(), inventory)
	if len(runner.calls) != calls || runner.exists {
		t.Fatal("off path retained kernel rules")
	}
}
func TestMetricsFailureKeepsSettings(t *testing.T) {
	runner := &fakeRunner{failApply: true}
	m, _ := NewMetrics(runner, filepath.Join(t.TempDir(), "metrics.json"))
	connections, _, _ := model.ParseState(stateFixture())
	_, e := m.Configure(context.Background(), MetricsSettings{Enabled: true, Interval: 60}, Inventory{Connections: connections})
	if e == nil || m.Enabled() {
		t.Fatal("failed configuration was committed")
	}
}
func TestReverseValidationAndListenerInventory(t *testing.T) {
	r := Reverse{Engine: "frp", Name: "example", Role: "entrance", Host: "192.0.2.10", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Transport: "tcp", Token: "abcdefghijklmnopqrstuvwxyz123456", Group: "group", Internal: 7001}
	input, e := r.Input()
	if e != nil || strings.Contains(input, "\n\n") {
		t.Fatal(e)
	}
	r.Token = "$(id)"
	if _, e = r.Input(); e == nil {
		t.Fatal("bad token accepted")
	}
	directory := t.TempDir()
	resource := Resource{ID: "gtm-frp-entrance-example", Engine: "frp", Role: "entrance"}
	os.WriteFile(filepath.Join(directory, resource.ID+".toml"), []byte("proxyBindAddr = \"192.0.2.10\"\nallowPorts = [{ single = 443 }]\n"), 0600)
	readReverseListener(directory, &resource)
	if resource.Port != 443 || resource.Bind != "192.0.2.10" {
		t.Fatal(resource)
	}
	// A plain TCP transport must not turn a UDP-only rathole service into "both".
	plain := Resource{ID: "gtm-rathole-entrance-example", Engine: "rathole", Role: "entrance"}
	os.WriteFile(filepath.Join(directory, plain.ID+".toml"), []byte("[server]\nbind_addr = \"192.0.2.10:2333\"\n\n[server.transport]\ntype = \"tcp\"\n\n[server.services.\"example_udp\"]\ntype = \"udp\"\ntoken = \"x\"\nbind_addr = \"192.0.2.10:443\"\n"), 0600)
	readReverseListener(directory, &plain)
	if plain.Port != 443 || plain.Protocol != "udp" {
		t.Fatal(plain)
	}
	rathole := Reverse{Engine: "rathole", Name: "example", Role: "destination", Host: "192.0.2.10", Control: 2333, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Transport: "tcp", Token: "abcdefghijklmnopqrstuvwxyz123456"}
	if _, e = rathole.Input(); e == nil {
		t.Fatal("Noise destination without a key accepted")
	}
	rathole.Transport = "plain"
	rathole.Key = "ignored"
	if input, e = rathole.Input(); e != nil || strings.Split(input, "\t")[9] != "plain" || strings.Split(input, "\t")[13] != "-" {
		t.Fatal(input, e)
	}
	// Backhaul: transport and protocol go together, the target is IPv4 and
	// FRP/rathole-only fields are dropped.
	backhaul := Reverse{Engine: "backhaul", Name: "edge", Role: "entrance", Host: "192.0.2.10", Control: 3080, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "both", Transport: "tcp", Token: "abcdefghijklmnopqrstuvwxyz123456", Key: "x", Group: "g", Mux: true}
	if input, e = backhaul.Input(); e != nil || strings.Split(input, "\t")[10] != "false" || strings.Split(input, "\t")[12] != "-" || strings.Split(input, "\t")[13] != "-" {
		t.Fatal(input, e)
	}
	for _, bad := range []func(*Reverse){func(r *Reverse) { r.Transport = "ws" }, func(r *Reverse) { r.Transport, r.Protocol = "udp", "tcp" }, func(r *Reverse) { r.Transport = "quic" }, func(r *Reverse) { r.LocalIP = "2001:db8::20" }} {
		b := backhaul
		bad(&b)
		if _, e = b.Input(); e == nil {
			t.Fatal("invalid Backhaul settings accepted", b)
		}
	}
	edge := Resource{ID: "gtm-backhaul-entrance-edge", Engine: "backhaul", Role: "entrance"}
	os.WriteFile(filepath.Join(directory, edge.ID+".toml"), []byte("[server]\nbind_addr = \"[2001:db8::10]:3080\"\ntransport = \"tcp\"\naccept_udp = true\nports = [\"[2001:db8::10]:443=127.0.0.1:8443\"]\n"), 0600)
	readReverseListener(directory, &edge)
	if edge.Port != 443 || edge.Bind != "2001:db8::10" || edge.Protocol != "both" {
		t.Fatal(edge)
	}
	if !ServiceOK("gtm-backhaul-destination-edge") || !ServiceOK("gtm-gost-entrance-edge") || ServiceOK("gtm-chisel-entrance-edge") {
		t.Fatal("reverse service names")
	}
}

// gostEntrance and gostDestination are what src/gost.sh renders.
const gostEntrance = `# public: "[2001:db8::10]:443"
# protocol: tcp
services:
- name: gtm-relay
  addr: "[2001:db8::10]:7000"
  bypass: gtm-connect
  handler:
    type: relay
    auth:
      username: gtm
      password: "abcdefghijklmnopqrstuvwx"
    metadata:
      bind: true
  listener:
    type: mwss
bypasses:
- name: gtm-connect
  whitelist: true
  matchers:
  - "[2001:db8::10]:443"
log:
  level: warn
  format: text
  output: stderr
`

const gostDestination = `services:
- name: gtm-tcp
  addr: "192.0.2.10:443"
  handler:
    type: rtcp
  listener:
    type: rtcp
    chain: gtm
  forwarder:
    nodes:
    - name: target
      addr: "127.0.0.1:8443"
- name: gtm-udp
  addr: "192.0.2.10:443"
  handler:
    type: rudp
  listener:
    type: rudp
    chain: gtm
  forwarder:
    nodes:
    - name: target
      addr: "127.0.0.1:8443"
chains:
- name: gtm
  hops:
  - name: entrance
    nodes:
    - name: entrance
      addr: "192.0.2.10:7000"
      connector:
        type: relay
        auth:
          username: gtm
          password: "abcdefghijklmnopqrstuvwx"
      dialer:
        type: grpc
log:
  level: warn
  format: text
  output: stderr
`

func TestGostConfigIsReadStrictlyAndMasked(t *testing.T) {
	directory := t.TempDir()
	edge := Resource{ID: "gtm-gost-entrance-edge", Engine: "gost", Role: "entrance"}
	os.WriteFile(filepath.Join(directory, edge.ID+".yaml"), []byte(gostEntrance), 0600)
	readReverseListener(directory, &edge)
	if edge.Port != 443 || edge.Bind != "2001:db8::10" || edge.Protocol != "tcp" {
		t.Fatal(edge)
	}
	_, masked, e := readGost(gostEntrance, "entrance")
	if e != nil || strings.Contains(masked, "abcdefghijklmnopqrstuvwx") || !strings.Contains(masked, `password: "[REDACTED]"`) {
		t.Fatal(masked, e)
	}
	r, e := recoveryReverse("gtm-gost-destination-edge", gostDestination, "")
	if e != nil || r.Host != "192.0.2.10" || r.Control != 7000 || r.Public != 443 || r.LocalIP != "127.0.0.1" || r.LocalPort != 8443 || r.Protocol != "both" || r.Transport != "grpc" || r.Token != "abcdefghijklmnopqrstuvwx" {
		t.Fatal(r, e)
	}
	r, e = recoveryReverse("gtm-gost-entrance-edge", gostEntrance, "")
	if e != nil || r.Host != "2001:db8::10" || r.Public != 443 || r.Transport != "mwss" || r.Protocol != "tcp" {
		t.Fatal(r, e)
	}
	// Anything the renderer does not write is refused, not guessed.
	for _, edited := range []string{
		strings.Replace(gostEntrance, "    metadata:\n", "    metadata:\n      udp: true\n", 1),
		strings.Replace(gostEntrance, "type: mwss", "type: ssh", 1),
		strings.Replace(gostEntrance, "level: warn", "level: \"warn; x\"", 1),
		gostEntrance + "api:\n  addr: \":18080\"\n",
		strings.Replace(gostDestination, "- name: gtm-udp", "- name: gtm-tcp", 1),
		strings.Replace(gostDestination, `addr: "127.0.0.1:8443"`, `addr: "localhost:8443"`, 1),
	} {
		if _, _, e := readGost(edited, "entrance"); e == nil && strings.HasPrefix(edited, "#") {
			t.Fatal("edited entrance accepted", edited)
		}
		if _, e := recoveryReverse("gtm-gost-destination-edge", edited, ""); e == nil && !strings.HasPrefix(edited, "#") {
			t.Fatal("edited destination accepted", edited)
		}
	}
	for _, b := range []Reverse{
		{Engine: "gost", Name: "edge", Role: "entrance", Host: "192.0.2.10", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "both", Transport: "ssh", Token: "abcdefghijklmnopqrstuvwx"},
		{Engine: "gost", Name: "edge", Role: "entrance", Host: "192.0.2.10", Control: 443, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Transport: "tcp", Token: "abcdefghijklmnopqrstuvwx"},
	} {
		if _, e := b.Input(); e == nil {
			t.Fatal("invalid GOST settings accepted", b)
		}
	}
	good := Reverse{Engine: "gost", Name: "edge", Role: "destination", Host: "192.0.2.10", Control: 7000, Public: 443, LocalIP: "2001:db8::20", LocalPort: 8443, Protocol: "both", Transport: "quic", Token: "abcdefghijklmnopqrstuvwx", Mux: true, Group: "x"}
	if line, e := good.Input(); e != nil || !strings.Contains(line, "\tquic\tfalse\t") {
		t.Fatal(line, e)
	}
}
