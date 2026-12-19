package control

import (
	"context"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

func TestEchoPolicyRoundTrip(t *testing.T) {
	s := FirewallSettings{Echo: map[string]EchoPolicy{
		"4": {Mode: "allow", Sources: []string{"192.0.2.1", "192.0.2.8/24"}, Interface: "eth0"},
		"6": {Mode: "limit", Rate: 12, Destination: "2001:db8::1"},
	}}
	lines, e := s.lines(nil)
	if e != nil {
		t.Fatal(e)
	}
	v := parseFirewallStatus("echo-ignore\t4\t1\necho-iface\teth0\ncounter\tgtm-echo4\t7\t84\nsetting\t" + strings.Join(lines, "\nsetting\t"))
	if !v.EchoIgnore["4"] || len(v.EchoInterfaces) != 1 || len(v.Counters) != 1 || v.Settings.Echo["4"].Sources[1] != "192.0.2.0/24" || v.Settings.Echo["6"].Rate != 12 {
		t.Fatal(v)
	}
	for _, p := range []EchoPolicy{{Mode: "allow"}, {Mode: "allow", Sources: []string{"2001:db8::1"}}, {Mode: "limit", Rate: 1001}, {Mode: "block", Interface: "lo"}, {Mode: "block", Destination: "::1"}, {Mode: "block", Interface: "bad\nline"}, {Mode: "other"}} {
		if _, e := p.line("4"); e == nil {
			t.Fatal(p)
		}
	}
}

func TestPolicyTargetsShareTheSelectedCheck(t *testing.T) {
	id := "F000001"
	inventory := Inventory{Connections: []model.Connection{{ID: id, Engine: "nftables", Enabled: true, Protocol: "both", Ports: "4902", Targets: []model.Target{
		{IP: "192.0.2.1", Port: 443}, {IP: "192.0.2.1", Port: 444}, {IP: "192.0.2.2", Port: 443},
	}}}}
	if ts := healthTargets(inventory); len(ts) != 3 || ts[0].Key != id+"|tcp|192.0.2.1|443" {
		t.Fatal(ts)
	}
	s := health.Defaults()
	s.Enabled = true
	s.Failover = []string{id}
	for _, c := range []health.Check{{Method: "icmp"}, {Method: "tcp", Port: 9443}, {Method: "https", Port: 443, Name: "host.test"}} {
		s = s.WithCheck(id, c)
		ts := monitoredTargets(inventory, s)
		if len(ts) != 2 || len(ts[0].Indexes) != 2 || ts[0].Kind != c.Method || ts[0].Port != c.Port {
			t.Fatal(ts)
		}
		got := desiredExclusions(s, inventory, map[string]string{ts[0].Key: health.StatusDown})
		if got[id] != "1,2" {
			t.Fatal(got)
		}
	}
	inventory.Connections[0].Protocol = "udp"
	if ts := healthTargets(inventory); len(ts) != 2 || ts[0].Kind != "icmp" {
		t.Fatal(ts)
	}
}

func TestTrafficObservation(t *testing.T) {
	r := &inputRunner{answers: map[string]string{}}
	m := &Manager{Runner: r}
	var w pathActivity
	ts := []health.Target{{Key: "sample", Engine: "nftables", Kind: "tcp", Owner: "F000001", Address: "192.0.2.1", Port: 443}}
	sample := func(a, b, want string) {
		t.Helper()
		r.answers["health-activity"] = "ip daddr 192.0.2.1 tcp dport 443 counter packets 1 bytes " + a + " accept comment \"gtm-F000001\"\n" +
			"ip saddr 192.0.2.1 tcp sport 443 counter packets 1 bytes " + b + " accept comment \"gtm-F000001\""
		w.sample(context.Background(), m, ts)
		if ts[0].Activity != want {
			t.Fatalf("%s want %s", ts[0].Activity, want)
		}
	}
	sample("0", "0", "")
	if len(r.args) != 0 {
		t.Fatal("read counters in auto")
	}
	ts[0].Method = health.Hybrid
	sample("0", "0", "unknown")
	sample("15", "10", "both")
	sample("15", "10", "idle")
	sample("15", "11", "one")
	sample("1", "1", "unknown")
}
