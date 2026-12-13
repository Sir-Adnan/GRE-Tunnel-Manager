package control

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// stateRunner answers "state" and keeps what "update" was given on stdin.
type stateRunner struct{ state, update string }

func (s *stateRunner) Run(_ context.Context, _ string, args []string, input string) (string, error) {
	if args[len(args)-1] == "update" {
		s.update = input
	}
	if args[len(args)-1] == "state" {
		return s.state, nil
	}
	return "", nil
}

func TestUpdateChangesTheEngineAndKeepsEveryDestination(t *testing.T) {
	old := strings.Join([]string{"F000001", "Web", "haproxy", "tcp", "0.0.0.0", "443", "leastconn", "1", "masquerade", "any", "192.0.2.1:443@3,192.0.2.2:443@1", "2", "connect=5"}, "\t")
	r := &stateRunner{state: old + "\n"}
	m := &Manager{Runner: r, UnitDir: t.TempDir()}
	c := model.Connection{Name: "Web", Engine: "nftables", Protocol: "tcp", Bind: "0.0.0.0", Ports: "443", Strategy: "roundrobin", Enabled: true, SNAT: "masquerade", Interface: "any", Targets: []model.Target{{IP: "192.0.2.1", Port: 443, Weight: 3}, {IP: "192.0.2.2", Port: 443, Weight: 1}}}
	if _, e := m.Execute(context.Background(), Request{Action: "update", Connection: c, Selected: []Selection{{ID: "F000001", Revision: model.Revision(old)}}}); e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(r.update, old+"\nF000001\tWeb\tnftables\ttcp\t0.0.0.0\t443\troundrobin\t1\tmasquerade\tany\t192.0.2.1:443@3,192.0.2.2:443@1\t1\n") {
		t.Fatal(r.update)
	}
}

func TestDemoSplitsARangeMovedToARelay(t *testing.T) {
	d := NewDemo()
	do := func(r Request) {
		t.Helper()
		if _, e := d.Do(context.Background(), r); e != nil {
			t.Fatal(e)
		}
	}
	list := func() map[string]model.Connection {
		out, e := d.Do(context.Background(), Request{Action: "inventory"})
		var v Inventory
		if e != nil || json.Unmarshal(out, &v) != nil {
			t.Fatal(e)
		}
		found := map[string]model.Connection{}
		for _, c := range v.Connections {
			if strings.HasPrefix(c.Name, "split") {
				found[c.Ports] = c
			}
		}
		return found
	}
	c := model.Connection{Name: "split", Engine: "nftables", Protocol: "tcp", Bind: "0.0.0.0", Ports: "41000-41002", Strategy: "random", Enabled: true, SNAT: "masquerade", Interface: "any", PortMode: "same", Targets: []model.Target{{IP: "192.0.2.1", Port: 1, Weight: 1}, {IP: "192.0.2.2", Port: 1, Weight: 1}}}
	do(Request{Action: "create", Connection: c})
	saved := list()["41000-41002"]
	if saved.ID == "" {
		t.Fatal(list())
	}
	c.Engine, c.Strategy = "realm", "roundrobin"
	do(Request{Action: "update", Connection: c, Selected: []Selection{{ID: saved.ID, Revision: saved.Revision}}, Protect: &Protection{Monitor: false, Notify: true}})
	parts := list()
	if len(parts) != 3 || parts["41000"].ID != saved.ID || parts["41002"].Engine != "realm" || len(parts["41001"].Targets) != 2 {
		t.Fatal(parts)
	}
	// What the form chose for health applies to every part.
	if ignored := d.ops.ops.Health.Settings().Ignore; len(ignored) != 3 {
		t.Fatal(ignored)
	}
}
