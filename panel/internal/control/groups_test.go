package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

func TestDestinationGroupRevisionsAndWindow(t *testing.T) {
	now := time.Unix(1800000000, 0)
	d := NewDemo()
	a, b := d.inventory.Connections[1], d.inventory.Connections[3]
	r := Request{Action: "group-apply", Selected: []Selection{{a.ID, a.Revision}, {b.ID, b.Revision}}, Group: GroupChange{Name: "DE", Members: []string{a.ID, b.ID}, Targets: b.Targets, Window: &model.DrainWindow{Index: 1, Start: now.Unix() + 90, End: now.Unix() + 600}}}
	before := d.inventory.Connections[0]
	if e := d.applyGroup(r, now); e != nil {
		t.Fatal(e)
	}
	if d.inventory.Connections[0].Revision != before.Revision || d.inventory.Connections[1].Strategy != "stable" || d.inventory.Connections[3].Strategy != b.Strategy {
		t.Fatal("changed unrelated fields")
	}
	if e := d.applyGroup(r, now); e == nil {
		t.Fatal("accepted stale revision")
	}
	var raw []string
	for _, i := range []int{1, 3} {
		c := d.inventory.Connections[i]
		rows, e := c.Rows(c.ID)
		if e != nil {
			t.Fatal(e)
		}
		raw = append(raw, rows[0])
	}
	all, _, err := model.ParseState(strings.Join(raw, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if changes, next := dueGroup(all, now.Unix()); len(changes) != 0 || next != now.Unix()+90 {
		t.Fatal("early start")
	}
	changes, _ := dueGroup(all, now.Unix()+90)
	if len(changes) != 2 || changes[0].Targets[1].Maintenance != "drain" || all[0].Targets[1].Maintenance != "" {
		t.Fatal(changes)
	}
	if modified, next := dueGroup(changes, now.Unix()+120); len(modified) != 0 || next != now.Unix()+600 {
		t.Fatal("duplicate")
	}
	for _, set := range [][]model.Connection{all, changes} {
		released, _ := dueGroup(set, now.Unix()+600)
		if len(released) != 2 || released[1].Window != nil || released[1].Targets[1].Maintenance != "" {
			t.Fatal("release or missed interval")
		}
	}
	r.Group.Previous = "DE"
	r.Group.Window = nil
	for i, c := range all {
		r.Selected[i].Revision = c.Revision
	}
	f := &fakeRunner{state: strings.Join(raw, "\n")}
	m := &Manager{Runner: f}
	if _, err = m.Execute(context.Background(), r); err != nil || len(f.calls) != 2 || !strings.Contains(f.calls[1], "--api group-apply") {
		t.Fatal(err, f.calls)
	}
	r.Group.Members = r.Group.Members[:1]
	r.Selected = r.Selected[:1]
	if _, e := planGroup(all, r, now); e == nil {
		t.Fatal("partial selection")
	}
}
func TestDestinationGroupDetachAndTemplate(t *testing.T) {
	d := NewDemo()
	c := d.inventory.Connections[3]
	now := time.Now()
	req := Request{Selected: []Selection{{c.ID, c.Revision}}, Group: GroupChange{Members: []string{c.ID}, Targets: c.Targets}}
	if err := d.applyGroup(req, now); err != nil {
		t.Fatal(err)
	}
	if d.inventory.Connections[3].Group != "" {
		t.Fatal("template linked")
	}
	req.Group.Name = "bad name"
	if err := d.applyGroup(req, now); err == nil {
		t.Fatal("invalid name")
	}
	req.Group.Name = "pool-1"
	req.Group.Targets = append([]model.Target{}, c.Targets...)
	req.Group.Targets[0].Weight = 7
	if err := d.applyGroup(req, now); err != nil {
		t.Fatal(err)
	}
	req.Group = GroupChange{Previous: "pool-1"}
	req.Selected[0].Revision = d.inventory.Connections[3].Revision
	if err := d.applyGroup(req, now); err != nil {
		t.Fatal(err)
	}
	if c := d.inventory.Connections[3]; c.Group != "" || c.Targets[0].Weight != 7 {
		t.Fatal(c)
	}
}

func TestWindowBackoffAndIdleClock(t *testing.T) {
	now := time.Unix(1800000000, 0)
	w := &model.DrainWindow{Index: 0, Start: now.Unix() - 10, End: now.Unix() + 90}
	rows := []model.Connection{{Group: "DE", Window: w, Targets: []model.Target{{}, {}}}, {Group: "FI", Window: w, Targets: []model.Target{{}, {}}}}
	changes, next := scheduledGroup(rows, now.Unix(), map[string]int64{"DE": now.Unix() + 60})
	if len(changes) != 1 || changes[0].Group != "FI" || next != now.Unix()+60 {
		t.Fatal(changes, next)
	}
	b, runner := idleBroker(t)
	b.runDrainWindow(t.Context(), now)
	for i := 1; i <= 720; i++ {
		b.runDrainWindow(t.Context(), now.Add(time.Duration(i)*5*time.Second))
	}
	if len(runner.calls) != 1 {
		t.Fatal("repeated engine reads while idle", len(runner.calls))
	}
}
func idleBroker(t testing.TB) (*Broker, *fakeRunner) {
	root := t.TempDir()
	runner := &fakeRunner{state: stateFixture()}
	if err := os.WriteFile(filepath.Join(root, "connections.tsv"), []byte(runner.state), 0600); err != nil {
		t.Fatal(err)
	}
	return &Broker{Manager: &Manager{ConfigDir: root, Runner: runner, Ops: &Operations{}}}, runner
}
func BenchmarkGroupIdle(b *testing.B) {
	broker, _ := idleBroker(b)
	now := time.Unix(1800000000, 0)
	broker.runDrainWindow(b.Context(), now)
	b.ReportAllocs()
	for b.Loop() {
		broker.runDrainWindow(b.Context(), now)
	}
}
