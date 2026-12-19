package control

import (
	"context"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

func TestDestinationScanScope(t *testing.T) {
	ctx := context.Background()
	r := &scriptRunner{answers: map[string]string{"forward-active": "active 2001:db8::2 443 445 77\n", "memory-info": "invalid"}}
	m := &Manager{Runner: r}
	in := ConfigInput{ID: "F000001", Revision: strings.Repeat("a", 64)}
	v, e := m.destinationScan(ctx, "health-active", in)
	if e != nil || v.Status != "ok" || v.Active["[2001:db8::2]:443-445"] != 77 {
		t.Fatal(v, e, r.calls)
	}
	if busy, _ := m.portPressure(ctx, in.ID); busy.Status != "busy" {
		t.Fatal(busy)
	}
	v, e = m.destinationScan(ctx, "health-memory", in)
	if e != nil || v.Status != "unavailable" {
		t.Fatal(v, e)
	}
	if _, e = m.Execute(ctx, Request{Action: "memory-clear", Selected: []Selection{{ID: in.ID, Revision: "bad"}}}); e == nil || len(r.calls) != 2 {
		t.Fatal(r.calls)
	}
	for _, raw := range []string{"active 192.0.2.4 1 443 2000001", "active bad 0 0 3", "active 192.0.2.4 1 1 1\ntruncated", "active 192.0.2.4 4 3 7", "-1 8192", "9000 8192", "1 7"} {
		if parseActive(destinationReport{}, raw).Status == "ok" {
			t.Fatal(raw)
		}
	}
	raw := "mem_F000001_" + strings.Repeat("a", 32) + " 8192"
	if _, n, ok := mapDescriptor(in.ID, raw); !ok || n != 8192 {
		t.Fatal(raw)
	}
	for _, bad := range []string{raw + "0", strings.Replace(raw, in.ID, "F000002", 1), raw + " junk", "invalid"} {
		if _, _, ok := mapDescriptor(in.ID, bad); ok {
			t.Fatal(bad)
		}
	}
}

func TestUnchangedUpdateSkipsSafeWindow(t *testing.T) {
	o, e := NewOperations(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	saved := row("F000001", "one", "192.0.2.44", true)
	list, _, e := model.ParseState(saved)
	if e != nil {
		t.Fatal(e)
	}
	r := &scriptRunner{answers: map[string]string{"state": saved, "update": "unchanged\n"}}
	m := &Manager{Runner: r, Ops: o}
	c := list[0]
	req := Request{Action: "update", Connection: c, Selected: []Selection{{ID: c.ID, Revision: c.Revision}}, SafeMinutes: 2}
	if _, e = m.Execute(context.Background(), req); e != nil || o.pendingSafe() != nil {
		t.Fatal(e, o.pendingSafe())
	}
	req.Selected[0].Revision = "invalid"
	if _, e = m.Execute(context.Background(), req); e == nil {
		t.Fatal("stale edit accepted")
	}
}

func TestCounterEpochAndCache(t *testing.T) {
	saved := row("F000001", "one", "192.0.2.44", true)
	r := &scriptRunner{answers: map[string]string{"state": saved, "forward-counters": "epoch 1 33\ntotal 10\nbytes tcp daddr 192.0.2.44 443 15\nbytes tcp saddr 192.0.2.44 443 100"}}
	m := &Manager{Runner: r}
	for i := 0; i < 2; i++ {
		v, e := m.flowCounts(context.Background(), "F000001")
		if e != nil || v.Epoch != "1-33" || v.Revision != model.Revision(saved) || v.Total != 10 {
			t.Fatal(v, e)
		}
	}
	if len(r.calls) != 2 {
		t.Fatal(r.calls)
	}
}
