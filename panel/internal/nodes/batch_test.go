package nodes

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// batchFixture enrolls two operation-capable exits beside the local entrance.
func batchFixture(t *testing.T) (*fixture, BatchRequest) {
	t.Helper()
	f := newFixture(t)
	in := BatchRequest{ID: strings.Repeat("b", 32), Entrance: NodeChoice{ID: "local", Address: "192.0.2.1"}, MTU: 1400}
	for i, name := range []string{"first", "second"} {
		id, _ := f.enroll(t, name)
		r := sample(t)
		r.Capabilities = []string{"inventory.read", control.NodeOperationCapability}
		if e := post(context.Background(), transport(client(t, id)), f.s.URL+"/v1/report", r, &map[string]any{}); e != nil {
			t.Fatal(e)
		}
		var revision string
		for _, n := range f.h.Views().Nodes {
			if n.ID == id.ID {
				revision = n.Revision
			}
		}
		in.Exits = append(in.Exits, BatchExit{Node: NodeChoice{ID: id.ID, Revision: revision, Address: "198.51.100." + string(rune('2'+i))}, GREID: 11 + i, Name: name})
	}
	return f, in
}

// finish drives one job through prepare, apply and the automatic confirmation.
func finish(t *testing.T, h *Hub, nodes ...string) {
	t.Helper()
	for _, stage := range []string{"prepare", "apply", "confirm"} {
		for _, node := range nodes {
			w := workFor(t, h, node, nil)
			if w.Task == nil || w.Task.Stage != stage {
				t.Fatalf("%s on %s: %+v", stage, node, w.Task)
			}
			state := map[string]string{"prepare": "prepared", "apply": "applied", "confirm": "committed"}[stage]
			workFor(t, h, node, ackTask(w, state))
		}
	}
}

func TestBatchConnectsExitsOneAfterAnotherAndConfirmsThem(t *testing.T) {
	f, in := batchFixture(t)
	first, second := in.Exits[0].Node.ID, in.Exits[1].Node.ID
	bad := in
	bad.Exits = []BatchExit{in.Exits[0], in.Exits[0]}
	if _, e := f.h.CreateBatch(bad); e == nil {
		t.Fatal("the same exit was accepted twice")
	}
	bad.Exits = []BatchExit{in.Exits[0], {Node: in.Exits[1].Node, GREID: 300}}
	if _, e := f.h.CreateBatch(bad); e == nil || len(f.h.Pairs()) != 0 {
		t.Fatal("an invalid exit queued the others", e)
	}
	views, e := f.h.CreateBatch(in)
	if e != nil || len(views) != 2 || views[0].State != "queued" || views[1].Batch != in.ID {
		t.Fatal(views, e)
	}
	again, e := f.h.CreateBatch(in)
	if e != nil || len(again) != 2 || again[0].ID != views[0].ID {
		t.Fatal("a retried batch did not return its jobs", again, e)
	}
	changed := in
	changed.MTU = 1380
	if _, e = f.h.CreateBatch(changed); e == nil {
		t.Fatal("request ID reused for other settings")
	}
	// The second exit waits while the entrance works on the first.
	if w := workFor(t, f.h, second, nil); w.Task != nil {
		t.Fatal("the second job started beside the first", w.Task)
	}
	finish(t, f.h, "local", first)
	// The next poll starts the waiting job.
	workFor(t, f.h, second, nil)
	pairs := f.h.Pairs()
	if pairs[0].State != "succeeded" || pairs[1].State != "preparing" {
		t.Fatal(pairs[0].State, pairs[1].State)
	}
	if spec := f.h.pairs[1].Steps[1].Spec.GRE; spec.ID != 12 || spec.Role != "kharej" || spec.Remote != "192.0.2.1" || spec.MTU != 1400 {
		t.Fatalf("exit spec: %+v", spec)
	}
	finish(t, f.h, "local", second)
	if f.h.Pairs()[1].State != "succeeded" {
		t.Fatal(f.h.Pairs()[1])
	}
	// A restarted Controller keeps the batch journal.
	f.h.Close()
	h, e := Open(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	if len(h.Pairs()) != 2 || h.Pairs()[1].Batch != in.ID {
		t.Fatal(h.Pairs())
	}
}

func TestQueuedJobsCanBeCancelledAndExpire(t *testing.T) {
	f, in := batchFixture(t)
	views, e := f.h.CreateBatch(in)
	if e != nil {
		t.Fatal(e)
	}
	workFor(t, f.h, "local", nil)
	queued := f.h.Pairs()[1]
	if queued.State != "queued" {
		t.Fatal(queued)
	}
	if _, e = f.h.PairDecision(queued.ID, queued.Revision, "rollback"); e != nil {
		t.Fatal(e)
	}
	if f.h.Pairs()[1].State != "rolled_back" {
		t.Fatal(f.h.Pairs()[1])
	}
	// A queued job whose turn never comes is cancelled after the queue limit.
	in.ID = strings.Repeat("d", 32)
	in.Exits = in.Exits[1:]
	in.Exits[0].GREID = 20
	if _, e = f.h.CreateBatch(in); e != nil {
		t.Fatal(e)
	}
	later := f.h.now().Add(queueLimit + 11*time.Minute)
	f.h.now = func() time.Time { return later }
	workFor(t, f.h, "local", nil)
	last := f.h.Pairs()[len(f.h.Pairs())-1]
	if last.State != "rolled_back" || last.Steps[0].Result.Code != "queue_expired" {
		t.Fatal(last)
	}
	_ = views
}

func TestMTUChangeNeedsCurrentAgentsAndConfirmsItself(t *testing.T) {
	f, in := batchFixture(t)
	exit := in.Exits[0].Node
	req := MTURequest{ID: strings.Repeat("e", 32), Entrance: in.Entrance, Exit: exit, GREID: 11, MTU: 1380, EntranceOld: 1400, ExitOld: 1400}
	if _, e := f.h.CreateMTU(req); e == nil || !strings.Contains(e.Error(), "1.8.0") {
		t.Fatal("an Agent without paired MTU changes was accepted", e)
	}
	o := f.h.cache[exit.ID]
	o.report.Version = control.MTUVersion
	f.h.cache[exit.ID] = o
	same := req
	same.MTU = 1400
	if _, e := f.h.CreateMTU(same); e == nil {
		t.Fatal("an unchanged MTU was queued")
	}
	view, e := f.h.CreateMTU(req)
	if e != nil || view.Kind != "gre-mtu" || view.Steps[1].Service != "gre-tun-11 mtu 1400 -> 1380" {
		t.Fatal(view, e)
	}
	finish(t, f.h, "local", exit.ID)
	if f.h.Pairs()[0].State != "succeeded" {
		t.Fatal(f.h.Pairs()[0])
	}
	// The journal reloads with the new kind.
	f.h.Close()
	h, e := Open(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	h.Close()
}

func TestBatchConnectsReverseExits(t *testing.T) {
	f, in := batchFixture(t)
	in.Kind, in.MTU, in.Transport, in.Protocol, in.LocalIP, in.LocalPort = "rathole", 0, "noise", "tcp", "127.0.0.1", 8443
	for i := range in.Exits {
		in.Exits[i].GREID, in.Exits[i].ControlPort, in.Exits[i].PublicPort = 0, 7000+i, 443+i
	}
	// The sample Agents predate paired rathole.
	if _, e := f.h.CreateBatch(in); e == nil || problemCode(e) != "agent_outdated" {
		t.Fatal(e)
	}
	in.Kind, in.Transport = "frp", "tcp"
	bad := in
	bad.Exits = []BatchExit{in.Exits[0], in.Exits[1]}
	bad.Exits[1].ControlPort = in.Exits[0].PublicPort
	if _, e := f.h.CreateBatch(bad); e == nil {
		t.Fatal("two exits shared an entrance port")
	}
	bad = in
	bad.MTU = 1400
	if _, e := f.h.CreateBatch(bad); e == nil {
		t.Fatal("GRE settings accepted for a reverse batch")
	}
	views, e := f.h.CreateBatch(in)
	if e != nil || len(views) != 2 || views[0].Kind != "frp" || views[0].State != "queued" {
		t.Fatal(views, e)
	}
	a, b := f.h.pairs[0].Steps, f.h.pairs[1].Steps
	if a[0].Spec.Reverse.Control != 7000 || b[0].Spec.Reverse.Public != 444 || a[0].Spec.Reverse.Token == b[0].Spec.Reverse.Token || a[0].Spec.Reverse.Token != a[1].Spec.Reverse.Token || a[1].Spec.Reverse.Role != "destination" || a[1].Spec.Reverse.LocalPort != 8443 {
		t.Fatalf("%+v %+v", a, b)
	}
	finish(t, f.h, "local", in.Exits[0].Node.ID)
	workFor(t, f.h, in.Exits[1].Node.ID, nil)
	finish(t, f.h, "local", in.Exits[1].Node.ID)
	if p := f.h.Pairs(); p[0].State != "succeeded" || p[1].State != "succeeded" {
		t.Fatal(p)
	}
}
