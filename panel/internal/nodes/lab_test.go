package nodes

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

func TestLabMeasuresThroughTheResponder(t *testing.T) {
	labSeconds = 1
	defer func() { labSeconds = 5 }()
	r := &labResponder{}
	offer := LabOffer{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: labPort(), Token: strings.Repeat("b", 64), UDP: true}
	if offer.validate() != nil {
		t.Fatal("offer")
	}
	r.start(context.Background(), offer)
	for i := 0; i < 50 && (r.get() == nil || r.get().State != "listening"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if s := r.get(); s == nil || s.State != "listening" || !r.busy() {
		t.Fatal(s)
	}
	// A wrong token gets nothing.
	if _, e := measureLab(context.Background(), labTarget{Address: "127.0.0.1", Port: offer.Port, Token: strings.Repeat("c", 64)}); e == nil {
		t.Fatal("wrong token measured")
	}
	m, e := measureLab(context.Background(), labTarget{Address: "127.0.0.1", Port: offer.Port, Token: offer.Token, UDP: true})
	if e != nil {
		t.Fatal(e)
	}
	if m.RTTMS == nil || m.JitterMS == nil || m.SetupMS == nil || m.UploadMbps == nil || *m.UploadMbps <= 0 || m.DownloadMbps == nil || *m.DownloadMbps <= 0 {
		t.Fatalf("%+v", m)
	}
	if m.UploadStalled || m.DownloadStall || len(m.UploadSeries) == 0 || m.LossPercent == nil || *m.LossPercent != 0 || m.UDPRTTMS == nil || m.Stability == nil {
		t.Fatalf("%+v", m)
	}
	if m.CPUEntrance != nil || m.CPUDestination != nil {
		t.Fatal("CPU without a unit")
	}
	for i := 0; i < 50 && r.busy(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if r.get().State != "done" {
		t.Fatal("Q did not end the responder")
	}
}

func TestLabStallAndStability(t *testing.T) {
	if !stalled([]int64{90000, 0, 0, 0, 0}, 90000) || !stalled([]int64{1 << 20, 1 << 20, 0, 0, 0, 0, 1 << 20}, 3<<20) || stalled([]int64{1 << 20, 0, 1 << 20}, 2<<20) {
		t.Fatal("stall detection")
	}
	if s := stability([]float64{9, 10, 10, 10}, []float64{9, 10, 10}); s == nil || *s != 1 {
		t.Fatal(s)
	}
	if s := stability([]float64{1, 2}, nil); s != nil {
		t.Fatal("too few samples")
	}
	for _, bad := range []LabOffer{
		{ID: strings.Repeat("a", 32), Address: "8.8.8.8", Port: 30000, Token: strings.Repeat("b", 64)},
		{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: 80, Token: strings.Repeat("b", 64)},
		{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: 30000, Token: strings.Repeat("b", 64), Service: "sshd"},
	} {
		if bad.validate() == nil {
			t.Fatal(bad)
		}
	}
}

// answer plays both brokers until the lab finishes.
func answerLab(t *testing.T, h *Hub, lab string, nodes ...string) Lab {
	t.Helper()
	pending := map[string]*control.NodeResult{}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range nodes {
			w := workFor(t, h, n, pending[n])
			pending[n] = ackTask(w, map[string]string{"prepare": "prepared", "apply": "applied", "rollback": "rolled_back"}[stageOf(w)])
		}
		v, _ := h.LabView(lab)
		if v.State != "running" {
			return v
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("lab did not finish")
	return Lab{}
}

func stageOf(w workReply) string {
	if w.Task == nil {
		return ""
	}
	return w.Task.Stage
}

func TestLabTriesEachMethodAndRemovesIt(t *testing.T) {
	f, in := reversePairFixture(t, LabVersion, "rathole", "noise", "tcp")
	measured := []string{}
	f.h.labSimulate = func(r LabResult) (LabMetrics, error) {
		measured = append(measured, r.Candidate)
		f.h.mu.Lock()
		active := 0
		for _, p := range f.h.pairs {
			if p.Lab != "" && p.State == "awaiting_confirmation" {
				active++
			}
		}
		f.h.mu.Unlock()
		if r.Kind != "direct" && active != 1 {
			t.Errorf("%s measured without its trial", r.Candidate)
		}
		return LabMetrics{UploadMbps: round(10, 2), UploadStalled: r.Kind == "direct"}, nil
	}
	req := LabRequest{ID: strings.Repeat("d", 32), Entrance: in.Entrance, Destinations: []NodeChoice{in.Destination}, Candidates: []string{"gre", "rathole:noise", "gost:mwss", "direct"}, GREID: 7, ControlPort: 443}
	for _, bad := range []func(*LabRequest){
		func(r *LabRequest) { r.Candidates = []string{"ssh"} },
		func(r *LabRequest) { r.GREID = 0 },
		func(r *LabRequest) { r.Entrance = in.Destination }, // the only exit too
		func(r *LabRequest) { r.ControlPort = 0 },
		func(r *LabRequest) { r.Candidates = []string{"gre", "gre"} },
	} {
		copy := req
		copy.ID = strings.Repeat("e", 32)
		bad(&copy)
		if _, e := f.h.StartLab(copy); e == nil {
			t.Fatalf("accepted %+v", copy)
		}
	}
	v, e := f.h.StartLab(req)
	if e != nil || v.State != "running" || len(v.Results) != 4 {
		t.Fatal(v, e)
	}
	if _, e := f.h.StartLab(LabRequest{ID: strings.Repeat("f", 32), Entrance: in.Entrance, Destinations: []NodeChoice{in.Destination}, Candidates: []string{"direct"}, ControlPort: 443}); e == nil {
		t.Fatal("second lab started")
	}
	v = answerLab(t, f.h, req.ID, "local", in.Destination.ID)
	if v.State != "done" || strings.Join(measured, " ") != "gre rathole:noise gost:mwss direct" {
		t.Fatal(v.State, measured)
	}
	for _, r := range v.Results {
		if r.State != "done" || r.Finished == nil {
			t.Fatalf("%+v", r)
		}
		if (r.Kind == "direct") != (r.Cleanup == "") || (r.Kind != "direct" && r.Cleanup != "removed") {
			t.Fatalf("%+v", r)
		}
		if want := map[bool]string{true: "stalled", false: "ok"}[r.Kind == "direct"]; r.Verdict != want {
			t.Fatalf("%+v", r)
		}
	}
	if v.Results[1].Protocol != "both" || v.Results[0].Protocol != "both" {
		t.Fatal("UDP-capable methods are measured with both protocols")
	}
	if len(f.h.Pairs()) != 0 {
		t.Fatal("lab trials are listed as connections")
	}
	for _, p := range f.h.pairs {
		if p.Lab != req.ID || p.State != "rolled_back" {
			t.Fatalf("%+v", p)
		}
	}
	// The same request returns the same lab.
	if again, e := f.h.StartLab(req); e != nil || again.ID != v.ID {
		t.Fatal(e)
	}
}

func TestLabCancelRollsBackAndNeedsCurrentAgents(t *testing.T) {
	f, in := reversePairFixture(t, "1.8.0", "rathole", "noise", "tcp")
	req := LabRequest{ID: strings.Repeat("d", 32), Entrance: in.Entrance, Destinations: []NodeChoice{in.Destination}, Candidates: []string{"rathole:plain"}, ControlPort: 443}
	if _, e := f.h.StartLab(req); e == nil || problemCode(e) != "agent_outdated" {
		t.Fatal(e)
	}
	f, in = reversePairFixture(t, LabVersion, "rathole", "noise", "tcp")
	req.Destinations = []NodeChoice{in.Destination}
	req.Candidates = []string{"rathole:plain", "frp:tcp"}
	if _, e := f.h.StartLab(req); e != nil {
		t.Fatal(e)
	}
	// Wait for the first trial's job, prepare both ends, then cancel before apply.
	for i := 0; i < 100; i++ {
		f.h.mu.Lock()
		n := len(f.h.pairs)
		f.h.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, n := range []string{"local", in.Destination.ID} {
		w := workFor(t, f.h, n, nil)
		workFor(t, f.h, n, ackTask(w, "prepared"))
	}
	if _, e := f.h.CancelLab(req.ID); e != nil {
		t.Fatal(e)
	}
	v := answerLab(t, f.h, req.ID, "local", in.Destination.ID)
	if v.State != "cancelled" || v.Results[0].State != "failed" || v.Results[0].Code != "cancelled" || v.Results[0].Cleanup != "removed" || v.Results[1].State != "skipped" {
		t.Fatalf("%+v", v)
	}
}

func TestLabOfferRidesOnWork(t *testing.T) {
	h := &Hub{labOffers: map[string]*labOffer{}}
	offer := LabOffer{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: 30000, Token: strings.Repeat("b", 64)}
	h.labOffers["n"] = &labOffer{offer: offer}
	out := workReply{}
	h.labAckLocked("n", workRequest{}, &out)
	if out.Lab == nil || out.NextSeconds != 1 {
		t.Fatal(out)
	}
	out = workReply{}
	h.labAckLocked("n", workRequest{Lab: &LabResponderState{ID: offer.ID, State: "listening"}}, &out)
	if out.Lab != nil || h.labOffers["n"].state.State != "listening" {
		t.Fatal("offer sent twice or state lost")
	}
	if (&LabResponderState{ID: "x", State: "listening"}).validate() == nil {
		t.Fatal("invalid state accepted")
	}
}
