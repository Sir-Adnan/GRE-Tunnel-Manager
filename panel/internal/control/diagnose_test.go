package control

import (
	"context"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
)

func TestDiagnosisSeesWhatHealthGrades(t *testing.T) {
	rtt, jitter, gone := 5.0, 31.0, 12.0
	find := func(checks []DiagnoseCheck, key string) *DiagnoseCheck {
		for i := range checks {
			if checks[i].Key == key {
				return &checks[i]
			}
		}
		return nil
	}
	// The short look found nothing, but the last hour lost one in ten.
	checks := lossResult(48, 0, &health.Quality{Ping: 20, Jitter: &jitter, Loss: 9.8, Checks: 120}, health.LineSample{Gateway: "192.0.2.254", Sent: 10, Lost: 0, RTT: &rtt}, &health.LineView{Gateway: "192.0.2.254", Sent: 600, Loss: &gone})
	if c := find(checks, "loss"); c == nil || c.Status != "warn" || c.Detail != "0/48 · 1h 9.8%" {
		t.Fatalf("loss %+v", checks)
	}
	if c := find(checks, "gateway"); c == nil || c.Status != "warn" || c.Detail != "192.0.2.254 · 0/10 · 1h 12%" {
		t.Fatalf("gateway %+v", checks)
	}
	if c := find(checks, "jitter"); c == nil || worst(checks) != "warn" {
		t.Fatalf("jitter %+v", checks)
	}
	// One lost packet is chance; a gateway that takes no pings is left out.
	checks = lossResult(48, 1, &health.Quality{Ping: 20, Loss: 0.4, Checks: 120}, health.LineSample{Gateway: "192.0.2.254", Sent: 10, Lost: 10}, nil)
	if len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("healthy %+v", checks)
	}
	if checks = lossResult(0, 0, nil, health.LineSample{}, nil); len(checks) != 0 {
		t.Fatalf("nothing measured %+v", checks)
	}
}

type resending struct{}

func (resending) Probe(_ context.Context, t health.Target) health.Result {
	if t.Address == "192.0.2.2" {
		return health.Result{Error: "timeout"}
	}
	return health.Result{OK: true, Sent: 2, Lost: 1}
}

func TestCountLossTriesEveryTCPDestinationSeveralTimes(t *testing.T) {
	sent, lost := countLoss(context.Background(), resending{}, []health.Target{
		{Key: "0", Kind: health.KindTCP, Address: "192.0.2.1"}, {Key: "1", Kind: health.KindICMP, Address: "192.0.2.2"}})
	if sent != 2*lossTries+1 || lost != lossTries+1 {
		t.Fatalf("sent %d lost %d", sent, lost)
	}
}
