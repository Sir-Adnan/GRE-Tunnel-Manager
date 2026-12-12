package health

import (
	"testing"
	"time"
)

func ping(owner string) Target {
	return Target{Key: owner + "|icmp|10.0.7.1", Owner: owner, Name: owner, Engine: "gre", Kind: KindICMP, Address: "10.0.7.1"}
}

func TestBurstReportsJitterAndLoss(t *testing.T) {
	r := burst([]float64{40, -1, 46, 43})
	if !r.OK || r.Sent != 4 || r.Lost != 1 || r.RTT != 43 || r.Jitter == nil || *r.Jitter != 4.5 {
		t.Fatalf("burst = %+v", r)
	}
	if one := burst([]float64{12}); !one.OK || one.Jitter != nil || one.RTT != 12 {
		t.Fatalf("single ping = %+v", one)
	}
	if dead := burst([]float64{-1, -1}); dead.OK || dead.Lost != 2 {
		t.Fatalf("all lost = %+v", dead)
	}
}

func TestQualityOfTheLastHour(t *testing.T) {
	m, gre := enabled(), ping("gre-tun-7")
	record := func(at time.Time, r Result) { m.Record(at, []Target{gre}, map[string]Result{gre.Key: r}, nil) }
	jitter := 2.0
	// Older than an hour: not part of the quality figures.
	record(epoch.Add(-2*time.Hour), Result{OK: true, RTT: 900, Jitter: &jitter, Sent: 4})
	record(epoch, Result{OK: true, RTT: 40, Jitter: &jitter, Sent: 4})
	jitter2 := 4.0
	record(epoch.Add(30*time.Second), Result{OK: true, RTT: 50, Jitter: &jitter2, Sent: 4, Lost: 1})
	v := m.View(epoch.Add(time.Minute), nil)
	q := v.Owners[0].Quality
	if q == nil || q.Ping != 45 || q.Jitter == nil || *q.Jitter != 3 || q.Loss != 12.5 || q.Checks != 2 {
		t.Fatalf("quality = %+v", q)
	}
	if v.Summary.Jitter == nil || *v.Summary.Jitter != 3 || v.Summary.Loss == nil || *v.Summary.Loss != 12.5 {
		t.Fatalf("summary = %+v", v.Summary)
	}
	// Lost pings count even though every check got an answer: 1 of 12.
	if loss := v.Owners[0].Targets[0].Loss24h; loss == nil || *loss != 8.33 {
		t.Fatalf("loss = %v", loss)
	}
}

func TestHoursBeforeBurstsKeepTheirLoss(t *testing.T) {
	sent, lost := Bucket{Checks: 10, OK: 9}.packets()
	if sent != 10 || lost != 1 {
		t.Fatalf("old hour = %d/%d", lost, sent)
	}
}

func TestReverseLinkWaitsForItsFirstConnection(t *testing.T) {
	m := enabled()
	service := Target{Key: "r|service", Owner: "r", Kind: KindService, Unit: "r"}
	link := Target{Key: "r|link", Owner: "r", Kind: KindLink, Port: 3080}
	at := epoch
	step := func(r Result) OwnerView {
		at = at.Add(30 * time.Second)
		m.Record(at, []Target{service, link}, map[string]Result{service.Key: {OK: true}, link.Key: r}, nil)
		return m.View(at, nil).Owners[0]
	}
	missing := Result{Error: "not connected"}
	var v OwnerView
	for range 5 {
		v = step(missing)
	}
	if v.Status != StatusUnknown || len(m.View(at, nil).Outages) != 0 {
		t.Fatalf("a tunnel that was never connected is waiting, not down: %+v", v)
	}
	if v = step(Result{OK: true, RTT: 40, Peer: "198.51.100.7"}); v.Status != StatusUp || v.Targets[0].Peer != "198.51.100.7" {
		t.Fatalf("connected = %+v", v)
	}
	for range 3 {
		v = step(missing)
	}
	if v.Status != StatusDown || v.Targets[0].Status != StatusDown || len(m.View(at, nil).Outages) != 1 {
		t.Fatalf("a lost link is an outage: %+v", v)
	}
}

func TestLatencyByHourOfTheDay(t *testing.T) {
	m, gre := enabled(), ping("gre-tun-7")
	tehran := time.FixedZone("Tehran", 3*3600+1800)
	for day := range 3 {
		at := epoch.Add(-time.Duration(day) * 24 * time.Hour) // 10:00 UTC, 13:30 there
		m.Record(at, []Target{gre}, map[string]Result{gre.Key: {OK: true, RTT: 80}}, nil)
		m.Record(at.Add(6*time.Hour), []Target{gre}, map[string]Result{gre.Key: {OK: true, RTT: 120}}, nil)
	}
	h, e := m.Latency("gre-tun-7", "7d", epoch.Add(7*time.Hour), tehran)
	if e != nil || len(h.Daily) != 24 {
		t.Fatal(e, len(h.Daily))
	}
	if h.Daily[13].Mean == nil || *h.Daily[13].Mean != 80 || h.Daily[19].Mean == nil || *h.Daily[19].Mean != 120 || h.Daily[3].Mean != nil {
		t.Fatalf("daily = %+v", h.Daily)
	}
	if short, _ := m.Latency("gre-tun-7", "24h", epoch.Add(7*time.Hour), tehran); short.Daily != nil {
		t.Fatal("one day has no daily pattern")
	}
}

func TestDownDestinationsDoNotCountAsLoss(t *testing.T) {
	m := enabled()
	a, b := target("F000004", "198.51.100.61"), target("F000004", "198.51.100.62")
	for i := range 5 {
		m.Record(epoch.Add(time.Duration(i)*30*time.Second), []Target{a, b}, map[string]Result{a.Key: {OK: true, RTT: 50}, b.Key: {Error: "refused"}}, nil)
	}
	o := m.View(epoch.Add(3*time.Minute), nil).Owners[0]
	if o.Status != StatusDegraded || o.Quality == nil || o.Quality.Loss != 0 || o.Quality.Ping != 50 {
		t.Fatalf("%s %+v", o.Status, o.Quality)
	}
}
