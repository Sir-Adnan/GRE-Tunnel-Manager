package health

import (
	"testing"
	"time"
)

func TestTargetHistoryScope(t *testing.T) {
	m := New()
	now := time.Now()
	probes := []Target{{Owner: "A", Key: "a1", Kind: KindTCP}, {Owner: "A", Key: "a2", Kind: KindTCP}, {Owner: "B", Key: "b", Kind: KindTCP}, {Owner: "A", Key: "svc", Kind: KindService}}
	m.Record(now, probes, map[string]Result{"a1": {OK: true, RTT: 10}, "a2": {OK: true, RTT: 40}, "b": {OK: true, RTT: 5}}, nil)
	for span := range LatencyRanges {
		h, err := m.TargetLatency("A", "a2", span, now, time.UTC)
		if err != nil || h.Target != "a2" || h.Summary.Checks != 1 || *h.Summary.Mean != 40 {
			t.Fatal(h.Summary, err)
		}
		for _, key := range []string{"svc", "b", "missing"} {
			if _, err = m.TargetLatency("A", key, span, now, time.UTC); err == nil {
				t.Fatal(key)
			}
		}
	}
}

func TestSignalsGapsThresholdsAndOutages(t *testing.T) {
	s := Defaults()
	s.Enabled = true
	now := time.Now()
	w := signalWatch{}
	targets := map[string]*TargetState{"k": {Target: Target{Owner: "F000001", Kind: KindTCP, Address: "192.0.2.2", Port: 443}}}
	outages := []Outage{{Key: "k", Start: now}, {Key: "k", Start: now.Add(-10 * time.Minute)}, {Key: "k", Start: now.Add(-29 * time.Minute)}, {Key: "k", Start: now.Add(-31 * time.Minute)}}
	for i, p := range []float64{75, 75, 65, 64, 90} {
		w.observe(now.Add(time.Duration(i)*30*time.Second), s, &HostSnapshot{ConntrackPercent: &p}, nil, outages, targets)
		if w.current.High != (i == 1 || i == 2) {
			t.Fatal(i, w.current)
		}
		if (w.current.Repeated["k"].Count == 3) != (i <= 2) {
			t.Fatal(i, w.current.Repeated)
		}
	}
	p := 90.0
	w.observe(now.Add(time.Hour), s, &HostSnapshot{ConntrackPercent: &p}, nil, outages, targets)
	if w.current.High || w.current.Ready || w.current.Rate != nil {
		t.Fatal(w)
	}
}

func TestTrafficRequiresThreeConsecutiveSamples(t *testing.T) {
	for _, tc := range []struct {
		base, rate float64
		want       string
	}{{100e6, 300e6, "surge"}, {200e6, 40e6, "dip"}, {0, 20e6, ""}, {20e6, 0, ""}, {200e6, 590e6, ""}} {
		m := New()
		s := Defaults()
		s.Enabled = true
		at := time.Now()
		if e := m.Configure(at, s, 0); e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 15; i++ {
			at = at.Add(30 * time.Second)
			v := tc.base
			if i >= 12 {
				v = tc.rate
			}
			m.RecordLine(LineSample{Time: at, Received: &v, Transmitted: &v})
			m.Record(at, nil, nil, &HostSnapshot{})
			if i < 14 && m.Signals().Ready {
				t.Fatal("early alert")
			}
		}
		got := m.Signals()
		if !got.Ready || got.Traffic != tc.want || got.Baseline != tc.base {
			t.Fatal(tc, got)
		}
		m.Record(at.Add(time.Second), nil, nil, nil)
		if m.Signals().Traffic != tc.want {
			t.Fatal("fast round advanced window")
		}
		m.Record(at.Add(30*time.Second), nil, nil, &HostSnapshot{})
		if m.Signals().Rate != nil || m.Signals().Ready {
			t.Fatal("missing data")
		}
		s.Enabled = false
		if err := m.Configure(at, s, 1); err != nil || m.Signals().High {
			t.Fatal(err)
		}
	}
}

func BenchmarkHealthSignals(b *testing.B) {
	s := Defaults()
	s.Enabled = true
	at := time.Now()
	rate := 2e9
	w := signalWatch{}
	outages := make([]Outage, maxOutages)
	line := []LineSample{{Received: &rate, Transmitted: &rate}}
	b.ReportAllocs()
	for b.Loop() {
		at = at.Add(30 * time.Second)
		line[0].Time = at
		w.observe(at, s, &HostSnapshot{}, line, outages, nil)
	}
}
