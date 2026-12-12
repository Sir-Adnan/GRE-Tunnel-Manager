package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

func sumUsage(b usageBuckets) (total uint64) {
	for _, v := range b {
		total += v.Received + v.Sent
	}
	return total
}

func TestUsageSpreadsAGapAndKeepsEveryByte(t *testing.T) {
	start := time.Date(2026, 3, 1, 10, 10, 0, 0, time.UTC)
	l := usageLog{}
	l.record("F000001", 1000, 0, start) // the first sample only sets the starting point
	l.record("F000001", 1000+9001, 500, start.Add(100*time.Minute))
	s := l.Series["F000001"]
	if len(s.Half) != 4 || sumUsage(s.Half) != 9501 || sumUsage(s.Fine) != 9501 {
		t.Fatal(s.Half, sumUsage(s.Fine))
	}
	// 10:10–10:30 is a fifth of the gap.
	if got := s.Half[0].Received; got < 1799 || got > 1801 {
		t.Fatal("first bucket", got)
	}
	// An old sample and a replaced (smaller) ledger add nothing.
	l.record("F000001", 20000, 500, start)
	l.record("F000001", 5, 5, start.Add(3*time.Hour))
	if sumUsage(s.Half) != 9501 || s.Seen.Received != 5 {
		t.Fatal("bytes invented", s)
	}
}

func TestUsageFileIsCompactAndRejectsDamage(t *testing.T) {
	b := usageBuckets{{1, 2, 3}, {4, 5, 6}}
	data, e := json.Marshal(b)
	if e != nil || string(data) != `"1:2:3 4:5:6"` {
		t.Fatal(string(data), e)
	}
	var back usageBuckets
	if e = json.Unmarshal(data, &back); e != nil || len(back) != 2 || back[1].Sent != 6 {
		t.Fatal(back, e)
	}
	for _, bad := range []string{`"1:2"`, `"4:1:1 4:1:1"`, `"x:1:1"`, `"1:-2:3"`} {
		if json.Unmarshal([]byte(bad), &back) == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestUsageViewFollowsTheViewersMidnightAndComparesLikeWithLike(t *testing.T) {
	// 00:30 in Tehran (UTC+3:30) on 2 March.
	now := time.Date(2026, 3, 1, 21, 0, 0, 0, time.UTC)
	s := &usageSeries{Since: now.AddDate(0, 0, -90)}
	for i := usageIndex(now.AddDate(0, 0, -60), usageCoarse); i <= usageIndex(now, usageCoarse); i++ {
		s.Half.add(i, 100, 10)
	}
	l := usageLog{Series: map[string]*usageSeries{"F000001": s}}
	v, e := l.view(UsageInput{Range: "month", Zone: 210}, 720, now)
	if e != nil {
		t.Fatal(e)
	}
	row := v.Series["F000001"]
	midnight := time.Date(2026, 3, 1, 20, 30, 0, 0, time.UTC).Unix()
	if len(row) != 30 || v.Times[29] != midnight {
		t.Fatal("last day starts at", time.Unix(v.Times[29], 0).UTC())
	}
	if row[28][0] != 4800 || row[29][0] != 200 {
		t.Fatal("day totals", row[28], row[29])
	}
	// 29 days and two half hours on both sides.
	var received uint64
	for _, b := range row {
		received += b[0]
	}
	if !v.Comparable || v.Previous["F000001"][0] != received {
		t.Fatal(v.Comparable, v.Previous, received)
	}
	for _, in := range []UsageInput{{Range: "year"}, {Range: "day", Zone: 9999}} {
		if _, e = l.view(in, 720, now); e == nil {
			t.Fatal("accepted", in)
		}
	}
}

func TestSpikeNeedsHistorySizeAndAThreefoldJump(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 20, 0, 0, time.UTC)
	build := func(hours int, usual, last uint64) usageSeries {
		s := usageSeries{}
		hour := now.Unix() / 3600
		for h := hour - int64(hours); h < hour-1; h++ {
			s.Half.add(h*2, usual, 0)
		}
		s.Half.add((hour-1)*2, last, 0)
		return s
	}
	gib := uint64(1) << 30
	if sp := build(48, gib, 4*gib).spike(now); sp == nil || sp.Usual != gib || sp.Bytes != 4*gib {
		t.Fatal(sp)
	}
	for name, s := range map[string]usageSeries{"young": build(10, gib, 9*gib), "small": build(48, 1000, 100000), "ordinary": build(48, gib, 2*gib)} {
		if s.spike(now) != nil {
			t.Fatal(name)
		}
	}
}

func TestForecastUsesWholeDaysAndTheCountedDirection(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	s := &usageSeries{Since: now.Add(-50 * time.Hour)}
	for i := usageIndex(now.Add(-48*time.Hour), usageCoarse); i < usageIndex(now, usageCoarse); i++ {
		s.Half.add(i, 1000, 9000)
	}
	l := usageLog{Series: map[string]*usageSeries{"F000001": s}}
	c := Traffic{Received: 96000, Sent: 864000}
	f, ok := l.forecast("F000001", c, TrafficPolicy{Limit: 192000, Direction: "received"}, now)
	if !ok || f.PerDay != 48000 || f.FullAt.Sub(now) != 48*time.Hour {
		t.Fatal(f, ok)
	}
	if _, ok = l.forecast("F000001", c, TrafficPolicy{Limit: 1, Direction: "total"}, now); ok {
		t.Fatal("forecast for a full quota")
	}
	s.Since = now.Add(-time.Hour)
	if _, ok = l.forecast("F000001", c, TrafficPolicy{Limit: 192000, Direction: "received"}, now); ok {
		t.Fatal("forecast from one hour")
	}
}

func TestUsageSurvivesARestartAndGoesWithItsResource(t *testing.T) {
	ctx := context.Background()
	connections, _, _ := model.ParseState(stateFixture())
	inv := Inventory{Connections: connections}
	r := &fakeRunner{}
	path := filepath.Join(t.TempDir(), "metrics.json")
	m, e := NewMetrics(r, path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Configure(ctx, MetricsSettings{Enabled: true, Interval: 15, RetentionHours: 24}, inv); e != nil {
		t.Fatal(e)
	}
	r.counter = 100
	if e = m.Tick(ctx, inv); e != nil {
		t.Fatal(e)
	}
	r.counter = 400
	time.Sleep(5 * time.Millisecond)
	if e = m.Tick(ctx, inv); e != nil {
		t.Fatal(e)
	}
	before := sumUsage(m.usage.Series["F000001"].Half)
	if before == 0 {
		t.Fatal("nothing recorded")
	}
	// The file was last written before these bytes; the next sample after a
	// restart finds them again in the ledger's totals.
	if m, e = NewMetrics(r, path); e != nil {
		t.Fatal(e)
	}
	time.Sleep(5 * time.Millisecond)
	if e = m.Tick(ctx, inv); e != nil {
		t.Fatal(e)
	}
	if got := sumUsage(m.usage.Series["F000001"].Half); got < before {
		t.Fatal("lost bytes", got, before)
	}
	// Turning the record off removes the file.
	if _, e = m.Configure(ctx, MetricsSettings{Enabled: true, Interval: 15}, inv); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(m.usagePath()); !os.IsNotExist(e) {
		t.Fatal("record kept after it was turned off", e)
	}
	if v, e := m.Usage(UsageInput{Range: "day"}); e != nil || len(v.Series) != 0 {
		t.Fatal(v, e)
	}
}

func TestQuotaAlertsFireOncePerLevelAndCycle(t *testing.T) {
	m := &Metrics{view: MetricsView{Counters: map[string]Traffic{}, Policies: map[string]TrafficPolicy{"F000001": {Limit: 1000, Direction: "total"}}}}
	inv := Inventory{Connections: []model.Connection{{ID: "F000001", Name: "Reality"}}}
	step := func(used uint64) []notify.Event {
		m.view.Counters["F000001"] = Traffic{Received: used}
		m.quotaAlerts(inv)
		return m.TakeAlerts()
	}
	if got := step(799); len(got) != 0 {
		t.Fatal(got)
	}
	if got := step(810); len(got) != 1 || got[0].Kind != notify.KindQuotaNear || got[0].Name != "Reality" || got[0].Args["percent"] != "80" {
		t.Fatal(got)
	}
	if got := step(900); len(got) != 0 {
		t.Fatal("repeated", got)
	}
	// Passing 95 and 100 in one sample is one notification.
	if got := step(1200); len(got) != 1 || got[0].Kind != notify.KindQuotaReached {
		t.Fatal(got)
	}
	// A new cycle notifies again; a raised quota lowers the level silently.
	if got := step(0); len(got) != 0 {
		t.Fatal(got)
	}
	if got := step(960); len(got) != 1 || got[0].Args["percent"] != "95" {
		t.Fatal(got)
	}
	m.view.Policies["F000001"] = TrafficPolicy{Limit: 5000, Direction: "total"}
	if got := step(970); len(got) != 0 || len(m.view.Alerted) != 0 {
		t.Fatal(got, m.view.Alerted)
	}
	// Removed connections stay quiet.
	m.view.Counters["F000001"] = Traffic{Received: 9999}
	m.quotaAlerts(Inventory{})
	if got := m.TakeAlerts(); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestPriceIsBounded(t *testing.T) {
	ok := MetricsSettings{Interval: 60, Price: 0.05, Currency: "تومان"}
	if e := metricsValid(ok); e != nil {
		t.Fatal(e)
	}
	for _, s := range []MetricsSettings{{Interval: 60, Price: -1}, {Interval: 60, Currency: "a\nb"}, {Interval: 60, Currency: "0123456789abc"}} {
		if metricsValid(s) == nil {
			t.Fatal("accepted", s)
		}
	}
}
