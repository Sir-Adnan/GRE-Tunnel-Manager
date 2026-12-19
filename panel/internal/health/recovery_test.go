package health

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFailbackStreakAndLastResort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s := Defaults()
	s.Enabled, s.Failover = true, []string{"F000001"}
	s.FailbackDelay, s.FailThreshold, s.RecoverThreshold = 10, 2, 2
	if err := m.Configure(epoch, s, 0); err != nil {
		t.Fatal(err)
	}
	a := Target{Key: "a", Owner: "F000001", Kind: KindTCP, Engine: "nftables"}
	b := a
	b.Key = "b"
	check := func(sec int, ok, other bool, actual, route string) {
		t.Helper()
		at := epoch.Add(time.Duration(sec) * time.Second)
		m.Record(at, []Target{a, b}, map[string]Result{"a": {OK: ok}, "b": {OK: other}}, nil)
		_, states := m.RoutingStates()
		if m.Statuses()["a"] != actual || states["a"] != route {
			t.Fatalf("at %d status %v routing %v", sec, m.Statuses(), states)
		}
	}
	check(0, true, true, StatusUp, StatusUp)
	check(5, false, true, StatusUp, StatusUp)
	check(10, false, true, StatusDown, StatusDown)
	check(15, true, true, StatusDown, StatusDown)
	check(20, true, true, StatusUp, StatusDown)
	if err := m.Flush(epoch.Add(20*time.Second), true); err != nil {
		t.Fatal(err)
	}
	m, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	check(25, false, true, StatusUp, StatusDown)
	check(30, true, true, StatusUp, StatusDown)
	check(35, true, true, StatusUp, StatusDown)
	check(40, true, true, StatusUp, StatusUp)
	check(45, false, true, StatusUp, StatusUp)
	check(50, false, true, StatusDown, StatusDown)
	check(55, true, true, StatusDown, StatusDown)
	check(60, true, true, StatusUp, StatusDown)
	check(100, true, true, StatusUp, StatusDown)
	check(105, true, false, StatusUp, StatusDown)
	check(106, true, false, StatusUp, StatusUp)
	check(110, false, true, StatusUp, StatusUp)
	check(115, false, true, StatusDown, StatusDown)
	check(120, true, true, StatusDown, StatusDown)
	check(125, true, true, StatusUp, StatusDown)
	s.FailbackDelay = 0
	if err := m.Configure(epoch.Add(126*time.Second), s, 1); err != nil {
		t.Fatal(err)
	}
	_, states := m.RoutingStates()
	if states["a"] != StatusUp {
		t.Fatal(states)
	}
}

func TestFlapGuardLimitsAndQuietReset(t *testing.T) {
	s := Defaults()
	s.Enabled, s.FailbackDelay, s.FlapGuard = true, 60, true
	var r Recovery
	for i, seconds := range []int{60, 120, 240, 480, 900, 900} {
		at := epoch.Add(time.Duration(i) * time.Minute)
		r.observe(s, at, at, false, true, false)
		r.observe(s, at, at, true, true, false)
		if r.delay(s) != time.Duration(seconds)*time.Second {
			t.Fatal(i, r)
		}
	}
	r.observe(s, epoch.Add(20*time.Minute), epoch, false, true, false)
	if r.delay(s) != time.Minute {
		t.Fatal(r)
	}
}

func TestRecoveryWithSlowSibling(t *testing.T) {
	s := Defaults()
	s.Enabled, s.FailoverInterval, s.FailbackDelay = true, 2, 60
	var r Recovery
	r.observe(s, epoch, epoch, true, false, true)
	previous := epoch
	// The next round starts after a three-second timeout on a sibling
	// and two seconds of scheduling time. No wall-clock sleeps.
	for seconds := 5; seconds <= 60; seconds += 5 {
		now := epoch.Add(time.Duration(seconds) * time.Second)
		r.observe(s, now, previous, false, false, true)
		if r.Held != (seconds < 60) {
			t.Fatalf("held at %ds = %t, since %v", seconds, r.Held, r.Since)
		}
		previous = now
	}
}

func TestRecoverySlowRoundWithSixReturningPeers(t *testing.T) {
	m, err := Open(filepath.Join(t.TempDir(), "health.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := Defaults()
	s.Enabled, s.Failover = true, []string{"F000001"}
	s.FailoverInterval, s.FailbackDelay = 2, 60
	if err := m.Configure(epoch, s, 0); err != nil {
		t.Fatal(err)
	}
	var pool []Target
	for _, key := range []string{"ready", "timeout", "a", "b", "c", "d", "e", "f"} {
		pool = append(pool, Target{Key: key, Owner: "F000001", Kind: KindTCP, Engine: "nftables"})
	}
	step := time.Duration(s.FailoverInterval)*time.Second + (NetProber{}).timeout()
	for round := 0; round <= 28; round++ {
		results := map[string]Result{"ready": {OK: true}, "timeout": {Error: "timeout"}}
		for _, target := range pool[2:] {
			results[target.Key] = Result{OK: round >= 3}
		}
		m.Record(epoch.Add(time.Duration(round)*step), pool, results, nil)
		if round < 4 {
			continue
		}
		_, states := m.RoutingStates()
		want := StatusDown
		if round >= 16 { // second success at 20s, then another 60s
			want = StatusUp
		}
		for _, target := range pool[2:] {
			if states[target.Key] != want {
				t.Fatalf("round %d: want %s, got %v", round, want, states)
			}
		}
	}
}
