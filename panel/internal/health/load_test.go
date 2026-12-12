package health

import (
	"testing"
	"time"
)

func snapshotOf(cpu, memory float64) *HostSnapshot {
	return &HostSnapshot{CPU: &cpu, Memory: &memory}
}

func TestLoadWatchNeedsAWholeBusyWindow(t *testing.T) {
	limits := LoadLimits{CPU: 90, Memory: 90, Minutes: 5}
	step := 30 * time.Second
	now := time.Unix(1_700_000_000, 0).UTC()
	w := loadWatch{}
	run := func(d time.Duration, cpu, memory float64) {
		for end := now.Add(d); now.Before(end); {
			now = now.Add(step)
			w.observe(now, limits, step, snapshotOf(cpu, memory))
		}
	}
	run(4*time.Minute, 99, 40)
	if got := w.list(); len(got) != 0 {
		t.Fatalf("high before the window was covered: %+v", got)
	}
	run(90*time.Second, 99, 40)
	got := w.list()
	if len(got) != 1 || got[0].Resource != LoadCPU || got[0].Percent != 99 {
		t.Fatalf("sustained load: %+v", got)
	}
	since := got[0].Since
	// Just under the limit is not calm yet, and the start stays.
	run(6*time.Minute, 87, 40)
	if got = w.list(); len(got) != 1 || !got[0].Since.Equal(since) || got[0].Percent != 87 {
		t.Fatalf("hovering: %+v", got)
	}
	run(6*time.Minute, 20, 95)
	if got = w.list(); len(got) != 1 || got[0].Resource != LoadMemory {
		t.Fatalf("calm processor, busy memory: %+v", got)
	}
	// A long pause starts the window over; a short peak never counts.
	now = now.Add(time.Hour)
	run(time.Minute, 100, 20)
	run(6*time.Minute, 10, 20)
	if got = w.list(); len(got) != 0 {
		t.Fatalf("after the pause: %+v", got)
	}
	if n := len(w.samples); n > 12 {
		t.Fatalf("kept %d samples", n)
	}
	// A resource that is turned off ends without an event.
	run(6*time.Minute, 99, 99)
	limits.CPU = 0
	run(step, 99, 99)
	if got = w.list(); len(got) != 1 || got[0].Resource != LoadMemory {
		t.Fatalf("processor limit off: %+v", got)
	}
}

func TestLoadLimitsValidateAndDefault(t *testing.T) {
	if got := (Settings{}).normalized().Load; got != defaultLoadLimits() {
		t.Fatalf("a file without limits: %+v", got)
	}
	for _, bad := range []LoadLimits{{CPU: 49, Minutes: 5}, {Memory: 100, Minutes: 5}, {Disk: -1, Minutes: 5}, {Minutes: 1}, {Minutes: 61}} {
		if bad.validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if e := (LoadLimits{Minutes: 2}).validate(); e != nil {
		t.Error(e)
	}
}

func TestMemoryAndDiskShares(t *testing.T) {
	if got := memoryShare("MemTotal:  1000 kB\nMemFree: 10 kB\nMemAvailable: 250 kB\n"); got == nil || *got != 75 {
		t.Fatalf("memory: %v", got)
	}
	if memoryShare("MemFree: 10 kB\n") != nil || memoryShare("MemTotal: 10 kB\nMemAvailable: 20 kB\n") != nil {
		t.Fatal("accepted unusable memory figures")
	}
	if got := usedShare(1000, 300, 200); got == nil || *got != 77.8 {
		t.Fatalf("disk: %v", got)
	}
	if usedShare(0, 0, 0) != nil || usedShare(10, 20, 0) != nil {
		t.Fatal("accepted unusable disk figures")
	}
}
