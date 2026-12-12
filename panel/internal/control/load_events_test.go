package control

import (
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

func TestLoadEventsReportEachChangeOnce(t *testing.T) {
	c := notify.New()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	busy := []health.HighLoad{{Resource: health.LoadCPU, Percent: 93.6, Since: now.Add(-5 * time.Minute)}}
	loadEvents(c, now, 5, nil, busy)
	loadEvents(c, now, 5, busy, busy)
	loadEvents(c, now.Add(17*time.Minute), 5, busy, nil)
	events := c.View().Events
	if len(events) != 2 {
		t.Fatalf("events: %+v", events)
	}
	calm, high := events[0], events[1]
	if high.Kind != notify.KindServerBusy || high.Severity != notify.SeverityWarning || high.Args["percent"] != "94" || high.Args["minutes"] != "5" {
		t.Fatalf("busy: %+v", high)
	}
	if calm.Kind != notify.KindServerCalm || calm.Args["seconds"] != "1320" {
		t.Fatalf("calm: %+v", calm)
	}
	if text := high.Text("fa", "edge-01"); !strings.Contains(text, "مصرف پردازنده بالا مانده است") || !strings.Contains(text, "94%") {
		t.Fatal(text)
	}
	if text := calm.Text("en", ""); !strings.Contains(text, "CPU use is back to normal") || !strings.Contains(text, "22m") {
		t.Fatal(text)
	}
}
