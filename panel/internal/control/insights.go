package control

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

// Only incident starts enter the notification center. The full dashboard
// remains the source of truth for ongoing observations.
func signalEvents(c *notify.Center, now time.Time, old, next health.Signals, host *health.HostSnapshot) {
	if next.High && !old.High && host.ConntrackPercent != nil {
		c.Emit(notify.Event{Time: now, Kind: notify.KindCT, Detail: fmt.Sprintf("%.1f%%", *host.ConntrackPercent)})
	}
	if next.Traffic != "" && old.Traffic != next.Traffic && next.Rate != nil {
		kind := notify.KindSurge
		if next.Traffic == "dip" {
			kind = notify.KindDip
		}
		c.Emit(notify.Event{Time: now, Kind: kind, Detail: fmt.Sprintf("%.1f → %.1f Mbps", next.Baseline/1e6, *next.Rate/1e6)})
	}
	for key, r := range next.Repeated {
		if _, found := old.Repeated[key]; !found {
			c.Emit(notify.Event{Time: now, Kind: notify.KindUnstable, Owner: r.Owner, Detail: r.Endpoint})
		}
	}
}

type portObservation struct {
	Owner  string     `json:"owner"`
	Time   time.Time  `json:"time"`
	Status string     `json:"status"`
	Peak   *portGroup `json:"peak,omitempty"`
	High   bool       `json:"high,omitempty"`
}

type portWatch struct {
	mu   sync.Mutex
	last *portObservation
	next time.Time
	busy bool
	high bool
}

func (w *portWatch) view(s health.Settings) *portObservation {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s.Enabled && w.last != nil && w.last.Owner == s.SNATWatch {
		return w.last
	}
	return nil
}

func (w *portWatch) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = nil
	w.high = false
}

// One explicitly selected forward. An entire table smaller than 70% of
// the reference cannot contain a single tuple above that threshold.
func (o *Operations) watchPorts(ctx context.Context, wg *sync.WaitGroup, m *Manager, now time.Time, inventory Inventory) {
	s := o.Health.Settings()
	id := s.SNATWatch
	if !s.Enabled || id == "" {
		return
	}
	w := &o.ports
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy || now.Before(w.next) {
		return
	}
	v := &portObservation{Owner: id, Time: now, Status: "unavailable"}
	w.next = now.Add(5 * time.Minute)
	if slices.Contains(s.Ignore, id) {
		v.Status = "ignored"
		w.last = v
		return
	}
	for _, c := range inventory.Connections {
		if c.ID != id || !c.Enabled || c.SNAT == "preserve" || !oneOf(c.Engine, "nftables", "iptables") {
			continue
		}
		count := o.Health.Tracked()
		limit := uint64(70)
		if w.high {
			limit = 60
		}
		if count != nil && *count*100 < highPorts*limit {
			w.high = false
			v.Status = "below"
			w.last = v
			return
		}
		w.busy = true
		wg.Go(func() {
			report, err := m.portPressure(ctx, id)
			w.mu.Lock()
			defer w.mu.Unlock()
			w.busy = false
			latest := o.Health.Settings()
			if ctx.Err() != nil || !latest.Enabled || latest.SNATWatch != id || slices.Contains(latest.Ignore, id) {
				return
			}
			if err == nil {
				v.Status = report.Status
			}
			if v.Status == "ok" {
				for _, p := range report.Peaks {
					if v.Peak == nil || p.Used > v.Peak.Used {
						v.Peak = &p
					}
				}
				prior := w.high && w.last != nil && w.last.Owner == id
				v.High = v.Peak != nil && (v.Peak.Used*100 >= highPorts*70 || prior && v.Peak.Used*100 >= highPorts*60)
				w.high = v.High
				if v.High && !prior {
					p := v.Peak
					o.Notify.Emit(notify.Event{Time: now, Kind: notify.KindPorts, Owner: id, Name: c.Name, Detail: fmt.Sprintf("%s · %s · %d / %d", p.Protocol, p.Endpoint, p.Used, highPorts)})
				}
			}
			w.last = v
		})
		return
	}
	w.last = v
}
