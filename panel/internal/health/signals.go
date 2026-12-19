package health

import (
	"math"
	"slices"
	"time"
)

// Signals is an immutable snapshot of full monitoring rounds. Partial failover
// rounds must never advance the load window or manufacture a zero rate.
type Signals struct {
	High     bool                   `json:"conntrack_high,omitempty"`
	Traffic  string                 `json:"traffic,omitempty"`
	Baseline float64                `json:"baseline_bps"`
	Ready    bool                   `json:"ready,omitempty"`
	Rate     *float64               `json:"rate_bps,omitempty"`
	Repeated map[string]Instability `json:"repeated,omitempty"`
}

type Instability struct {
	Owner    string `json:"owner"`
	Endpoint string `json:"endpoint"`
	Count    int    `json:"count"`
}

type signalWatch struct {
	current     Signals
	last        time.Time
	gateway     string
	samples     [15]float64
	n, pressure int
}

// Tracked returns the last kernel count without constructing a health view.
func (m *Monitor) Tracked() *uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.host == nil {
		return nil
	}
	return m.host.ConntrackCount
}

func (m *Monitor) Signals() Signals {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.signals.current
}

func (w *signalWatch) observe(now time.Time, settings Settings, host *HostSnapshot, line []LineSample, outages []Outage, targets map[string]*TargetState) {
	if !settings.Enabled {
		return
	}
	if !now.After(w.last) || now.Sub(w.last) > 3*time.Duration(settings.Interval)*time.Second {
		*w = signalWatch{}
	}
	w.last = now
	s := Signals{High: w.current.High}
	if p := host.ConntrackPercent; p == nil {
		w.pressure = 0
		s.High = false
	} else if *p >= 75 {
		w.pressure = min(2, w.pressure+1)
		s.High = s.High || w.pressure == 2
	} else {
		w.pressure = 0
		s.High = s.High && *p >= 65
	}
	if n := len(line); n > 0 && line[n-1].Time.Equal(now) && line[n-1].Received != nil && line[n-1].Transmitted != nil {
		sample := line[n-1]
		if w.gateway != sample.Gateway {
			w.n = 0
			w.gateway = sample.Gateway
		}
		rate := math.Max(*sample.Received, *sample.Transmitted)
		s.Rate = &rate
		w.analyze(rate, &s)
	} else {
		w.n = 0
	}

	// Use the bounded outage history, including closed incidents, independently
	// of failover, hold times and the shorter list returned by the UI.
	var counts map[string]int
	from := now.Add(-30 * time.Minute)
	for _, o := range outages {
		if o.Start.Before(from) || o.Start.After(now) {
			continue
		}
		t := targets[o.Key]
		if t == nil || t.Kind == KindService {
			continue
		}
		if counts == nil {
			counts = make(map[string]int)
		}
		counts[o.Key]++
		if counts[o.Key] >= 3 {
			if s.Repeated == nil {
				s.Repeated = make(map[string]Instability)
			}
			s.Repeated[o.Key] = Instability{Owner: t.Owner, Endpoint: t.Endpoint(), Count: counts[o.Key]}
		}
	}
	w.current = s
}

// Compare three consecutive observations with the preceding twelve. A median
// resists transient peaks. A sustained shift naturally becomes the new normal.
func (w *signalWatch) analyze(rate float64, s *Signals) {
	copy(w.samples[:], w.samples[1:])
	w.samples[14] = rate
	w.n = min(15, w.n+1)
	if w.n < 15 {
		return
	}
	base := [12]float64(w.samples[:12])
	slices.Sort(base[:])
	s.Ready = true
	s.Baseline = (base[5] + base[6]) / 2
	if slices.Min(w.samples[12:]) >= max(100e6, 3*s.Baseline) {
		s.Traffic = "surge"
	} else if s.Baseline >= 100e6 && slices.Max(w.samples[12:]) <= 0.2*s.Baseline {
		s.Traffic = "dip"
	}
}
