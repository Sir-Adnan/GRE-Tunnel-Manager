package health

import "time"

// Recovery keeps routing eligibility separate from measured uptime. An
// answering endpoint can stay out of rotation without extending its outage.
type Recovery struct {
	LastDown time.Time `json:"last_down,omitzero"`
	Level    int       `json:"level,omitempty"`
	Held     bool      `json:"held,omitempty"`
	Since    time.Time `json:"since,omitzero"`
}

func (r Recovery) delay(s Settings) time.Duration {
	seconds := s.FailbackDelay
	if s.FlapGuard {
		seconds = min(900, seconds<<min(10, max(0, r.Level)))
	}
	return time.Duration(seconds) * time.Second
}

// Start the timer on the success that meets the recovery threshold. Only
// another successful probe can finish it. Lost observation time never counts.
func (r *Recovery) observe(s Settings, now, checked time.Time, wasDown, down, ok bool) bool {
	if !s.Enabled || s.FailbackDelay == 0 {
		return false
	}
	before := *r
	switch {
	case down && !wasDown:
		level := 0
		if s.FlapGuard && !r.LastDown.IsZero() && !now.Before(r.LastDown) && now.Sub(r.LastDown) <= 10*time.Minute {
			level = min(10, r.Level+1)
		}
		*r = Recovery{LastDown: now, Level: level}
	case down:
	case wasDown:
		r.Held, r.Since = true, now
	case r.Held && !ok:
		r.Since = time.Time{}
	case r.Held:
		// Checked timestamps are round starts. A sibling may spend its
		// entire TCP timeout before the scheduler resumes counting ticks.
		gap := 2*time.Duration(min(s.Interval, s.FailoverInterval))*time.Second + (NetProber{}).timeout()
		if r.Since.IsZero() || now.Before(checked) || now.Sub(checked) > gap {
			r.Since = now
		}
		if now.Sub(r.Since) >= r.delay(s) {
			r.Held, r.Since = false, time.Time{}
		}
	}
	return before != *r
}

// If all answering destinations are waiting, release them immediately.
// Otherwise an outage of the last active server could send traffic to dead ones.
func releaseLastResort(targets map[string]*TargetState, present map[string]bool) bool {
	ready := map[string]bool{}
	for k := range present {
		t := targets[k]
		if !t.Recovery.Held && (t.Status == StatusUp || t.Status == StatusDegraded) {
			ready[t.Owner] = true
		}
	}
	changed := false
	for k := range present {
		t := targets[k]
		if t.Recovery.Held && !ready[t.Owner] && t.Fails == 0 {
			t.Recovery.Held, t.Recovery.Since = false, time.Time{}
			changed = true
		}
	}
	return changed
}

// RoutingStates keeps recovering destinations out of new-flow selection
// without marking the health report or the outage history as down.
func (m *Monitor) RoutingStates() (Settings, map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.data.Settings
	states := make(map[string]string, len(m.data.Targets))
	for key, t := range m.data.Targets {
		states[key] = t.Status
		if t.Recovery.Held {
			states[key] = StatusDown
		}
	}
	return s, states
}
