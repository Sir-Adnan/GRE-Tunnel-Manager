package health

import (
	"math"
	"sort"
	"time"
)

type TargetView struct {
	TargetState
	ReturnAfter time.Time `json:"return_after,omitzero"`
	Uptime24h   *float64  `json:"uptime_24h"`
	// Loss24h is the share of lost pings (or failed connects) in the last 24
	// hours; nil for service states and targets without checks.
	Loss24h *float64 `json:"loss_24h,omitempty"`
}

// OwnerView groups the probes of one connection or resource.
type OwnerView struct {
	Owner     string       `json:"owner"`
	Name      string       `json:"name"`
	Engine    string       `json:"engine"`
	Status    string       `json:"status"`
	Since     time.Time    `json:"since"`
	Latency   *float64     `json:"latency_ms,omitempty"`
	Quality   *Quality     `json:"quality,omitempty"`
	Uptime24h *float64     `json:"uptime_24h"`
	Uptime7d  *float64     `json:"uptime_7d"`
	Uptime30d *float64     `json:"uptime_30d"`
	Hours     []*float64   `json:"hours"`
	Days      []*float64   `json:"days"`
	Targets   []TargetView `json:"targets"`
}

// Quality is how the path behaved over the last hour: average round trip,
// jitter and lost packets across the owner's destinations.
type Quality struct {
	Ping   float64  `json:"ping_ms"`
	Jitter *float64 `json:"jitter_ms,omitempty"`
	Loss   float64  `json:"loss"`
	Checks int      `json:"checks"`
}

// quality summarizes recent checks newer than from; nil without an answer.
func quality(targets []TargetView, from int64) *Quality {
	q := Quality{}
	answered, pairs, jitter, sent, lost := 0, 0, 0.0, 0, 0
	for _, t := range targets {
		// A destination that is down is an outage, not packet loss: it would
		// hide how the others in a pool do.
		if t.Kind == KindService || t.Status == StatusDown {
			continue
		}
		previous := -1.0
		for _, p := range t.Recent {
			if p.T < from {
				previous = p.R
				continue
			}
			q.Checks++
			n, gone := p.packets()
			sent += n
			lost += gone
			if p.R < 0 {
				previous = p.R
				continue
			}
			answered++
			q.Ping += p.R
			if p.J != nil {
				jitter += *p.J
				pairs++
			} else if previous >= 0 && t.Kind != KindLink {
				jitter += math.Abs(p.R - previous)
				pairs++
			}
			previous = p.R
		}
	}
	if answered == 0 {
		return nil
	}
	q.Ping = round1(q.Ping / float64(answered))
	q.Loss = round1(100 * float64(lost) / float64(sent))
	if pairs > 0 {
		j := round1(jitter / float64(pairs))
		q.Jitter = &j
	}
	return &q
}

type Summary struct {
	Owners      int      `json:"owners"`
	Up          int      `json:"up"`
	Degraded    int      `json:"degraded"`
	Down        int      `json:"down"`
	Unknown     int      `json:"unknown"`
	OpenOutages int      `json:"open_outages"`
	Uptime24h   *float64 `json:"uptime_24h"`
	Uptime7d    *float64 `json:"uptime_7d"`
	Latency     *float64 `json:"latency_ms,omitempty"`
	// Jitter and Loss average the last hour of every monitored path.
	Jitter *float64 `json:"jitter_ms,omitempty"`
	Loss   *float64 `json:"loss,omitempty"`
}

type View struct {
	Settings Settings      `json:"settings"`
	Revision uint64        `json:"revision"`
	Time     time.Time     `json:"time"`
	Summary  Summary       `json:"summary"`
	Owners   []OwnerView   `json:"owners"`
	Outages  []Outage      `json:"outages"`
	Host     *HostSnapshot `json:"host,omitempty"`
	// Load lists what is under sustained load (processor, memory, disk).
	Signals Signals    `json:"signals"`
	Load    []HighLoad `json:"load"`
	// Line is how this server's own connection did over the last hour.
	Line *LineView `json:"line,omitempty"`
}

// sums adds buckets of keys in [from, to).
func (m *Monitor) sums(keys []string, from, to time.Time) (up, total int) {
	a, b := from.Unix(), to.Unix()
	for _, key := range keys {
		for _, x := range m.data.Buckets[key] {
			if x.Hour >= a && x.Hour < b {
				up += x.Up
				total += x.Checks
			}
		}
	}
	return
}

// loss is the percentage of lost pings of key in [from, to).
func (m *Monitor) loss(key string, from, to time.Time) *float64 {
	a, b := from.Unix(), to.Unix()
	failed, total := 0, 0
	for _, x := range m.data.Buckets[key] {
		if x.Hour >= a && x.Hour < b {
			sent, lost := x.packets()
			failed += lost
			total += sent
		}
	}
	return ratio(failed, total)
}

// ownerStatus combines destinations: all down is down, some down is degraded.
// Without its engine, or without the link to its far side, nothing passes, so
// either one down is down.
func ownerStatus(targets []TargetView) (string, time.Time) {
	counts := map[string]int{}
	var since time.Time
	stopped := false
	for _, t := range targets {
		counts[t.Status]++
		if t.Status == StatusDown && (t.Kind == KindService || t.Kind == KindLink) {
			stopped = true
		}
		if since.IsZero() || t.Since.After(since) {
			since = t.Since
		}
	}
	n := len(targets)
	switch {
	case n == 0 || counts[StatusUnknown] == n:
		return StatusUnknown, since
	case stopped || counts[StatusDown] == n:
		return StatusDown, since
	case counts[StatusDown] > 0 || counts[StatusDegraded] > 0:
		return StatusDegraded, since
	case counts[StatusUnknown] > 0:
		return StatusUnknown, since
	}
	return StatusUp, since
}

// View reports current status, uptime windows and recent outages. Day cells
// follow loc's calendar; hour cells are the last 24 clock hours.
func (m *Monitor) View(now time.Time, loc *time.Location) View {
	m.mu.Lock()
	defer m.mu.Unlock()
	if loc == nil {
		loc = time.UTC
	}
	v := View{Settings: m.data.Settings, Revision: m.data.Revision, Time: now, Owners: []OwnerView{}, Outages: []Outage{}, Host: m.host, Signals: m.signals.current, Load: m.load.list()}
	byOwner := map[string]*OwnerView{}
	keys := map[string][]string{}
	order := []string{}
	for key, st := range m.data.Targets {
		o := byOwner[st.Owner]
		if o == nil {
			o = &OwnerView{Owner: st.Owner, Name: st.Name, Engine: st.Engine, Targets: []TargetView{}}
			byOwner[st.Owner] = o
			order = append(order, st.Owner)
		}
		up, total := m.sums([]string{key}, now.Add(-24*time.Hour), now.Add(time.Hour))
		t := TargetView{TargetState: *st, Uptime24h: ratio(up, total)}
		if st.Recovery.Held && !st.Recovery.Since.IsZero() {
			t.ReturnAfter = st.Recovery.Since.Add(st.Recovery.delay(m.data.Settings))
		}
		if st.Kind != KindService {
			t.Loss24h = m.loss(key, now.Add(-24*time.Hour), now.Add(time.Hour))
		}
		t.Recent = append([]Point(nil), st.Recent...)
		o.Targets = append(o.Targets, t)
		keys[st.Owner] = append(keys[st.Owner], key)
	}
	sort.Strings(order)
	allKeys := []string{}
	latencies := []float64{}
	jitters, losses := []float64{}, []float64{}
	end := now.Add(time.Hour)
	for _, id := range order {
		o := byOwner[id]
		sort.Slice(o.Targets, func(i, j int) bool { return o.Targets[i].Key < o.Targets[j].Key })
		o.Status, o.Since = ownerStatus(o.Targets)
		k := keys[id]
		allKeys = append(allKeys, k...)
		o.Uptime24h = ratio(m.sums(k, now.Add(-24*time.Hour), end))
		o.Uptime7d = ratio(m.sums(k, now.Add(-7*24*time.Hour), end))
		o.Uptime30d = ratio(m.sums(k, now.Add(-30*24*time.Hour), end))
		sum, n := 0.0, 0
		for _, t := range o.Targets {
			if t.RTT != nil && t.Kind != KindService {
				sum += *t.RTT
				n++
			}
		}
		if n > 0 {
			avg := round1(sum / float64(n))
			o.Latency = &avg
			latencies = append(latencies, avg)
		}
		if o.Quality = quality(o.Targets, now.Add(-time.Hour).Unix()); o.Quality != nil {
			losses = append(losses, o.Quality.Loss)
			if o.Quality.Jitter != nil {
				jitters = append(jitters, *o.Quality.Jitter)
			}
		}
		hourStart := time.Unix(now.Unix()/3600*3600, 0)
		for i := 23; i >= 0; i-- {
			from := hourStart.Add(-time.Duration(i) * time.Hour)
			o.Hours = append(o.Hours, ratio(m.sums(k, from, from.Add(time.Hour))))
		}
		days := min(m.data.Settings.RetentionDays, 30)
		local := now.In(loc)
		today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
		for i := days - 1; i >= 0; i-- {
			from := today.AddDate(0, 0, -i)
			o.Days = append(o.Days, ratio(m.sums(k, from, from.AddDate(0, 0, 1))))
		}
		switch o.Status {
		case StatusUp:
			v.Summary.Up++
		case StatusDegraded:
			v.Summary.Degraded++
		case StatusDown:
			v.Summary.Down++
		default:
			v.Summary.Unknown++
		}
		v.Owners = append(v.Owners, *o)
	}
	v.Line = m.line.view(now, v.Owners)
	v.Summary.Owners = len(v.Owners)
	v.Summary.Uptime24h = ratio(m.sums(allKeys, now.Add(-24*time.Hour), end))
	v.Summary.Uptime7d = ratio(m.sums(allKeys, now.Add(-7*24*time.Hour), end))
	v.Summary.Latency, v.Summary.Jitter, v.Summary.Loss = average(latencies), average(jitters), average(losses)
	for i := len(m.data.Outages) - 1; i >= 0; i-- {
		o := m.data.Outages[i]
		if o.End == nil {
			v.Summary.OpenOutages++
		}
		if len(v.Outages) < 200 {
			v.Outages = append(v.Outages, o)
		}
	}
	return v
}

func average(values []float64) *float64 {
	if len(values) == 0 {
		return nil
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	avg := round1(sum / float64(len(values)))
	return &avg
}

// OwnerHealth is the slice of state maintenance conditions read.
type OwnerHealth struct {
	Known   bool
	Down    bool
	Latency float64
}

// Owner reports whether any probe of owner is down and its mean current RTT.
func (m *Monitor) Owner(owner string) OwnerHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := OwnerHealth{}
	sum, n := 0.0, 0
	for _, st := range m.data.Targets {
		if st.Owner != owner || st.Status == StatusUnknown {
			continue
		}
		h.Known = true
		if st.Status == StatusDown {
			h.Down = true
		}
		if st.RTT != nil && st.Kind != KindService {
			sum += *st.RTT
			n++
		}
	}
	if n > 0 {
		h.Latency = sum / float64(n)
	} else {
		h.Latency = math.NaN()
	}
	return h
}

// OwnerState is the current status of one owner, without history.
type OwnerState struct {
	Owner  string
	Name   string
	Engine string
	Status string
	Since  time.Time
	// Endpoint and Error describe the first failing target.
	Endpoint string
	Error    string
}

// OwnerStates is a cheap per-owner status map for transition checks.
func (m *Monitor) OwnerStates() map[string]OwnerState {
	m.mu.Lock()
	defer m.mu.Unlock()
	targets := map[string][]TargetView{}
	for _, st := range m.data.Targets {
		targets[st.Owner] = append(targets[st.Owner], TargetView{TargetState: *st})
	}
	out := make(map[string]OwnerState, len(targets))
	for owner, list := range targets {
		sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
		s := OwnerState{Owner: owner, Name: list[0].Name, Engine: list[0].Engine}
		s.Status, s.Since = ownerStatus(list)
		for _, t := range list {
			if t.Status == StatusDown {
				s.Endpoint, s.Error = t.Endpoint(), t.Error
				break
			}
		}
		out[owner] = s
	}
	return out
}
