package control

// The usage log: how many bytes each tracked resource moved, per half hour
// (and per five minutes for the last hours). It feeds the Traffic page's
// charts, comparisons and forecasts. It is derived from the ledger's lifetime
// totals, so resets of a cycle do not change it, and it lives in its own file
// next to the ledger, written about twice an hour. The last total it has seen
// is stored with it: after a restart the difference is spread over the time
// in between, so nothing is lost or counted twice.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/config"
)

const (
	usageFine   = 5 * time.Minute
	usageCoarse = 30 * time.Minute
	// Fine buckets cover the "last hour" view and the hour before it.
	usageFineKept  = 3 * time.Hour
	usageSaveEvery = 30 * time.Minute
	usageFileLimit = 32 * 1024 * 1024
	// DefaultRetention is what the one-click switches choose: a month.
	defaultRetention = 720
)

// usageBucket is one span of time, numbered from the epoch in its own step.
type usageBucket struct {
	Index    int64
	Received uint64
	Sent     uint64
}

// usageBuckets is stored as "index:received:sent index:received:sent ...",
// which keeps a month of history small and still readable.
type usageBuckets []usageBucket

func (b usageBuckets) MarshalText() ([]byte, error) {
	var s strings.Builder
	for i, v := range b {
		if i > 0 {
			s.WriteByte(' ')
		}
		fmt.Fprintf(&s, "%d:%d:%d", v.Index, v.Received, v.Sent)
	}
	return []byte(s.String()), nil
}

func (b *usageBuckets) UnmarshalText(text []byte) error {
	*b = nil
	for _, word := range strings.Fields(string(text)) {
		part := strings.Split(word, ":")
		if len(part) != 3 {
			return errors.New("invalid usage bucket")
		}
		index, e1 := strconv.ParseInt(part[0], 10, 64)
		received, e2 := strconv.ParseUint(part[1], 10, 64)
		sent, e3 := strconv.ParseUint(part[2], 10, 64)
		if e := errors.Join(e1, e2, e3); e != nil {
			return errors.New("invalid usage bucket")
		}
		if n := len(*b); n > 0 && (*b)[n-1].Index >= index {
			return errors.New("usage buckets out of order")
		}
		*b = append(*b, usageBucket{index, received, sent})
	}
	return nil
}

// add puts bytes into a bucket; buckets only ever grow at the end.
func (b *usageBuckets) add(index int64, received, sent uint64) {
	n := len(*b)
	if n > 0 && (*b)[n-1].Index >= index {
		for i := n - 1; i >= 0; i-- {
			if (*b)[i].Index == index {
				(*b)[i].Received = addTraffic((*b)[i].Received, received)
				(*b)[i].Sent = addTraffic((*b)[i].Sent, sent)
				return
			}
			if (*b)[i].Index < index {
				*b = slices.Insert(*b, i+1, usageBucket{index, received, sent})
				return
			}
		}
		*b = slices.Insert(*b, 0, usageBucket{index, received, sent})
		return
	}
	*b = append(*b, usageBucket{index, received, sent})
}

func (b usageBuckets) from(index int64) usageBuckets {
	i, _ := slices.BinarySearchFunc(b, index, func(v usageBucket, t int64) int { return int(v.Index - t) })
	return b[i:]
}

// usageSeen is the lifetime total at the last sample that was recorded.
type usageSeen struct {
	Received uint64    `json:"received"`
	Sent     uint64    `json:"sent"`
	Time     time.Time `json:"time"`
}

type usageSeries struct {
	Seen usageSeen `json:"seen"`
	// Since is when this resource's record began.
	Since time.Time    `json:"since"`
	Fine  usageBuckets `json:"fine"`
	Half  usageBuckets `json:"half"`
}

type usageLog struct {
	Series map[string]*usageSeries `json:"series"`
	saved  time.Time
}

func usageIndex(t time.Time, step time.Duration) int64 { return t.Unix() / int64(step/time.Second) }

// spread shares bytes between the buckets a span touches, by time. The last
// bucket takes the remainder, so the parts always add up to the whole.
func (b *usageBuckets) spread(from, to time.Time, step time.Duration, received, sent uint64) {
	first, last := usageIndex(from, step), usageIndex(to, step)
	span := to.Sub(from).Seconds()
	if last <= first || span <= 0 {
		b.add(last, received, sent)
		return
	}
	seconds := int64(step / time.Second)
	leftReceived, leftSent := received, sent
	for i := first; i < last; i++ {
		start := max(i*seconds, from.Unix())
		share := float64((i+1)*seconds-start) / span
		r, s := min(uint64(float64(received)*share), leftReceived), min(uint64(float64(sent)*share), leftSent)
		leftReceived -= r
		leftSent -= s
		if r+s > 0 {
			b.add(i, r, s)
		}
	}
	b.add(last, leftReceived, leftSent)
}

// record adds what a resource moved since the last recorded sample.
func (l *usageLog) record(id string, received, sent uint64, at time.Time) {
	if at.IsZero() {
		return
	}
	s := l.Series[id]
	if s == nil {
		if l.Series == nil {
			l.Series = map[string]*usageSeries{}
		}
		l.Series[id] = &usageSeries{Seen: usageSeen{received, sent, at}, Since: at}
		return
	}
	// A smaller total means the ledger was replaced: start from it again.
	if received < s.Seen.Received || sent < s.Seen.Sent || s.Seen.Time.IsZero() {
		s.Seen = usageSeen{received, sent, at}
		return
	}
	if !at.After(s.Seen.Time) {
		return
	}
	r, t := received-s.Seen.Received, sent-s.Seen.Sent
	if r+t > 0 {
		s.Half.spread(s.Seen.Time, at, usageCoarse, r, t)
		s.Fine.spread(s.Seen.Time, at, usageFine, r, t)
	}
	s.Seen = usageSeen{received, sent, at}
}

// trim drops what no view can show: twice the retention, so a period can be
// compared with the one before it.
func (l *usageLog) trim(now time.Time, retentionHours int) {
	coarse := usageIndex(now.Add(-2*time.Duration(retentionHours)*time.Hour), usageCoarse)
	fine := usageIndex(now.Add(-usageFineKept), usageFine)
	for id, s := range l.Series {
		s.Half = slices.Clone(s.Half.from(coarse))
		s.Fine = slices.Clone(s.Fine.from(fine))
		if len(s.Half) == 0 && now.Sub(s.Seen.Time) > 2*time.Duration(retentionHours)*time.Hour {
			delete(l.Series, id)
		}
	}
}

func (m *Metrics) usagePath() string { return filepath.Join(filepath.Dir(m.Path), "usage.json") }

// loadUsage reads the log. A missing log starts from the samples the ledger
// already keeps; a damaged one starts empty, because it only feeds charts.
func (m *Metrics) loadUsage() {
	m.usage = usageLog{Series: map[string]*usageSeries{}}
	if m.view.Settings.RetentionHours == 0 {
		return
	}
	if info, e := os.Lstat(m.usagePath()); e == nil && info.Mode().IsRegular() {
		if f, e := os.Open(m.usagePath()); e == nil {
			data, e := io.ReadAll(io.LimitReader(f, usageFileLimit))
			_ = f.Close()
			var stored usageLog
			if e == nil && json.Unmarshal(data, &stored) == nil && len(stored.Series) <= maxTrafficResources {
				for id, s := range stored.Series {
					if trafficID(id) && s != nil {
						m.usage.Series[id] = s
					}
				}
				m.usage.saved = time.Now().UTC()
				return
			}
		}
	}
	m.usage = usageFromHistory(m.view)
}

// usageFromHistory turns the ledger's cumulative samples into the first
// buckets, so an upgraded panel does not open on an empty chart.
func usageFromHistory(v MetricsView) usageLog {
	l := usageLog{Series: map[string]*usageSeries{}}
	for id, points := range v.History {
		c, ok := v.Counters[id]
		if !ok {
			continue
		}
		for _, p := range points {
			l.record(id, addTraffic(c.BaselineReceived, p.Received), addTraffic(c.BaselineSent, p.Sent), p.Time)
		}
	}
	return l
}

// recordUsage follows the ledger's totals and reports whether a resource is
// new: its starting point is worth writing at once. The caller holds the lock.
func (m *Metrics) recordUsage(now time.Time) (added bool) {
	if m.view.Settings.RetentionHours == 0 {
		m.usage = usageLog{Series: map[string]*usageSeries{}}
		return false
	}
	for id, c := range m.view.Counters {
		added = added || m.usage.Series[id] == nil
		m.usage.record(id, c.Received, c.Sent, c.Updated)
	}
	for id := range m.usage.Series {
		if _, ok := m.view.Counters[id]; !ok {
			delete(m.usage.Series, id)
		}
	}
	m.usage.trim(now, m.view.Settings.RetentionHours)
	return added
}

// saveUsage writes the log about twice an hour, or at once when asked. Its
// failure never fails accounting: the ledger holds the totals.
func (m *Metrics) saveUsage(now time.Time, force bool) {
	if m.Path == "" || (!force && now.Sub(m.usage.saved) < usageSaveEvery) {
		return
	}
	m.usage.saved = now
	if m.view.Settings.RetentionHours == 0 {
		if info, e := os.Lstat(m.usagePath()); e == nil && info.Mode().IsRegular() {
			_ = os.Remove(m.usagePath())
		}
		return
	}
	if len(m.usage.Series) == 0 && !force {
		return
	}
	_ = config.Save(m.usagePath(), m.usage, 0600)
}

// UsageInput selects a chart period. Zone is the viewer's offset from UTC in
// minutes, so days start at their midnight.
type UsageInput struct {
	Range string `json:"range,omitempty"`
	Zone  int    `json:"zone,omitempty"`
}

// UsageSpike is an hour far above what a resource usually moves.
type UsageSpike struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Bytes uint64    `json:"bytes"`
	Usual uint64    `json:"usual"`
}

// UsageView is one chart period: for each resource, [received, sent] per
// bucket in Times, and its total over the period before.
type UsageView struct {
	Range    string                 `json:"range"`
	Step     int64                  `json:"step"`
	Times    []int64                `json:"times"`
	End      int64                  `json:"end"`
	Series   map[string][][2]uint64 `json:"series"`
	Previous map[string][2]uint64   `json:"previous"`
	// Comparable is false while the record is younger than both periods.
	Comparable bool         `json:"comparable"`
	Since      *time.Time   `json:"since,omitempty"`
	Retention  int          `json:"retention_hours"`
	Spikes     []UsageSpike `json:"spikes"`
}

type usageRange struct {
	step    time.Duration
	buckets int
	source  time.Duration
}

var usageRanges = map[string]usageRange{
	"hour":  {usageFine, 12, usageFine},
	"day":   {time.Hour, 24, usageCoarse},
	"week":  {6 * time.Hour, 28, usageCoarse},
	"month": {24 * time.Hour, 30, usageCoarse},
}

// Usage answers one chart request from memory.
func (m *Metrics) Usage(in UsageInput) (UsageView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usage.view(in, m.view.Settings.RetentionHours, time.Now().UTC())
}

func (l usageLog) view(in UsageInput, retention int, now time.Time) (UsageView, error) {
	r, ok := usageRanges[in.Range]
	if !ok || in.Zone < -14*60 || in.Zone > 14*60 {
		return UsageView{}, errors.New("invalid usage range")
	}
	step, zone := int64(r.step/time.Second), int64(in.Zone)*60
	// Buckets start at the viewer's round hours and midnights.
	start := (now.Unix()+zone)/step*step - zone - int64(r.buckets-1)*step
	before := start - int64(r.buckets)*step
	v := UsageView{Range: in.Range, Step: step, End: now.Unix(), Times: make([]int64, r.buckets), Series: map[string][][2]uint64{}, Previous: map[string][2]uint64{}, Retention: retention, Spikes: []UsageSpike{}}
	for i := range v.Times {
		v.Times[i] = start + int64(i)*step
	}
	source := int64(r.source / time.Second)
	for id, s := range l.Series {
		if v.Since == nil || s.Since.Before(*v.Since) {
			since := s.Since
			v.Since = &since
		}
		buckets := s.Half
		if r.source == usageFine {
			buckets = s.Fine
		}
		row, seen, previous := make([][2]uint64, r.buckets), false, [2]uint64{}
		for _, b := range buckets.from(before / source) {
			at := b.Index * source
			switch {
			case at < before:
			case at < start:
				// Compare like with like: the same part of the period before.
				if at-before <= now.Unix()-start {
					previous[0] = addTraffic(previous[0], b.Received)
					previous[1] = addTraffic(previous[1], b.Sent)
				}
			default:
				if i := (at - start) / step; i < int64(r.buckets) {
					row[i][0] = addTraffic(row[i][0], b.Received)
					row[i][1] = addTraffic(row[i][1], b.Sent)
					seen = true
				}
			}
		}
		if seen {
			v.Series[id] = row
		}
		if previous[0]+previous[1] > 0 {
			v.Previous[id] = previous
		}
		if spike := s.spike(now); spike != nil {
			spike.ID = id
			v.Spikes = append(v.Spikes, *spike)
		}
	}
	// A day of slack: the first bucket of a period is rarely the first sample.
	v.Comparable = v.Since != nil && v.Since.Unix() <= before+step
	slices.SortFunc(v.Spikes, func(a, b UsageSpike) int {
		if c := b.Time.Compare(a.Time); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return v, nil
}

const (
	spikeLookback = 7 * 24
	spikeHistory  = 24
	spikeFactor   = 3
	spikeFloor    = uint64(1) << 30
)

// spike compares the last two full hours with the resource's usual busy hour
// (the median of its active hours in the past week). It needs a day of
// record, and a gigabyte, before it calls anything unusual.
func (s usageSeries) spike(now time.Time) *UsageSpike {
	hour := now.Unix() / 3600
	totals := map[int64]uint64{}
	for _, b := range s.Half.from((hour - spikeLookback) * 2) {
		totals[b.Index/2] = addTraffic(totals[b.Index/2], addTraffic(b.Received, b.Sent))
	}
	recent := [2]int64{hour - 1, hour - 2}
	usual := []uint64{}
	for h, bytes := range totals {
		if h < hour-2 && bytes > 0 {
			usual = append(usual, bytes)
		}
	}
	if len(usual) < spikeHistory {
		return nil
	}
	slices.Sort(usual)
	median := usual[len(usual)/2]
	for _, h := range recent {
		if bytes := totals[h]; bytes >= spikeFloor && bytes/spikeFactor >= median {
			return &UsageSpike{Time: time.Unix(h*3600, 0).UTC(), Bytes: bytes, Usual: median}
		}
	}
	return nil
}

// QuotaForecast is when a quota fills up at the recent pace.
type QuotaForecast struct {
	// PerDay is the counted direction's average over the last days.
	PerDay uint64    `json:"per_day"`
	FullAt time.Time `json:"full_at"`
}

const (
	forecastDays  = 7
	forecastLeast = 6 * time.Hour
	forecastLimit = 365 * 24 * time.Hour
)

// forecast projects one quota from up to a week of record. Quiet nights and
// busy evenings even out only over whole days, so it uses full days when it
// has them and says nothing before the first six hours.
func (l usageLog) forecast(id string, c Traffic, p TrafficPolicy, now time.Time) (QuotaForecast, bool) {
	s := l.Series[id]
	if s == nil || p.Limit == 0 || quotaReached(c, p) {
		return QuotaForecast{}, false
	}
	span := now.Sub(s.Since)
	if span < forecastLeast {
		return QuotaForecast{}, false
	}
	if days := span.Truncate(24 * time.Hour); days > 0 {
		span = min(days, forecastDays*24*time.Hour)
	}
	var used uint64
	for _, b := range s.Half.from(usageIndex(now.Add(-span), usageCoarse)) {
		used = addTraffic(used, counted(p.Direction, b.Received, b.Sent))
	}
	pace := float64(used) / span.Seconds()
	if pace <= 0 {
		return QuotaForecast{}, false
	}
	left := float64(p.Limit-cycleUsed(c, p)) / pace
	if left > forecastLimit.Seconds() {
		return QuotaForecast{}, false
	}
	return QuotaForecast{PerDay: uint64(pace * 86400), FullAt: now.Add(time.Duration(left) * time.Second).Truncate(time.Minute)}, true
}

func (l usageLog) forecasts(v MetricsView, now time.Time) map[string]QuotaForecast {
	out := map[string]QuotaForecast{}
	for id, p := range v.Policies {
		if f, ok := l.forecast(id, v.Counters[id], p, now); ok {
			out[id] = f
		}
	}
	return out
}

func (l usageLog) clone() usageLog {
	out := usageLog{Series: maps.Clone(l.Series), saved: l.saved}
	for id, s := range out.Series {
		next := *s
		next.Fine, next.Half = slices.Clone(s.Fine), slices.Clone(s.Half)
		out.Series[id] = &next
	}
	return out
}
