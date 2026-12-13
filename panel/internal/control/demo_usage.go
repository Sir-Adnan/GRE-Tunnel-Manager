package control

import (
	"math"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

const (
	demoUsageDays = 60
	demoCycleDays = 18
	// demoRemoved was deleted some days ago; its usage is still kept.
	demoRemoved     = "F000009"
	demoRemovedDays = 9
)

// demoTraffic is two months of invented usage with busy evenings, quiet
// nights and one sudden jump, and a ledger whose totals match it, so every
// view of the Traffic page agrees with the others.
func demoTraffic(inventory Inventory, now time.Time) (MetricsView, usageLog) {
	v := MetricsView{Settings: MetricsSettings{Enabled: true, Interval: 60, IDs: []string{}, RetentionHours: defaultRetention, Price: 0.02, Currency: "USD"}, Counters: map[string]Traffic{}, Since: now.AddDate(0, 0, -demoUsageDays), Policies: map[string]TrafficPolicy{}, History: map[string][]TrafficPoint{}, Cycles: map[string][]TrafficCycle{}}
	l := usageLog{Series: map[string]*usageSeries{}}
	ids := []string{}
	for _, c := range inventory.Connections {
		if c.Enabled {
			ids = append(ids, c.ID)
		}
	}
	for _, r := range inventory.Resources {
		if r.Engine == "gre" || (r.Role == "entrance" && r.Port > 0) {
			ids = append(ids, r.ID)
		}
	}
	ids = append(ids, demoRemoved)
	cycle := now.AddDate(0, 0, -demoCycleDays)
	for n, id := range ids {
		r := demoLive(v.Settings, Inventory{Connections: []model.Connection{{ID: id, Enabled: true}}}, time.Unix(0, 0)).Rates[id]
		series := &usageSeries{Since: v.Since}
		c := Traffic{Source: "nftables", CycleStart: cycle, Updated: now}
		if strings.HasPrefix(id, "G") {
			c.Source = "interface"
		}
		end := now
		if id == demoRemoved {
			end = now.AddDate(0, 0, -demoRemovedDays)
			c.Updated = end
		}
		points := []TrafficPoint{}
		// rate is bytes per second at one moment: the day's curve, a slightly
		// busier weekend, slow growth, and the jump two hours ago.
		rate := func(at time.Time) (float64, float64) {
			if at.After(end) {
				return 0, 0
			}
			hour := float64(at.Hour()) + float64(at.Minute())/60 + 3.5
			curve := 0.5 + 0.42*math.Sin((hour-13)/24*2*math.Pi) + 0.08*math.Sin(float64(at.Unix())/5400+float64(n))
			if d := at.Weekday(); d == time.Thursday || d == time.Friday {
				curve *= 1.18
			}
			curve *= 0.8 + 0.2*(1-now.Sub(at).Hours()/24/demoUsageDays)
			if n == 1 && now.Sub(at) > time.Hour && now.Sub(at) < 3*time.Hour {
				curve *= 9
			}
			return r.Received * curve, r.Sent * curve
		}
		add := func(b *usageBuckets, from time.Time, step time.Duration) {
			for i := usageIndex(from, step); i <= usageIndex(now, step); i++ {
				start := time.Unix(i*int64(step/time.Second), 0).UTC()
				seconds := min(step, now.Sub(start)).Seconds()
				down, up := rate(start)
				b.add(i, uint64(down*seconds), uint64(up*seconds))
			}
		}
		add(&series.Half, v.Since, usageCoarse)
		add(&series.Fine, now.Add(-usageFineKept), usageFine)
		for _, b := range series.Half {
			at := time.Unix(b.Index*1800, 0).UTC().Add(usageCoarse)
			c.Received += b.Received
			c.Sent += b.Sent
			if at.Before(cycle) {
				c.BaselineReceived, c.BaselineSent = c.Received, c.Sent
				continue
			}
			if at.After(end) {
				if at.Sub(end) >= usageCoarse {
					continue
				}
				at = end
			}
			points = append(points, TrafficPoint{Time: at, Received: c.Received - c.BaselineReceived, Sent: c.Sent - c.BaselineSent, CycleStart: cycle})
		}
		series.Seen = usageSeen{c.Received, c.Sent, now}
		l.Series[id], v.Counters[id] = series, c
		v.History[id] = points[max(0, len(points)-maxTrafficPoints):]
		v.Cycles[id] = []TrafficCycle{{Start: v.Since, End: cycle, Received: c.BaselineReceived, Sent: c.BaselineSent}}
	}
	quota := func(i int, label string, share float64) {
		if i < len(ids) {
			c := v.Counters[ids[i]]
			p := TrafficPolicy{Label: label, Direction: "total"}
			if share > 0 {
				p.Limit = uint64(float64(cycleUsed(c, p))/share) >> 30 << 30
			}
			v.Policies[ids[i]] = p
		}
	}
	quota(0, "Customer A", 0.72)
	quota(1, "Customer B", 0.91)
	quota(2, "Customer A", 0)
	m := Metrics{view: v}
	m.rememberNames(inventory)
	m.view.Known[demoRemoved] = TrafficName{Name: "Old Helsinki relay", Engine: "haproxy", Port: "2096"}
	return m.view, l
}
