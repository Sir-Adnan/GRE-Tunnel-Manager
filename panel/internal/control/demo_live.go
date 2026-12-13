package control

import (
	"hash/fnv"
	"math"
	"time"
)

// demoLive invents smooth, repeatable per-connection rates for the demo: each
// connection gets its own base rate and a slow wave, so the Traffic page and
// connection cards move the way they do on a busy server.
func demoLive(s MetricsSettings, inventory Inventory, now time.Time) TrafficLive {
	v := TrafficLive{Time: now, Window: 2, Enabled: s.Enabled, Rates: map[string]LiveRate{}}
	if !s.Enabled {
		v.Window = 0
		return v
	}
	rate := func(id string) LiveRate {
		h := fnv.New32a()
		_, _ = h.Write([]byte(id))
		seed := float64(h.Sum32()%1000) / 1000
		base := 40e3 + seed*seed*6e6
		t := float64(now.UnixMilli()) / 1000
		wave := 0.65 + 0.35*math.Sin(t/7+seed*6) + 0.12*math.Sin(t/1.7+seed*11)
		down := math.Max(0, base*wave)
		return LiveRate{Received: down, Sent: down * (0.08 + seed*0.2)}
	}
	for _, c := range inventory.Connections {
		if c.Enabled && wanted(s.IDs, c.ID) {
			v.Rates[c.ID] = rate(c.ID)
		}
	}
	for _, r := range inventory.Resources {
		if r.Status != "inactive" && (r.Engine == "gre" || (r.Role == "entrance" && r.Port > 0)) && wanted(s.IDs, r.ID) {
			v.Rates[r.ID] = rate(r.ID)
		}
	}
	return v
}
