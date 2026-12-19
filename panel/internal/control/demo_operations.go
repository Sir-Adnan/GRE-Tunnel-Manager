package control

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"math"
	"strconv"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/maintenance"
)

// Demo health and maintenance are simulated: probe results are generated,
// plans "run" without touching the system, and every record says so.
const demoMessage = "Demo: simulated, nothing was changed."

type demoOps struct {
	ops  *Operations
	last time.Time
}

func demoSeed(key string) float64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return float64(h.Sum32()%1000) / 1000
}

// demoResults returns deterministic, slightly varying RTTs and one outage
// window, so the uptime bars and reports have something to show.
func demoResults(targets []health.Target, at time.Time) map[string]health.Result {
	out := map[string]health.Result{}
	hoursAgo := time.Since(at).Hours()
	for _, t := range targets {
		seed := demoSeed(t.Key)
		if t.Kind == health.KindService {
			out[t.Key] = health.Result{OK: true}
			continue
		}
		if t.Owner == "F000002" && hoursAgo > 49 && hoursAgo < 49.5 {
			out[t.Key] = health.Result{Error: "timeout"}
			continue
		}
		// One pool destination has been down for the last 45 minutes, so
		// failover shows it excluded.
		if t.Owner == "F000004" && t.Address == "198.51.100.62" && hoursAgo < 0.75 {
			out[t.Key] = health.Result{Error: "refused"}
			continue
		}
		if t.Kind == health.KindLink {
			jitter := math.Round((1.2+3*seed)*10) / 10
			out[t.Key] = health.Result{OK: true, RTT: math.Round((58+9*math.Sin(float64(at.Unix())/4200))*10) / 10, Jitter: &jitter, Peer: demoReversePeer}
			continue
		}
		base := 35 + 60*seed
		wave := 6 * math.Sin(float64(at.Unix())/5400+seed*6)
		evening := 0.0
		if h := at.In(time.UTC).Hour(); h >= 16 && h <= 19 {
			evening = 25 * seed
		}
		r := health.Result{OK: true, RTT: math.Round((base+wave+evening)*10) / 10}
		if t.Kind == health.KindICMP {
			// Pings come in bursts: jitter, and a lost packet now and then in
			// the evening.
			jitter := math.Round((0.8+4*seed+evening/6)*10) / 10
			r.Jitter, r.Sent = &jitter, health.BurstPings
			if evening > 0 && at.Unix()/600%7 == 0 {
				r.Lost = 1
			}
		}
		if t.Engine == "haproxy" && t.Method == "" {
			// HAProxy destinations report the relay's own check.
			sessions := 40 + int(120*seed)
			r.Via, r.Sessions, r.RTT = "haproxy", &sessions, math.Round(r.RTT*0.9*10)/10
		}
		out[t.Key] = r
	}
	return out
}

func demoHost(at time.Time) *health.HostSnapshot {
	count, maximum, buckets, timeout := uint64(23517), uint64(262144), uint64(65536), uint64(3600)
	percent := math.Round(1000*float64(count)/float64(maximum)) / 10
	cpu, steal, softirq, iowait, memory, disk := 14.2, 0.8, 3.1, 0.2, 41.6, 37.5
	core, peak, drop, squeeze := 2, 11.7, uint64(0), uint64(3)
	return &health.HostSnapshot{Network: &health.NetworkPressure{Core: &core, Peak: &peak, Dropped: &drop, Squeezed: &squeeze}, Time: at, ConntrackCount: &count, ConntrackMax: &maximum, ConntrackPercent: &percent, Hashsize: &buckets, EstablishedTimeout: &timeout, CPU: &cpu, Steal: &steal, SoftIRQ: &softirq, IOWait: &iowait, Memory: &memory, Disk: &disk, ConntrackCLI: true, ConntrackDeltasReady: true, Hints: []string{}}
}

// demoLine is a calm line: the gateway answers every ping.
func demoLine(at time.Time) health.LineSample {
	wave := math.Sin(float64(at.Unix()) / 700)
	ping, received, sent := math.Round((0.6+0.1*wave)*10)/10, 2.1e8+6e7*wave, 2.2e8+6e7*wave
	return health.LineSample{Time: at, Gateway: "203.0.113.1", Sent: 10, RTT: &ping, Received: &received, Transmitted: &sent, Queues: 4, CPUs: 4}
}

func newDemoOps(inventory Inventory) *demoOps {
	h, s := health.New(), maintenance.New()
	o := newOperations(h, s)
	o.uptime = func() (time.Duration, bool) { return 72 * time.Hour, true }
	o.lookPath = func(string) (string, error) { return "/usr/sbin/conntrack", nil }
	now := time.Now().UTC()
	settings := health.Defaults()
	settings.Enabled = true
	settings.Failover = []string{"F000004"}
	_ = h.Configure(now, settings, 0)
	_ = s.Configure(maintenance.Settings{Enabled: true, Timezone: "Asia/Tehran"}, 0)
	inventory = demoResources(inventory)
	targets := monitoredTargets(inventory, settings)
	for at := now.Add(-8 * 24 * time.Hour); at.Before(now); at = at.Add(10 * time.Minute) {
		h.Record(at, targets, demoResults(targets, at), demoHost(at))
	}
	for at := now.Add(-time.Hour); at.Before(now.Add(-9 * time.Minute)); at = at.Add(time.Minute) {
		h.RecordLine(demoLine(at))
	}
	for at := now.Add(-9 * time.Minute); !at.After(now); at = at.Add(30 * time.Second) {
		h.RecordLine(demoLine(at))
		h.Record(at, targets, demoResults(targets, at), demoHost(at))
	}
	plans := []maintenance.Plan{
		{Name: "Nightly flow reset", Enabled: true, Action: maintenance.ActionRestart, Scope: []string{"F000002"}, Trigger: maintenance.Trigger{Kind: maintenance.TriggerDaily, Times: []string{"04:30"}}, Guards: maintenance.Guards{QuietMbps: 20, QuietWait: 60, QuietTimeout: "skip", Cooldown: 360, MaxPerDay: 1, Stagger: 5}},
		{Name: "Heal GRE and services", Enabled: true, Action: maintenance.ActionRestart, Trigger: maintenance.Trigger{Kind: maintenance.TriggerHealth, Condition: maintenance.ConditionDown, Minutes: 3}, Guards: maintenance.Guards{Cooldown: 30, MaxPerDay: 6, Stagger: 5}},
		{Name: "Weekly reboot", Enabled: false, Action: maintenance.ActionReboot, Trigger: maintenance.Trigger{Kind: maintenance.TriggerWeekly, Days: []int{5}, Times: []string{"04:30"}}, Guards: maintenance.Guards{Cooldown: 1440, MaxPerDay: 1, MinUptime: 30, Notice: 5}},
	}
	for i, p := range plans {
		stored, e := s.Save(now.Add(-7*24*time.Hour), p, uint64(i+1))
		if e != nil {
			continue
		}
		at := now.Add(-time.Duration(48-24*i) * time.Hour)
		owners := []maintenance.Owner{{ID: "F000002", Name: "WireGuard Stockholm", Engine: "nftables"}}
		if i == 1 {
			owners = []maintenance.Owner{{ID: "gre-tun-7", Name: "GRE 7", Engine: "gre"}}
		}
		if i < 2 {
			_ = s.Finish(maintenance.Run{Plan: stored, Owners: owners, Reason: []string{"schedule", "health"}[i]}, []maintenance.Entry{{Owner: owners[0].ID, OwnerName: owners[0].Name, Engine: owners[0].Engine, Started: at, Ended: at.Add(2 * time.Second), Result: maintenance.ResultOK, Message: demoMessage}})
		}
	}
	o.demoFailover(now, inventory)
	return &demoOps{ops: o, last: now}
}

// demoFailover runs the real exclusion logic with a simulated kernel step.
func (o *Operations) demoFailover(now time.Time, inventory Inventory) {
	settings, states := o.Health.RoutingStates()
	want := desiredExclusions(settings, inventory, states)
	o.failover.reconcile(context.Background(), now, "", want, connectionsOf(inventory), func(_ context.Context, id, list string) (string, error) {
		if list == "-" {
			return "Demo: all destinations of " + id + " receive new flows again; nothing was changed.", nil
		}
		return "Demo: destination " + list + " of " + id + " receives no new flows until it recovers; nothing was changed.", nil
	})
}

// demoFlows reports plausible per-destination connection counts.
func demoFlows(inventory Inventory, id string) (FlowCounts, error) {
	for _, c := range inventory.Connections {
		if c.ID != id {
			continue
		}
		if c.Engine != "nftables" {
			return FlowCounts{}, errors.New("flow counts are available for enabled nftables forwards")
		}
		out := newFlowCounts(id, c.Targets)
		out.Revision = c.Revision
		tick := uint64(time.Now().Unix() % 86400)
		for i := range c.Targets {
			n := uint64(4200 + 900*demoSeed(c.ID+strconv.Itoa(i)))
			if c.ID == "F000004" && i == 1 {
				n = 380
			}
			if c.Targets[i].Maintenance != "" {
				n = 0
			}
			if c.Targets[i].Maintenance != "off" {
				factor := uint64(i + 1)
				outBytes, backBytes := (n+20)*148380+(tick*7+tick%5)*factor*182201, (n+15)*833221+(tick*10+tick%7)*factor*612372
				out.Traffic[i].Out = &outBytes
				out.Traffic[i].Back = &backBytes
			}
			out.Destinations[i] = n
			out.Total += n
		}
		return out, nil
	}
	return FlowCounts{}, errors.New("connection not found")
}

// demoReversePeer is the far end of the demo's reverse tunnel (ist-exit).
const demoReversePeer = "198.51.100.23"

// demoResources adds a simulated GRE link and reverse tunnel, so health and
// the network map have every kind of path.
func demoResources(inventory Inventory) Inventory {
	gre, reverse := false, false
	for _, r := range inventory.Resources {
		gre = gre || r.Engine == "gre"
		reverse = reverse || reverseID.MatchString(r.ID)
	}
	next := inventory
	next.Resources = append([]Resource{}, inventory.Resources...)
	if !reverse {
		istanbul := demoReverseResource(demoReverse)
		istanbul.Name = "Istanbul panel"
		next.Resources = append(next.Resources, istanbul)
	}
	if gre {
		return next
	}
	next.Resources = append(next.Resources, Resource{ID: "gre-tun-7", Engine: "gre", Name: "GRE 7", Role: "iran", Status: "active", Interface: "gre-out-7", Configured: true, Peer: "10.0.7.1"})
	return next
}

type demoEnv struct {
	o         *Operations
	inventory Inventory
}

func (e demoEnv) Owners() []maintenance.Owner { return maintenanceOwners(e.inventory) }
func (e demoEnv) Uptime() time.Duration       { return 72 * time.Hour }
func (e demoEnv) Throughput() (float64, bool) { return 12, true }
func (e demoEnv) HealthEnabled() bool         { return e.o.Health.Settings().Enabled }
func (e demoEnv) Health(owner string) (bool, bool, float64) {
	h := e.o.Health.Owner(owner)
	return h.Known, h.Down, h.Latency
}

// operations serves the health and maintenance actions inside the demo.
func (d *Demo) operations(r Request) (json.RawMessage, error) {
	inventory := demoResources(d.inventory)
	if d.ops == nil {
		d.ops = newDemoOps(inventory)
	}
	o := d.ops.ops
	now := time.Now().UTC()
	if s := o.Health.Settings(); s.Enabled && now.Sub(d.ops.last) >= time.Duration(s.Interval)*time.Second {
		targets := monitoredTargets(inventory, s)
		o.Health.RecordLine(demoLine(now))
		o.Health.Record(now, targets, demoResults(targets, now), demoHost(now))
		d.ops.last = now
	}
	switch r.Action {
	case "health-events":
		return json.Marshal(eventReport{Time: now, Available: true, Drops: 21, Early: 3, Failed: 6})
	case "health-snat":
		for _, c := range inventory.Connections {
			if c.ID != r.Health.Owner || !c.Enabled || c.SNAT != "masquerade" || !oneOf(c.Engine, "nftables", "iptables") {
				continue
			}
			v := portReport{Status: "ok", Time: now, Reference: highPorts, Groups: len(c.Targets), Peaks: []portGroup{}}
			for i, target := range c.Targets {
				if i >= 12 {
					break
				}
				proto := c.Protocol
				if proto == "both" {
					proto = "tcp"
				}
				v.Peaks = append(v.Peaks, portGroup{proto, target.Endpoint(), "203.0.113.10", 55810 / (i + 1)})
			}
			return json.Marshal(v)
		}
		return nil, errors.New("connection not found")
	case "health-flows":
		return marshal(demoFlows(d.inventory, r.Health.Owner))
	case "health-mtu":
		if r.Health.Owner != "gre-tun-7" {
			return nil, errors.New("GRE link not found")
		}
		return json.Marshal(health.MTUResult{Address: "10.0.7.1", Interface: 1476, Path: 1436, Probes: 11, Failed: []int{1476, 1456, 1446, 1441, 1438, 1437}, Duration: 2380})
	}
	o.demoFailover(now, inventory)
	result, e := o.execute(now, r, nil)
	if e != nil {
		return nil, e
	}
	// Due and queued runs complete at once, simulated.
	for _, run := range o.Maintenance.Evaluate(now, demoEnv{o: o, inventory: inventory}) {
		entries := []maintenance.Entry{}
		if run.Plan.Action == maintenance.ActionReboot {
			entries = append(entries, maintenance.Entry{Started: now, Ended: now, Result: maintenance.ResultOK, Message: "Demo: a reboot was simulated; the server did not restart."})
		}
		for _, owner := range run.Owners {
			result := maintenance.ResultOK
			message := demoMessage
			if run.Plan.DryRun {
				result, message = maintenance.ResultDryRun, describe(run.Plan.Action, owner)
			}
			entries = append(entries, maintenance.Entry{Owner: owner.ID, OwnerName: owner.Name, Engine: owner.Engine, Started: now, Ended: now, Result: result, Message: message})
		}
		_ = o.Maintenance.Finish(run, entries)
		if r.Action == "maintenance-run" {
			result = o.maintenanceView(now)
		}
	}
	if v, ok := result.(HealthView); ok && v.Settings.Enabled && v.Settings.SNATWatch != "" {
		id := v.Settings.SNATWatch
		v.Ports = &portObservation{Owner: id, Time: d.ops.last, Status: "unavailable"}
		for _, c := range inventory.Connections {
			if c.ID == id && c.Enabled && c.SNAT != "preserve" && oneOf(c.Engine, "nftables", "iptables") && len(c.Targets) > 0 {
				proto := c.Protocol
				if proto == "both" {
					proto = "tcp"
				}
				v.Ports.Status = "ok"
				v.Ports.High = true
				v.Ports.Peak = &portGroup{proto, c.Targets[0].Endpoint(), "203.0.113.10", 55810}
			}
		}
		result = v
	}
	return json.Marshal(result)
}

func marshal[T any](value T, e error) (json.RawMessage, error) {
	if e != nil {
		return nil, e
	}
	return json.Marshal(value)
}
