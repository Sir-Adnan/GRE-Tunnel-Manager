package nodes

// The demo Controller: a real Hub in a temporary directory with simulated
// exit servers. Their Agents answer paired tasks in memory, and the local end
// goes through the demo panel's simulated engine; nothing touches the host.
import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/version"
)

type demoExit struct {
	id        string
	inventory control.Inventory
	pending   *control.NodeResult
	// before holds the tunnels as they were, to undo the last task.
	before []control.Resource
}

// Demo opens a demo Hub with four exit servers and runs their simulated
// Agents and the local worker until ctx ends.
func Demo(ctx context.Context, local control.Client) (*Hub, error) {
	dir, e := os.MkdirTemp("", "gtm-demo-nodes-")
	if e != nil {
		return nil, e
	}
	if e = Init(dir, "https://203.0.113.10:9443", "127.0.0.1:9443"); e != nil {
		return nil, e
	}
	h, e := Open(dir)
	if e != nil {
		return nil, e
	}
	exits := []*demoExit{}
	// Demo Agents run every task this release knows, including paired MTU
	// changes, and the lab, even on a development build numbered below it.
	release := version.Number
	if !atLeast(release, LabVersion) {
		release = LabVersion
	}
	next := h.state
	for i, name := range []string{"fra-exit", "ams-exit", "ist-exit", "lon-readonly"} {
		id := randomID()
		address := "198.51.100." + strconv.Itoa(21+i)
		next.Nodes = append(next.Nodes, Node{ID: id, Name: name, Revision: randomID(), Serials: []string{strconv.Itoa(1000 + i)}, Created: h.now()})
		capabilities := []string{"inventory.read", control.NodeOperationCapability}
		if i == 3 {
			capabilities = capabilities[:1]
		}
		x := &demoExit{id: id, inventory: control.Inventory{Version: version.Number, Demo: true, Host: control.Host{Hostname: name, OS: "Debian 12", Addresses: []string{address}, Uptime: "240h0m"}, Resources: []control.Resource{}, Connections: []model.Connection{}}}
		if i == 0 {
			// The far ends of the two tunnels the demo panel starts with.
			x.inventory.Host.Addresses = append(x.inventory.Host.Addresses, "198.51.100.70")
			x.inventory.Resources = append(x.inventory.Resources, control.DemoEnd(control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: 7, Role: "kharej", Bind: "198.51.100.70", Remote: "203.0.113.5", MTU: 1430}}))
		} else if i == 2 {
			x.install("backhaul")
			x.inventory.Resources = append(x.inventory.Resources, control.DemoEnd(control.NodeSpec{Kind: "backhaul", Reverse: control.DemoReversePeer()}))
		}
		h.cache[id] = observation{report: Report{Protocol: Protocol, Version: release, Capabilities: capabilities}}
		exits = append(exits, x)
	}
	if e = writeJSON(h.path, next, false); e != nil {
		return nil, e
	}
	h.state = next
	go func() {
		<-ctx.Done()
		h.Close()
		os.RemoveAll(dir)
	}()
	h.labSimulate = labSimulated
	go h.runDemo(ctx, exits, local)
	return h, nil
}

func (h *Hub) runDemo(ctx context.Context, exits []*demoExit, local control.Client) {
	tick := time.NewTicker(700 * time.Millisecond)
	defer tick.Stop()
	var pendingLocal *control.NodeResult
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		for i, x := range exits {
			raw, _ := json.Marshal(x.inventory)
			o := h.cache[x.id]
			o.seen, o.inventory, o.revision = h.now(), raw, digest(raw)
			seen := o.seen
			o.observed = &seen
			h.cache[x.id] = o
			h.probes[x.id] = x.probes(h.now(), i)
			if !hasOperations(o.report.Capabilities) {
				continue
			}
			w, e := h.work(x.id, x.pending)
			x.pending = nil
			if e == nil && w.Task != nil {
				x.pending = demoAnswer(*w.Task, x.inventory.Host.Addresses[0], func(spec control.NodeSpec, undo bool) { x.apply(spec, undo) })
			}
		}
		w, e := h.work("local", pendingLocal)
		pendingLocal = nil
		h.mu.Unlock()
		if e == nil && w.Task != nil {
			pendingLocal = demoAnswer(*w.Task, "", func(spec control.NodeSpec, undo bool) { demoLocal(ctx, local, spec, undo) })
		}
	}
}

// demoAnswer plays an Agent's broker for one task stage.
func demoAnswer(t control.NodeTask, _ string, effect func(control.NodeSpec, bool)) *control.NodeResult {
	r := &control.NodeResult{ID: t.ID, Stage: t.Stage}
	switch t.Stage {
	case "prepare":
		r.State, r.Revision = "prepared", digest([]byte(t.ID+"prepare"))
	case "apply":
		effect(t.Spec, false)
		deadline := time.Now().Add(5 * time.Minute)
		r.State, r.Deadline = "applied", &deadline
	case "confirm":
		r.State = "committed"
	case "rollback":
		effect(t.Spec, true)
		r.State = "rolled_back"
	}
	return r
}

func (x *demoExit) apply(spec control.NodeSpec, undo bool) {
	if undo {
		if x.before != nil {
			x.inventory.Resources, x.before = x.before, nil
		}
		return
	}
	x.before = slices.Clone(x.inventory.Resources)
	x.install(spec.Reverse.Engine)
	switch {
	case spec.Kind == "link":
		x.inventory.Resources = control.DemoChange(x.before, spec)
	case spec.Kind == "gre" || control.PairedReverse(spec.Kind):
		x.inventory.Resources = append(slices.Clone(x.before), control.DemoEnd(spec))
	case spec.Kind == "gre-mtu":
		for i, r := range x.inventory.Resources {
			if r.ID == spec.Service()[:strings.IndexByte(spec.Service(), ' ')] {
				x.inventory.Resources[i].MTU = spec.MTU.New
			}
		}
	}
}

// install adds an engine to the simulated server, as a paired apply does.
func (x *demoExit) install(engine string) {
	has := slices.ContainsFunc(x.inventory.Components, func(c control.Component) bool { return c.ID == engine })
	if engine != "" && !has {
		x.inventory.Components = append(x.inventory.Components, control.Component{ID: engine, Installed: true})
	}
}

// probes is the far-side report a real Agent would send once a minute.
func (x *demoExit) probes(at time.Time, i int) probeObservation {
	number := func(v float64) *float64 { return &v }
	const gib = 1 << 30
	count, limit := uint64(31000+i*60000), uint64(262144)
	r := control.ProbeReport{Time: at, Host: control.ProbeHost{ConntrackCount: &count, ConntrackMax: &limit, CPU: number(float64(6 + 11*i)), MemoryTotal: 2 * gib, MemoryAvailable: uint64(gib + gib/4 - i*gib/8)}, Tunnels: []control.ProbeTunnel{}}
	for _, t := range x.inventory.Resources {
		if t.Engine != "gre" {
			continue
		}
		p := control.ProbeTunnel{ID: t.ID, Remote: t.Remote, Local: t.Bind, Address: strings.TrimSuffix(t.Inner, "0") + "1", Peer: t.Peer, Up: t.Status == "active", OK: t.Status == "active"}
		if p.OK {
			p.RTT, p.Jitter = number(38.4+float64(9*i)), number(1.2)
		}
		r.Tunnels = append(r.Tunnels, p)
	}
	return probeObservation{report: r, seen: at}
}
