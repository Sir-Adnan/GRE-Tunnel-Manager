package nodes

// The demo Controller: a real Hub in a temporary directory with simulated
// exit servers. Their Agents answer paired tasks in memory, and the local end
// goes through the demo panel's simulated engine; nothing touches the host.
import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/version"
)

type demoExit struct {
	id        string
	inventory control.Inventory
	pending   *control.NodeResult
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
	// changes, even on a development build numbered below that release.
	release := version.Number
	if !atLeast(release, control.MTUVersion) {
		release = control.MTUVersion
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
		x := &demoExit{id: id, inventory: control.Inventory{Version: version.Number, Demo: true, Host: control.Host{Hostname: name, OS: "Debian 12", Addresses: []string{address}, Uptime: "240h0m"}, Resources: []control.Resource{}, Connections: nil}}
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
		for _, x := range exits {
			raw, _ := json.Marshal(x.inventory)
			o := h.cache[x.id]
			o.seen, o.inventory, o.revision = h.now(), raw, digest(raw)
			seen := o.seen
			o.observed = &seen
			h.cache[x.id] = o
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
	if control.PairedReverse(spec.Kind) {
		id := spec.Service()
		kept := []control.Resource{}
		for _, r := range x.inventory.Resources {
			if r.ID != id {
				kept = append(kept, r)
			}
		}
		if !undo {
			r := spec.Reverse
			kept = append(kept, control.Resource{ID: id, Engine: r.Engine, Name: r.Name, Role: r.Role, Status: "active", Configured: true, Bind: r.Host, Port: r.Control, Protocol: r.Protocol})
		}
		x.inventory.Resources = kept
		return
	}
	switch spec.Kind {
	case "gre":
		g := spec.GRE
		id := "gre-tun-" + strconv.Itoa(g.ID)
		kept := []control.Resource{}
		for _, r := range x.inventory.Resources {
			if r.ID != id {
				kept = append(kept, r)
			}
		}
		if !undo {
			kept = append(kept, control.Resource{ID: id, Engine: "gre", Name: "GRE " + strconv.Itoa(g.ID), Role: g.Role, Status: "active", Interface: "gre" + strconv.Itoa(g.ID), Configured: true, Bind: g.Bind, Remote: g.Remote, MTU: g.MTU, Peer: "10.0." + strconv.Itoa(g.ID) + ".2"})
		}
		x.inventory.Resources = kept
	case "gre-mtu":
		for i, r := range x.inventory.Resources {
			if r.ID == "gre-tun-"+strconv.Itoa(spec.MTU.ID) {
				x.inventory.Resources[i].MTU = spec.MTU.New
				if undo {
					x.inventory.Resources[i].MTU = spec.MTU.Old
				}
			}
		}
	}
}

// demoLocal applies a task to the demo panel's own simulated engine.
func demoLocal(ctx context.Context, c control.Client, spec control.NodeSpec, undo bool) {
	if control.PairedReverse(spec.Kind) {
		if undo {
			_, _ = c.Do(ctx, control.Request{Action: "reverse-delete", Service: spec.Service()})
			return
		}
		_, _ = c.Do(ctx, control.Request{Action: "reverse-create", Reverse: spec.Reverse})
		return
	}
	switch spec.Kind {
	case "gre":
		if undo {
			_, _ = c.Do(ctx, control.Request{Action: "gre-delete", Service: "gre-tun-" + strconv.Itoa(spec.GRE.ID)})
			return
		}
		_, _ = c.Do(ctx, control.Request{Action: "gre-create", GRE: spec.GRE})
	case "gre-mtu":
		raw, e := c.Do(ctx, control.Request{Action: "inventory"})
		var inv control.Inventory
		if e != nil || json.Unmarshal(raw, &inv) != nil {
			return
		}
		for _, r := range inv.Resources {
			if r.ID == "gre-tun-"+strconv.Itoa(spec.MTU.ID) {
				mtu := spec.MTU.New
				if undo {
					mtu = spec.MTU.Old
				}
				_, _ = c.Do(ctx, control.Request{Action: "gre-update", GRE: control.GRE{ID: spec.MTU.ID, Remote: r.Remote, Bind: r.Bind, MTU: mtu}})
			}
		}
	}
}
