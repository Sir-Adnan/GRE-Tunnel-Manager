package nodes

// The demo panel's own end of a paired task, through its simulated engine.
import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// demoLocal applies a task to the demo panel's own simulated engine.
func demoLocal(ctx context.Context, c control.Client, spec control.NodeSpec, undo bool) {
	do := func(r control.Request) { _, _ = c.Do(ctx, r) }
	gre := "gre-tun-" + strconv.Itoa(spec.GRE.ID)
	switch {
	case spec.Kind == "link":
		demoLocalChange(ctx, c, spec, undo)
	case control.PairedReverse(spec.Kind) && undo:
		do(control.Request{Action: "reverse-delete", Service: spec.Service()})
	case control.PairedReverse(spec.Kind):
		do(control.Request{Action: "reverse-create", Reverse: spec.Reverse})
		demoLocalName(ctx, c, spec.Service(), spec.Name)
	case spec.Kind == "gre" && undo:
		do(control.Request{Action: "gre-delete", Service: gre})
	case spec.Kind == "gre":
		do(control.Request{Action: "gre-create", GRE: spec.GRE})
		demoLocalName(ctx, c, gre, spec.Name)
	case spec.Kind == "gre-mtu":
		mtu := spec.MTU.New
		if undo {
			mtu = spec.MTU.Old
		}
		if r, ok := demoResource(ctx, c, "gre-tun-"+strconv.Itoa(spec.MTU.ID)); ok {
			do(control.Request{Action: "gre-update", GRE: control.GRE{ID: spec.MTU.ID, Remote: r.Remote, Bind: r.Bind, MTU: mtu}})
		}
	}
}

func demoResource(ctx context.Context, c control.Client, id string) (control.Resource, bool) {
	raw, e := c.Do(ctx, control.Request{Action: "inventory"})
	var inv control.Inventory
	if e != nil || json.Unmarshal(raw, &inv) != nil {
		return control.Resource{}, false
	}
	for _, r := range inv.Resources {
		if r.ID == id {
			return r, true
		}
	}
	return control.Resource{}, false
}

func demoLocalName(ctx context.Context, c control.Client, id, name string) {
	if r, ok := demoResource(ctx, c, id); ok && name != "" {
		_, _ = c.Do(ctx, control.Request{Action: "resource-rename", ResourceName: control.ResourceName{ID: id, Revision: r.Revision, Name: name}})
	}
}

// demoLocalChange changes the demo panel's end of an existing tunnel; undoing
// takes the copy the simulated engine made before the change.
func demoLocalChange(ctx context.Context, c control.Client, spec control.NodeSpec, undo bool) {
	do := func(r control.Request) { _, _ = c.Do(ctx, r) }
	service, action := spec.Link.Service, spec.Link.Action
	gre := spec.GRE.ID > 0 || len(service) > 4 && service[:4] == "gre-"
	switch {
	case action == "on" || action == "off":
		verb := "enable"
		if (action == "off") != undo {
			verb = "disable"
		}
		do(control.Request{Action: "service", Service: service, Verb: verb})
	case undo:
		kind := "reverse"
		if gre {
			kind = "gre"
		}
		raw, e := c.Do(ctx, control.Request{Action: kind + "-history"})
		var history struct {
			Points []struct {
				Point string `json:"point"`
			} `json:"points"`
		}
		if e == nil && json.Unmarshal(raw, &history) == nil && len(history.Points) > 0 {
			point := history.Points[0].Point
			do(control.Request{Action: kind + "-restore", GREPoint: point, ReversePoint: point})
		}
	case action == "delete" && gre:
		do(control.Request{Action: "gre-delete", Service: service})
	case action == "delete":
		do(control.Request{Action: "reverse-delete", Service: service})
	case spec.GRE.ID > 0:
		do(control.Request{Action: "gre-update", GRE: control.GRE{ID: spec.GRE.ID, Remote: spec.GRE.Remote, Bind: spec.GRE.Bind, MTU: spec.GRE.MTU}})
		demoLocalName(ctx, c, service, spec.Name)
	case spec.Reverse.Engine != "":
		raw, e := c.Do(ctx, control.Request{Action: "reverse-settings", Service: service})
		var saved control.ReverseSettings
		if e != nil || json.Unmarshal(raw, &saved) != nil {
			return
		}
		do(control.Request{Action: "reverse-update", Service: service, ReverseRevision: saved.Revision, Reverse: spec.Reverse})
		r := spec.Reverse
		demoLocalName(ctx, c, "gtm-"+r.Engine+"-"+r.Role+"-"+r.Name, spec.Name)
	default:
		demoLocalName(ctx, c, service, spec.Name)
	}
}
