package control

import (
	"slices"
	"strconv"
)

// DemoEnd is the inventory row of the tunnel end spec creates on a simulated
// server.
func DemoEnd(spec NodeSpec) Resource {
	r := Resource{}
	if spec.Kind == "gre" {
		g := spec.GRE
		id := strconv.Itoa(g.ID)
		r = Resource{ID: greOwner(g.ID), Engine: "gre", Name: "GRE " + id, Role: g.Role, Status: "active", Boot: "enabled", Configured: true, Interface: "gre" + id, Bind: g.Bind, Remote: g.Remote, MTU: g.MTU, Inner: "10.0." + id + ".0", Peer: "10.0." + id + ".2"}
		if g.Role == "iran" {
			r.Interface, r.Peer = "gre-out-"+id, "10.0."+id+".1"
		}
	} else {
		r = demoReverseResource(spec.Reverse)
	}
	if spec.Name != "" {
		r.Name = spec.Name
	}
	return r
}

// DemoChange applies a paired change to a simulated server's tunnels.
func DemoChange(list []Resource, spec NodeSpec) []Resource {
	next := slices.Clone(list)
	at := slices.IndexFunc(next, func(r Resource) bool { return r.ID == spec.Link.Service })
	if at < 0 {
		return next
	}
	switch spec.Link.Action {
	case "delete":
		return slices.Delete(next, at, at+1)
	case "on":
		next[at].Status, next[at].Boot = "active", "enabled"
	case "off":
		next[at].Status, next[at].Boot = "inactive", "disabled"
	case "update":
		old := next[at]
		if spec.GRE != (GRE{}) || spec.Reverse != (Reverse{}) {
			made := spec
			made.Kind = "gre"
			if spec.GRE == (GRE{}) {
				made.Kind = spec.Reverse.Engine
			}
			next[at] = DemoEnd(made)
			next[at].Status, next[at].Boot = old.Status, old.Boot
			if spec.GRE != (GRE{}) {
				next[at].Inner, next[at].Peer, next[at].FOUPort, next[at].ReturnRoute = old.Inner, old.Peer, old.FOUPort, old.ReturnRoute
			}
		}
		if spec.Name != "" {
			next[at].Name = spec.Name
		}
	}
	return next
}

// DemoReversePeer is the far end of the reverse tunnel every demo starts with.
func DemoReversePeer() Reverse {
	v := demoReverse
	v.Role = "destination"
	return v
}
