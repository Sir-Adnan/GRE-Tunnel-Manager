package control

// Demo GRE tunnels: create, edit, bulk create and restore points, in memory.
import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// demoGREPoints holds demo restore points, newest first, and the tunnel each
// one saved.
type demoGREPoints struct {
	points []GREPoint
	saved  map[string]GRE
	serial int
}

func (d *Demo) greDemo(r Request) (any, error) {
	if d.grePoints == nil {
		d.grePoints = &demoGREPoints{saved: map[string]GRE{}}
	}
	switch r.Action {
	case "gre-create":
		if e := r.GRE.validate(); e != nil {
			return nil, e
		}
		if e := d.greAdd(r.GRE); e != nil {
			return nil, e
		}
		return fmt.Sprintf("GRE %d configured. Allow protocol 47 on both servers.", r.GRE.ID), nil
	case "gre-create-many":
		if _, e := greBatch(r.GREs); e != nil {
			return nil, e
		}
		results := []GREResult{}
		for _, g := range r.GREs {
			state := "done"
			if d.greAdd(g) != nil {
				state = "failed"
			}
			results = append(results, GREResult{ID: greOwner(g.ID), State: state})
		}
		for _, x := range results {
			if x.State == "failed" {
				return nil, greBatchError(results)
			}
		}
		return results, nil
	case "gre-update":
		g := r.GRE
		if e := g.endpoints(); e != nil {
			return nil, e
		}
		d.adopt(greOwner(g.ID))
		i := d.greIndex(g.ID)
		if i < 0 {
			return nil, errors.New("GRE tunnel not found")
		}
		res := &d.inventory.Resources[i]
		before := d.greOf(*res)
		if before.Remote == g.Remote && before.Bind == g.Bind && before.MTU == g.MTU {
			return fmt.Sprintf("GRE %d already has these settings.", g.ID), nil
		}
		if strings.Contains(before.Remote, ":") != strings.Contains(g.Remote, ":") {
			return nil, errors.New("a tunnel keeps its address family (IPv4 or IPv6)")
		}
		d.greSave(*res, "update")
		res.Remote, res.Bind, res.MTU = g.Remote, g.Bind, g.MTU
		d.addressState().gre[res.ID] = [2]string{g.Bind, g.Remote}
		res.Revision = model.Revision(fmt.Sprintf("demo unit %s %s %s %d", res.ID, g.Remote, g.Bind, g.MTU)) + ":-"
		return fmt.Sprintf("GRE %d updated. Change the other server the same way.", g.ID), nil
	case "gre-options":
		o := r.GREOptions
		if e := o.validate(); e != nil {
			return nil, e
		}
		d.adopt(greOwner(o.ID))
		i := d.greIndex(o.ID)
		if i < 0 {
			return nil, errors.New("GRE tunnel not found")
		}
		res := &d.inventory.Resources[i]
		if o.FOUPort != 0 {
			if strings.Contains(res.Remote, ":") {
				return nil, errors.New("GRE over UDP needs IPv4 endpoints")
			}
			if res.MTU > FOUMaxMTU {
				return nil, fmt.Errorf("GRE over UDP needs an MTU of %d or less; lower the MTU first", FOUMaxMTU)
			}
			for _, other := range d.inventory.Resources {
				if other.ID != res.ID && other.FOUPort == o.FOUPort {
					return nil, fmt.Errorf("%s already uses UDP port %d", other.ID, o.FOUPort)
				}
			}
		}
		if res.ReturnRoute == o.ReturnRoute && res.FOUPort == o.FOUPort {
			return fmt.Sprintf("GRE %d already has these options.", o.ID), nil
		}
		d.greSave(*res, "update")
		res.ReturnRoute, res.FOUPort = o.ReturnRoute, o.FOUPort
		res.Revision = model.Revision(fmt.Sprintf("demo unit %s %t %d", res.ID, o.ReturnRoute, o.FOUPort)) + ":-"
		return fmt.Sprintf("GRE %d updated.", o.ID), nil
	case "gre-history":
		view := GREHistory{Points: []GREPoint{}}
		for _, p := range d.grePoints.points {
			p.Current = "absent"
			if i := d.greIndex(p.ID); i >= 0 {
				p.Current = "changed"
				if d.greOf(d.inventory.Resources[i]) == d.grePoints.saved[p.Point] {
					p.Current = "same"
				}
			}
			view.Points = append(view.Points, p)
		}
		return view, nil
	case "gre-restore":
		g, ok := d.grePoints.saved[r.GREPoint]
		if !ok || !greSnapshotName.MatchString(r.GREPoint) {
			return nil, errors.New("restore point not found")
		}
		name := ""
		for _, p := range d.grePoints.points {
			if p.Point == r.GREPoint {
				name = p.Name
			}
		}
		if i := d.greIndex(g.ID); i >= 0 {
			if d.greOf(d.inventory.Resources[i]) == g {
				return fmt.Sprintf("GRE %d already matches this restore point.", g.ID), nil
			}
			d.greSave(d.inventory.Resources[i], "restore")
			d.inventory.Resources = slices.Delete(d.inventory.Resources, i, i+1)
		}
		if e := d.greAdd(g); e != nil {
			return nil, e
		}
		if name != "" {
			d.inventory.Resources[len(d.inventory.Resources)-1].Name = name
		}
		return fmt.Sprintf("GRE %d restored.", g.ID), nil
	}
	return nil, errors.New("unsupported operation")
}

func (d *Demo) greIndex(id int) int {
	return slices.IndexFunc(d.inventory.Resources, func(r Resource) bool { return r.ID == greOwner(id) })
}

// greOf is the tunnel a demo resource stands for.
func (d *Demo) greOf(r Resource) GRE {
	g := GRE{Role: r.Role, Remote: r.Remote, Bind: r.Bind, MTU: r.MTU}
	fmt.Sscanf(r.ID, "gre-tun-%d", &g.ID)
	if r.Inner != fmt.Sprintf("10.0.%d.0", g.ID) {
		g.Inner = r.Inner
	}
	return g
}

func (d *Demo) greAdd(g GRE) error {
	inner := g.Inner
	if inner == "" {
		inner = fmt.Sprintf("10.0.%d.0", g.ID)
	}
	for _, r := range d.inventory.Resources {
		if r.ID == greOwner(g.ID) {
			return errors.New("GRE ID already exists")
		}
		if r.Engine == "gre" && r.Inner == inner {
			return fmt.Errorf("%s already uses the inner network %s/30", r.Name, inner)
		}
	}
	base := netip.MustParseAddr(inner).As4()
	own, peer := base, base
	own[3], peer[3] = base[3]+1, base[3]+2
	iface := fmt.Sprintf("gre%d", g.ID)
	if g.Role == "iran" {
		own, peer = peer, own
		iface = fmt.Sprintf("gre-out-%d", g.ID)
	}
	_ = own
	res := Resource{ID: greOwner(g.ID), Engine: "gre", Name: fmt.Sprintf("GRE %d", g.ID), Role: g.Role, Status: "active", Boot: "enabled", Configured: true, Interface: iface, Peer: netip.AddrFrom4(peer).String(), Bind: g.Bind, Remote: g.Remote, MTU: g.MTU, Inner: inner}
	res.Revision = model.Revision("demo unit "+res.ID) + ":-"
	d.inventory.Resources = append(d.inventory.Resources, res)
	if d.configs == nil {
		d.configs = map[string]string{}
	}
	b, _ := json.MarshalIndent(g, "", "  ")
	d.configs[res.ID] = string(b)
	d.addressState().gre[res.ID] = [2]string{g.Bind, g.Remote}
	return nil
}

// adopt keeps the simulated resource id (demoResources) as a real demo record,
// so it can be renamed and edited like one the visitor made.
func (d *Demo) adopt(id string) {
	same := func(r Resource) bool { return r.ID == id }
	if slices.ContainsFunc(d.inventory.Resources, same) {
		return
	}
	shown := d.withTunnelEnds().Resources
	if i := slices.IndexFunc(shown, same); i >= 0 {
		d.inventory.Resources = append(d.inventory.Resources, shown[i])
	}
}

// greSave records the demo tunnel r before action, newest first.
func (d *Demo) greSave(r Resource, action string) {
	if d.grePoints == nil {
		d.grePoints = &demoGREPoints{saved: map[string]GRE{}}
	}
	g := d.greOf(r)
	now := time.Now().UTC()
	d.grePoints.serial++
	name := fmt.Sprintf("%s-%019d-gre-tun-%d-%s.service", now.Format("20060102T150405"), now.UnixNano()+int64(d.grePoints.serial), g.ID, action)
	inner := r.Inner
	p := GREPoint{Point: name, Time: now.Truncate(time.Second), ID: g.ID, Action: action, Role: g.Role, Remote: g.Remote, Bind: g.Bind, MTU: g.MTU, Inner: inner}
	if r.Name != fmt.Sprintf("GRE %d", g.ID) {
		p.Name = r.Name
	}
	d.grePoints.points = append([]GREPoint{p}, d.grePoints.points...)
	d.grePoints.saved[name] = g
	if len(d.grePoints.points) > 60 {
		delete(d.grePoints.saved, d.grePoints.points[60].Point)
		d.grePoints.points = d.grePoints.points[:60]
	}
}
