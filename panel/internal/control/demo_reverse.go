package control

// Demo reverse tunnels: create, edit, the other server's values, copies before
// each change and restore, in memory with invented secrets.
import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

type demoReversePoints struct {
	points []ReversePoint
	saved  map[string]Reverse
	serial int
}

const demoReverseID = "gtm-backhaul-entrance-istanbul"

var demoReverseToken = strings.Repeat("demo", 8)

// demoReverse is the simulated tunnel every demo starts with.
var demoReverse = Reverse{Engine: "backhaul", Name: "istanbul", Role: "entrance", Host: "203.0.113.10", Control: 3080, Public: 8880, LocalIP: "127.0.0.1", LocalPort: 8880, Protocol: "tcp", Transport: "wssmux", Token: demoReverseToken}

// reverseOf is the tunnel a demo resource stands for.
func (d *Demo) reverseOf(id string) (Reverse, bool) {
	var v Reverse
	if json.Unmarshal([]byte(d.configs[id]), &v) == nil && v.Engine != "" {
		v.Token = demoReverseToken
		if v.Key != "" {
			v.Key = strings.Repeat("A", 43) + "="
		}
		return v, true
	}
	if id == demoReverseID && slices.ContainsFunc(demoResources(d.inventory).Resources, func(r Resource) bool { return r.ID == id }) {
		return demoReverse, true
	}
	return v, false
}

// demoReverseResource is the inventory row of v, as readReverseListener and
// readReverseLink fill it from real files.
func demoReverseResource(v Reverse) Resource {
	r := reverseResource(reverseInstance(v))
	r.Status, r.Boot, r.Control, r.Transport = "active", "enabled", v.Control, v.Transport
	unknown := unknownReverse(v)
	if v.Role == "entrance" {
		r.Bind, r.Port, r.Protocol = v.Host, v.Public, v.Protocol
		if v.Engine == "frp" {
			r.Protocol = "both"
		}
	} else {
		r.Remote = v.Host
		if !oneOf("public", unknown...) {
			r.Public, r.Protocol = v.Public, v.Protocol
		}
	}
	if !oneOf("target", unknown...) {
		r.Target = net.JoinHostPort(v.LocalIP, strconv.Itoa(v.LocalPort))
	}
	r.Revision = model.Revision("demo unit "+r.ID) + ":-"
	return r
}

// demoReverseConfig is v as the demo keeps and shows it, without its secrets.
func demoReverseConfig(v Reverse) string {
	v.Token = "[REDACTED]"
	if v.Key != "" {
		v.Key = "[REDACTED]"
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func (d *Demo) reverseAdd(v Reverse, name string, at int) error {
	r := demoReverseResource(v)
	for _, other := range d.inventory.Resources {
		if other.ID == r.ID {
			return errors.New("reverse instance already exists")
		}
		if v.Role == "entrance" && other.Role == "entrance" && (oneOf(strconv.Itoa(v.Control), strconv.Itoa(other.Control), strconv.Itoa(other.Port)) || oneOf(strconv.Itoa(v.Public), strconv.Itoa(other.Control), strconv.Itoa(other.Port))) {
			return fmt.Errorf("%s already uses one of these ports", other.Name)
		}
	}
	if name != "" {
		r.Name = name
	}
	if d.configs == nil {
		d.configs = map[string]string{}
	}
	d.configs[r.ID] = demoReverseConfig(v)
	if at < 0 || at > len(d.inventory.Resources) {
		at = len(d.inventory.Resources)
	}
	d.inventory.Resources = slices.Insert(d.inventory.Resources, at, r)
	return nil
}

func (d *Demo) reverseRevision(id string, v Reverse) string {
	return model.Revision(fmt.Sprintf("demo reverse %s %+v", id, v))
}

func (d *Demo) reverseDemo(r Request) (any, error) {
	if r.Action != "reverse-create" && r.Action != "reverse-history" && r.Action != "reverse-restore" {
		d.adopt(r.Service)
	}
	at := slices.IndexFunc(d.inventory.Resources, func(x Resource) bool { return x.ID == r.Service })
	saved, known := d.reverseOf(r.Service)
	if r.Service != "" && (at < 0 || !known) {
		return nil, errors.New("reverse tunnel not found")
	}
	switch r.Action {
	case "reverse-create":
		if _, e := r.Reverse.Input(); e != nil {
			return nil, e
		}
		if e := d.reverseAdd(r.Reverse, "", -1); e != nil {
			return nil, e
		}
		return "Demo operation completed. No server settings were changed.", nil
	case "reverse-delete":
		d.reverseSave(d.inventory.Resources[at], saved, "delete")
		delete(d.configs, r.Service)
		d.inventory.Resources = slices.Delete(d.inventory.Resources, at, at+1)
		return "Demo operation completed. No server settings were changed.", nil
	case "reverse-settings":
		return reverseSettings(r.Service, d.reverseRevision(r.Service, saved), saved), nil
	case "reverse-peer":
		peer := ReversePeer{Token: saved.Token}
		if saved.Engine == "rathole" && saved.Role == "entrance" && saved.Transport == "noise" {
			peer.Key = strings.Repeat("B", 42) + "A="
		}
		return peer, nil
	case "reverse-update":
		if r.ReverseRevision != d.reverseRevision(r.Service, saved) {
			return nil, errors.New("the tunnel changed meanwhile; open it again")
		}
		next, e := mergeReverse(saved, r.Reverse)
		if e != nil {
			return nil, e
		}
		if _, e = next.Input(); e != nil {
			return nil, e
		}
		old := d.inventory.Resources[at]
		d.inventory.Resources = slices.Delete(d.inventory.Resources, at, at+1)
		config := d.configs[r.Service]
		delete(d.configs, r.Service)
		name := old.Name
		if name == saved.Name {
			name = ""
		}
		if e = d.reverseAdd(next, name, at); e != nil {
			d.inventory.Resources = slices.Insert(d.inventory.Resources, at, old)
			d.configs[r.Service] = config
			return nil, e
		}
		d.inventory.Resources[at].Status, d.inventory.Resources[at].Boot = old.Status, old.Boot
		d.reverseSave(old, saved, "update")
		return fmt.Sprintf("Updated %s. Change the other server the same way.", reverseInstance(next)), nil
	case "reverse-history":
		view := ReverseHistory{Points: []ReversePoint{}}
		if d.reversePoints == nil {
			return view, nil
		}
		for _, p := range d.reversePoints.points {
			p.Current = "absent"
			if now, ok := d.reverseOf(p.Saved.ID); ok && slices.ContainsFunc(demoResources(d.inventory).Resources, func(x Resource) bool { return x.ID == p.Saved.ID }) {
				p.Current = "changed"
				if now == d.reversePoints.saved[p.Point] {
					p.Current = "same"
				}
			}
			view.Points = append(view.Points, p)
		}
		return view, nil
	case "reverse-restore":
		if d.reversePoints == nil || !reverseSnapshotName.MatchString(r.ReversePoint) {
			return nil, errors.New("restore point not found")
		}
		v, ok := d.reversePoints.saved[r.ReversePoint]
		if !ok {
			return nil, errors.New("restore point not found")
		}
		id, at, name := reverseInstance(v), -1, ""
		for _, p := range d.reversePoints.points {
			if p.Point == r.ReversePoint && p.Saved.Name != v.Name {
				name = p.Saved.Name
			}
		}
		d.adopt(id)
		if i := slices.IndexFunc(d.inventory.Resources, func(x Resource) bool { return x.ID == id }); i >= 0 {
			now, _ := d.reverseOf(id)
			d.reverseSave(d.inventory.Resources[i], now, "restore")
			d.inventory.Resources = slices.Delete(d.inventory.Resources, i, i+1)
			at = i
		}
		if e := d.reverseAdd(v, name, at); e != nil {
			return nil, e
		}
		return id + " restored.", nil
	}
	return nil, errors.New("unsupported operation")
}

// reverseSave records the demo tunnel r before action, newest first.
func (d *Demo) reverseSave(r Resource, v Reverse, action string) {
	if d.reversePoints == nil {
		d.reversePoints = &demoReversePoints{saved: map[string]Reverse{}}
	}
	h := d.reversePoints
	now := time.Now().UTC()
	h.serial++
	point := fmt.Sprintf("%s-%019d-%s-%s", now.Format("20060102T150405"), now.UnixNano()+int64(h.serial), r.ID, action)
	h.points = append([]ReversePoint{{Point: point, Time: now.Truncate(time.Second), Action: action, Saved: r}}, h.points...)
	h.saved[point] = v
	if len(h.points) > 60 {
		delete(h.saved, h.points[60].Point)
		h.points = h.points[:60]
	}
}
