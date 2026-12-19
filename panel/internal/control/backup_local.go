package control

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// BackupLocal is an address or interface the source server itself used.
// Anything bound to it fails on a server that does not have it, so the review
// says whether it exists here and proposes this server's equivalent.
type BackupLocal struct {
	Value   string `json:"value"`
	Here    bool   `json:"here"`
	Suggest string `json:"suggest,omitempty"`
}

// hostNetwork lists this server's addresses, uplink and interfaces; tests
// replace it.
var hostNetwork = func() ([]HostAddressView, string, []string) {
	views, uplink, _, names := hostAddressViews()
	return views, uplink, names
}

// ownAddresses finds the addresses a backup binds locally. Addresses inside a
// GRE tunnel travel with the tunnel and are not the server's own.
func ownAddresses(d recoveryDocument) []string {
	found := map[string]bool{}
	add := func(value string) {
		if a, e := netip.ParseAddr(value); e == nil && !a.IsUnspecified() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			found[value] = true
		}
	}
	inner := []netip.Prefix{}
	for _, r := range d.Resources {
		if g := r.GRE; g != nil {
			add(g.Bind)
			network := g.Inner
			if network == "" {
				network = fmt.Sprintf("10.0.%d.0", g.ID)
			}
			if a, e := netip.ParseAddr(network); e == nil {
				inner = append(inner, netip.PrefixFrom(a, 30))
			}
			if p, e := netip.ParsePrefix(fmt.Sprintf("fd00:%d::/64", g.ID)); e == nil {
				inner = append(inner, p)
			}
		} else if r.Reverse != nil && r.Reverse.Role == "entrance" {
			add(r.Reverse.Host)
		}
	}
	for _, c := range d.Connections {
		add(c.Bind)
		for _, ip := range c.SNATPool {
			add(ip)
		}
	}
	out := []string{}
	for value := range found {
		a, _ := netip.ParseAddr(value)
		if !slices.ContainsFunc(inner, func(p netip.Prefix) bool { return p.Contains(a) }) {
			out = append(out, value)
		}
	}
	slices.Sort(out)
	return out
}

// localAddressPlan marks which of the source's addresses exist here. It
// proposes a replacement only when there is one candidate to replace in that
// family: two old addresses on one new address would share their ports.
func localAddressPlan(own []BackupLocal, host []HostAddressView) []BackupLocal {
	out := make([]BackupLocal, 0, len(own))
	missing := map[bool]int{}
	for _, item := range own {
		value := item.Value
		a, e := netip.ParseAddr(value)
		if e != nil {
			continue
		}
		here := slices.ContainsFunc(host, func(h HostAddressView) bool {
			b, e := netip.ParseAddr(h.Address)
			return e == nil && a == b
		})
		if !here {
			missing[a.Is4()]++
		}
		out = append(out, BackupLocal{Value: value, Here: here})
	}
	for i := range out {
		a, _ := netip.ParseAddr(out[i].Value)
		if out[i].Here || missing[a.Is4()] != 1 {
			continue
		}
		best := ""
		for _, h := range host {
			b, e := netip.ParseAddr(h.Address)
			if e != nil || h.Container || b.Is4() != a.Is4() {
				continue
			}
			if b.IsPrivate() == a.IsPrivate() {
				best = h.Address
				break
			}
			if best == "" {
				best = h.Address
			}
		}
		out[i].Suggest = best
	}
	return out
}

// ownInterfaces lists the interfaces forwards listen on. Those of the tunnels
// in the backup are created again with them.
func ownInterfaces(d recoveryDocument) []BackupLocal {
	created := map[string]bool{}
	for _, r := range d.Resources {
		if g := r.GRE; g != nil {
			created[fmt.Sprintf("gre%d", g.ID)] = g.Role == "kharej"
			created[fmt.Sprintf("gre-out-%d", g.ID)] = g.Role == "iran"
		}
	}
	seen, out := map[string]bool{}, []BackupLocal{}
	for _, c := range d.Connections {
		if c.Interface != "" && c.Interface != "any" && !seen[c.Interface] {
			seen[c.Interface] = true
			out = append(out, BackupLocal{Value: c.Interface, Here: created[c.Interface]})
		}
	}
	slices.SortFunc(out, func(a, b BackupLocal) int { return strings.Compare(a.Value, b.Value) })
	return out
}

// localInterfacePlan proposes the uplink for an interface this server does
// not have (ens3 becomes eth0); a missing tunnel interface has no equivalent.
func localInterfacePlan(own []BackupLocal, names []string, uplink string) []BackupLocal {
	out := slices.Clone(own)
	for i := range out {
		out[i].Here = out[i].Here || slices.Contains(names, out[i].Value)
		if !out[i].Here && !strings.HasPrefix(out[i].Value, "gre") {
			out[i].Suggest = uplink
		}
	}
	return out
}
