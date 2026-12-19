package control

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// A missing family leaves the system policy untouched. Allow exceptions only
// bypass this filter. They cannot override a sysctl or another firewall.
type EchoPolicy struct {
	Mode        string   `json:"mode"`
	Rate        int      `json:"rate,omitempty"`
	Interface   string   `json:"interface,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Sources     []string `json:"sources,omitempty"`
}

func (p EchoPolicy) line(f string) (string, error) {
	bad := errors.New("invalid ping policy, scope or source family")
	if f != "4" && f != "6" {
		return "", bad
	}
	iface, dst, src := "-", "-", "-"
	if p.Interface != "" {
		if !firewallIface.MatchString(p.Interface) || p.Interface == "lo" || p.Interface == "any" {
			return "", bad
		}
		iface = p.Interface
	}
	if p.Destination != "" {
		a, e := netip.ParseAddr(p.Destination)
		if e != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.Is4() != (f == "4") {
			return "", bad
		}
		dst = a.String()
	}
	if (p.Mode != "limit" && p.Rate != 0) || (p.Mode != "allow" && len(p.Sources) != 0) {
		return "", bad
	}
	switch p.Mode {
	case "limit":
		if p.Rate < 1 || p.Rate > 1000 {
			return "", bad
		}
	case "block":
	case "allow":
		if len(p.Sources) < 1 || len(p.Sources) > firewallSourcesMax {
			return "", bad
		}
		items, e := firewallSources(p.Sources, firewallSourcesMax)
		if e != nil {
			return "", e
		}
		for _, s := range items {
			if strings.Contains(s, ":") != (f == "6") {
				return "", bad
			}
		}
		src = strings.Join(items, ",")
	default:
		return "", bad
	}
	return fmt.Sprintf("echo\t%s\t%s\t%d\t%s\t%s\t%s", f, p.Mode, p.Rate, iface, dst, src), nil
}

func readEcho(s *FirewallSettings, f []string) {
	rate, e := strconv.Atoi(f[3])
	if e != nil {
		return
	}
	p := EchoPolicy{Mode: f[2], Rate: rate}
	if f[4] != "-" {
		p.Interface = f[4]
	}
	if f[5] != "-" {
		p.Destination = f[5]
	}
	if f[6] != "-" {
		p.Sources = strings.Split(f[6], ",")
	}
	if _, e := p.line(f[1]); e != nil {
		return
	}
	if s.Echo == nil {
		s.Echo = map[string]EchoPolicy{}
	}
	s.Echo[f[1]] = p
}
