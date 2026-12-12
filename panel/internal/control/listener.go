package control

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var proxyAddress = regexp.MustCompile(`(?m)^proxyBindAddr = "([0-9a-fA-F:.]+)"$`)
var publicPort = regexp.MustCompile(`(?m)^allowPorts = \[\{ single = ([0-9]+) \}\]$`)
var reverseBind = regexp.MustCompile(`(?m)^bind_addr = "([0-9a-fA-F:.\[\]]+)"$`)
var plainTransport = regexp.MustCompile(`(?m)^\[(server|client)\.transport\]\ntype = "tcp"$`)

// A Backhaul entrance lists its one public listener and target in "ports".
var backhaulPorts = regexp.MustCompile(`(?m)^ports = \["(\[[0-9a-fA-F:]+\]:[0-9]+|[0-9.]+:[0-9]+)=([0-9.]+):([0-9]+)"\]$`)

func readReverseListener(directory string, r *Resource) {
	if r.Role != "entrance" {
		return
	}
	data, e := os.ReadFile(filepath.Join(directory, reverseConfigName(r.ID)))
	if e != nil {
		return
	}
	text := string(data)
	if r.Engine == "frp" {
		a, p := proxyAddress.FindStringSubmatch(text), publicPort.FindStringSubmatch(text)
		if a == nil || p == nil {
			return
		}
		ip, e := netip.ParseAddr(a[1])
		if e != nil {
			return
		}
		port, e := strconv.Atoi(p[1])
		if e != nil || port < 1 || port > 65535 {
			return
		}
		r.Bind = ip.String()
		r.Port = port
		r.Protocol = "both"
	} else if r.Engine == "rathole" {
		matches := reverseBind.FindAllStringSubmatch(text, -1)
		if len(matches) < 2 {
			return
		}
		ap, e := netip.ParseAddrPort(matches[1][1])
		if e != nil {
			return
		}
		r.Bind = ap.Addr().String()
		r.Port = int(ap.Port())
		r.Protocol = "tcp"
		udp := strings.Contains(text, "type = \"udp\"")
		// A plain TCP transport also writes type = "tcp" in its transport table.
		services := strings.Count(text, "type = \"tcp\"")
		if plainTransport.MatchString(text) {
			services--
		}
		tcp := services > 0
		if udp {
			r.Protocol = "udp"
		}
		if tcp && udp {
			r.Protocol = "both"
		}
	} else if r.Engine == "gost" {
		c, _, e := readGost(text, "entrance")
		if e != nil {
			return
		}
		r.Bind, r.Port, r.Protocol = c.Public.Addr().String(), int(c.Public.Port()), c.Protocol
	} else if r.Engine == "backhaul" {
		m := backhaulPorts.FindStringSubmatch(text)
		if m == nil {
			return
		}
		ap, e := netip.ParseAddrPort(m[1])
		if e != nil {
			return
		}
		r.Bind = ap.Addr().String()
		r.Port = int(ap.Port())
		r.Protocol = "tcp"
		if strings.Contains(text, "\ntransport = \"udp\"\n") {
			r.Protocol = "udp"
		} else if strings.Contains(text, "\naccept_udp = true\n") {
			r.Protocol = "both"
		}
	}
}
