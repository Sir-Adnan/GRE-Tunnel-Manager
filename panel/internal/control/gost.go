package control

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// A GOST reverse config is the YAML that src/gost.sh writes. It is read line by
// line against that layout, never as general YAML: any key, path or value the
// renderer does not write is refused, so an edited file is shown as
// unsupported instead of being misread.
type gostConfig struct {
	Protocol, Transport, Token string
	Control, Public            netip.AddrPort
	Target                     netip.AddrPort
}

var gostEntry = regexp.MustCompile(`^( *)(- )?([a-zA-Z]+):(?: (.+))?$`)
var gostItem = regexp.MustCompile(`^( *)- (".+")$`)
var gostComment = regexp.MustCompile(`^# (public|protocol): (.+)$`)
var gostScalar = regexp.MustCompile(`^("[0-9a-fA-F.:\[\]]{1,64}"|"[a-zA-Z0-9_-]{1,128}"|[a-z0-9-]{1,16})$`)

// gostPaths are the dotted key paths the renderer writes, with "[]" for a list
// of plain values.
var gostPaths = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`services services.name services.addr services.bypass services.handler services.handler.type
		services.handler.auth services.handler.auth.username services.handler.auth.password services.handler.metadata services.handler.metadata.bind
		services.listener services.listener.type services.listener.chain services.forwarder services.forwarder.nodes services.forwarder.nodes.name
		services.forwarder.nodes.addr bypasses bypasses.name bypasses.whitelist bypasses.matchers bypasses.matchers.[] chains chains.name chains.hops
		chains.hops.name chains.hops.nodes chains.hops.nodes.name chains.hops.nodes.addr chains.hops.nodes.connector chains.hops.nodes.connector.type
		chains.hops.nodes.connector.auth chains.hops.nodes.connector.auth.username chains.hops.nodes.connector.auth.password chains.hops.nodes.dialer
		chains.hops.nodes.dialer.type log log.level log.format log.output`) {
		gostPaths[p] = true
	}
}

// readGost parses a GOST config and returns it with the relay password masked.
func readGost(raw, role string) (gostConfig, string, error) {
	var c gostConfig
	unsupported := errors.New("unsupported GOST configuration; inspect locally")
	type level struct {
		indent int
		key    string
	}
	var stack []level
	var lines []string
	service, services := "", map[string]bool{}
	address := func(v string) (netip.AddrPort, error) {
		a, e := netip.ParseAddrPort(strings.Trim(v, `"`))
		if e != nil || a.Addr().Zone() != "" {
			return a, unsupported
		}
		return a, nil
	}
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if m := gostComment.FindStringSubmatch(line); m != nil {
			if role != "entrance" || !gostScalar.MatchString(m[2]) {
				return c, "", unsupported
			}
			var e error
			if m[1] == "public" {
				c.Public, e = address(m[2])
			} else if c.Protocol = m[2]; !oneOf(c.Protocol, "tcp", "udp", "both") {
				e = unsupported
			}
			if e != nil {
				return c, "", e
			}
			lines = append(lines, line)
			continue
		}
		indent, key, value := 0, "", ""
		if m := gostItem.FindStringSubmatch(line); m != nil {
			indent, key, value = len(m[1])+2, "[]", m[2]
		} else if m := gostEntry.FindStringSubmatch(line); m != nil {
			indent, key, value = len(m[1]), m[3], m[4]
			if m[2] != "" {
				indent += 2
			}
		} else {
			return c, "", unsupported
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		path := key
		if len(stack) > 0 {
			names := make([]string, 0, len(stack)+1)
			for _, s := range stack {
				names = append(names, s.key)
			}
			path = strings.Join(append(names, key), ".")
		}
		if !gostPaths[path] || (value != "" && !gostScalar.MatchString(value)) {
			return c, "", unsupported
		}
		if value == "" {
			stack = append(stack, level{indent, key})
			lines = append(lines, line)
			continue
		}
		var e error
		switch path {
		case "services.name":
			service = strings.Trim(value, `"`)
			if !oneOf(service, "gtm-relay", "gtm-tcp", "gtm-udp") || services[service] {
				return c, "", unsupported
			}
			services[service] = true
		case "services.addr":
			if role == "entrance" {
				c.Control, e = address(value)
			} else {
				c.Public, e = address(value)
			}
		case "services.listener.type":
			if role == "entrance" {
				c.Transport = value
			}
		case "chains.hops.nodes.dialer.type":
			c.Transport = value
		case "chains.hops.nodes.addr":
			c.Control, e = address(value)
		case "services.forwarder.nodes.addr":
			c.Target, e = address(value)
		case "services.handler.auth.password", "chains.hops.nodes.connector.auth.password":
			c.Token = strings.Trim(value, `"`)
			line = line[:len(line)-len(value)] + `"[REDACTED]"`
		}
		if e != nil {
			return c, "", e
		}
		lines = append(lines, line)
	}
	if role == "destination" {
		switch {
		case services["gtm-tcp"] && services["gtm-udp"]:
			c.Protocol = "both"
		case services["gtm-udp"]:
			c.Protocol = "udp"
		case services["gtm-tcp"]:
			c.Protocol = "tcp"
		}
	}
	if !slices.Contains(model.GostTransports, c.Transport) || c.Protocol == "" || !c.Control.IsValid() || !c.Public.IsValid() || c.Token == "" {
		return c, "", unsupported
	}
	return c, strings.Join(lines, "\n") + "\n", nil
}

// reverseConfigName is the config file of a reverse instance.
func reverseConfigName(id string) string {
	if strings.HasPrefix(id, "gtm-gost-") {
		return id + ".yaml"
	}
	return id + ".toml"
}
