package control

// GRE tunnel options (engine src/gre_options.sh): a return route that sends
// replies from this end's inner addresses back through the tunnel, so a
// forward on the other server can keep the client IP; and GRE over UDP (FOU)
// on one port per tunnel. Both are written into the tunnel's own unit.
import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// FOUMaxMTU is the largest MTU of a GRE tunnel wrapped in UDP (8 bytes less).
const FOUMaxMTU = 1464

var greFOULine = regexp.MustCompile(`(?m)^ExecStart=/sbin/ip fou add port ([0-9]{4,5}) ipproto 47$`)

// greTable is the routing table and rule preference of tunnel ID's return route.
func greTable(id int) int { return 5200 + id }

// greOptions reads the return route and FOU port of tunnel ID from its unit.
func greOptions(id int, unit string) (returnRoute bool, fou int) {
	table := greTable(id)
	rule := regexp.MustCompile(fmt.Sprintf(`(?m)^ExecStart=/sbin/ip rule add from [0-9.]+ lookup %d pref %d$`, table, table))
	returnRoute = rule.MatchString(unit)
	if m := greFOULine.FindStringSubmatch(unit); m != nil {
		fou, _ = strconv.Atoi(m[1])
	}
	return returnRoute, fou
}

// GREOptions is the gre-options request body.
type GREOptions struct {
	ID          int  `json:"id"`
	ReturnRoute bool `json:"return_route"`
	// FOUPort wraps the tunnel in UDP on this port; 0 keeps plain GRE.
	FOUPort int `json:"fou_port"`
}

func (o GREOptions) validate() error {
	if o.ID < 1 || o.ID > 250 {
		return errors.New("invalid GRE ID")
	}
	if o.FOUPort != 0 && (o.FOUPort < 1024 || o.FOUPort > 65535) {
		return errors.New("the UDP port must be 1024–65535")
	}
	return nil
}

func (o GREOptions) args() []string {
	flag := "0"
	if o.ReturnRoute {
		flag = "1"
	}
	return []string{strconv.Itoa(o.ID), flag, strconv.Itoa(o.FOUPort)}
}

var (
	// The unit loads the fou module first: ip fou add does not load it.
	greFOUOption = regexp.MustCompile(`^(ExecStartPre=-/sbin/ip fou del port|ExecStopPost=-/sbin/ip fou del port) [0-9]{4,5}$|^ExecStart=/sbin/ip fou add port [0-9]{4,5} ipproto 47$|^ExecStartPre=-/sbin/modprobe fou$`)
	greEncap     = regexp.MustCompile(`^ExecStart=/sbin/ip link set dev (\S+) type gre encap fou encap-sport auto encap-dport [0-9]{4,5}$`)
	greRuleFrom  = regexp.MustCompile(`^ExecStart=/sbin/ip( -6)? rule add from (\S+) lookup ([0-9]+) pref ([0-9]+)$`)
)

// greOptionLine reports whether line is one of tunnel ID's option lines, as
// src/gre_options.sh writes them for interface iface.
func greOptionLine(id int, iface, line string) bool {
	table := strconv.Itoa(greTable(id))
	if greFOUOption.MatchString(line) {
		return true
	}
	if m := greEncap.FindStringSubmatch(line); m != nil {
		return m[1] == iface
	}
	if m := greRuleFrom.FindStringSubmatch(line); m != nil {
		return m[3] == table && m[4] == table
	}
	for _, v := range []string{"", " -6"} {
		switch line {
		case "ExecStartPre=-/sbin/ip" + v + " rule del pref " + table,
			"ExecStopPost=-/sbin/ip" + v + " rule del pref " + table,
			"ExecStart=/sbin/ip" + v + " route replace default dev " + iface + " table " + table:
			return true
		}
	}
	return false
}
