package control

// A dry run for the connection form: which of the chosen ports something
// already listens on, and whether each destination answers from this server.
// It reads /proc and opens (and closes) one TCP connection per destination,
// or pings it for UDP. It changes nothing.

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

const (
	testTargets   = 16
	testConflicts = 8
)

// ConnectionTest is the part of a connection the dry run needs. ID is the
// connection being edited: its own listener is not a conflict.
type ConnectionTest struct {
	ID       string       `json:"id,omitempty"`
	Engine   string       `json:"engine,omitempty"`
	Protocol string       `json:"protocol,omitempty"`
	Bind     string       `json:"bind,omitempty"`
	Ports    string       `json:"ports,omitempty"`
	Targets  []TestTarget `json:"targets,omitempty"`
}

type TestTarget struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// PortConflict is a chosen port that is already taken. Owner and Name are
// set when a managed connection has it; Process when a program does.
type PortConflict struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Owner    string `json:"owner,omitempty"`
	Name     string `json:"name,omitempty"`
	Process  string `json:"process,omitempty"`
}

// TargetResult is one destination's answer. Kind is tcp, or ping when only
// UDP is forwarded: UDP has no reliable check, so silence is not a failure.
type TargetResult struct {
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Kind    string   `json:"kind"`
	OK      bool     `json:"ok"`
	RTT     *float64 `json:"rtt_ms,omitempty"`
	Error   string   `json:"error,omitempty"`
}

type ConnectionTestReport struct {
	Conflicts []PortConflict `json:"conflicts"`
	Targets   []TargetResult `json:"targets"`
}

type testPlan struct {
	spans     []model.Span
	bind      netip.Addr
	protocols []string
	kernel    bool
}

func (c ConnectionTest) plan() (testPlan, error) {
	p := testPlan{kernel: oneOf(c.Engine, "nftables", "iptables"), protocols: []string{c.Protocol}}
	if c.Protocol == "both" {
		p.protocols = []string{"tcp", "udp"}
	}
	if !oneOf(c.Protocol, "tcp", "udp", "both") || len(c.Targets) > testTargets || (c.ID != "" && !model.IDPattern.MatchString(c.ID)) {
		return p, errors.New("invalid connection test")
	}
	if c.Ports != "" {
		var e error
		if p.spans, e = model.ParsePortSpans(c.Ports, p.kernel); e != nil {
			return p, e
		}
		if p.bind, e = netip.ParseAddr(c.Bind); e != nil || p.bind.Zone() != "" {
			return p, errors.New("invalid listen address")
		}
		p.bind = p.bind.Unmap()
	}
	for _, t := range c.Targets {
		a, e := netip.ParseAddr(t.Address)
		if e != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || t.Port < 1 || t.Port > 65535 {
			return p, errors.New("invalid destination")
		}
	}
	return p, nil
}

func (p testPlan) has(port int) bool {
	return slices.ContainsFunc(p.spans, func(s model.Span) bool { return port >= s.First && port <= s.Last })
}

// meets reports whether a listener on address gets in the way of the bind.
func (p testPlan) meets(address netip.Addr) bool {
	address = address.Unmap()
	if p.kernel && address.IsLoopback() {
		// Kernel rules rewrite arriving packets; local-only listeners stay reachable.
		return false
	}
	if address.IsUnspecified() {
		return address.Is6() || p.bind.Is4()
	}
	if p.bind.IsUnspecified() {
		return p.bind.Is4() == address.Is4()
	}
	return p.bind == address
}

type listener struct {
	address  netip.Addr
	port     int
	protocol string
	inode    string
}

// procAddress decodes the kernel's "0100007F:0050" (32-bit words in host order).
func procAddress(value string) (netip.Addr, int, bool) {
	host, port, ok := strings.Cut(value, ":")
	raw, e1 := hex.DecodeString(host)
	n, e2 := strconv.ParseUint(port, 16, 16)
	if !ok || e1 != nil || e2 != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	a, ok := netip.AddrFromSlice(raw)
	return a.Unmap(), int(n), ok
}

// listeners reads /proc/net: listening TCP sockets and bound UDP ones.
func listeners(proc string, protocols []string) []listener {
	out := []listener{}
	for _, protocol := range protocols {
		state := "0A"
		if protocol == "udp" {
			state = "07"
		}
		for _, family := range []string{"", "6"} {
			f, e := os.Open(filepath.Join(proc, "net", protocol+family))
			if e != nil {
				continue
			}
			lines := bufio.NewScanner(f)
			for lines.Scan() {
				field := strings.Fields(lines.Text())
				if len(field) < 10 || field[3] != state {
					continue
				}
				if a, port, ok := procAddress(field[1]); ok {
					out = append(out, listener{a, port, protocol, field[9]})
				}
			}
			_ = f.Close()
		}
	}
	return out
}

// processName finds which program holds a socket. It walks /proc once per
// conflict and is only called when there is one.
func processName(proc, inode string) string {
	if inode == "" || inode == "0" {
		return ""
	}
	want := "socket:[" + inode + "]"
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "fd"))
	for _, dir := range dirs {
		entries, e := os.ReadDir(dir)
		if e != nil {
			continue
		}
		for _, entry := range entries {
			if link, e := os.Readlink(filepath.Join(dir, entry.Name())); e == nil && link == want {
				name, _ := os.ReadFile(filepath.Join(filepath.Dir(dir), "comm"))
				return strings.TrimSpace(string(name))
			}
		}
	}
	return ""
}

// conflicts lists taken ports: managed connections first (a kernel forward
// has no socket to find), then every other program.
func (c ConnectionTest) conflicts(p testPlan, inventory Inventory, proc string) []PortConflict {
	out := []PortConflict{}
	if len(p.spans) == 0 {
		return out
	}
	// Ports of managed listeners, the edited connection included: their own
	// sockets are never reported a second time as a program.
	managed := map[string]bool{}
	claim := func(id, name, bind, protocol string, spans []model.Span) {
		address, e := netip.ParseAddr(bind)
		if e != nil {
			return
		}
		for _, proto := range p.protocols {
			if protocol != "both" && protocol != proto {
				continue
			}
			for _, s := range spans {
				for _, mine := range p.spans {
					if s.First > mine.Last || mine.First > s.Last {
						continue
					}
					port := max(s.First, mine.First)
					for n := port; n <= min(s.Last, mine.Last); n++ {
						managed[proto+strconv.Itoa(n)] = true
					}
					if id != c.ID && (p.meets(address) || address.Unmap() == p.bind) {
						out = append(out, PortConflict{Port: port, Protocol: proto, Owner: id, Name: name})
					}
				}
			}
		}
	}
	for _, o := range inventory.Connections {
		if spans, e := model.ParsePortSpans(o.Ports, true); e == nil && o.Enabled {
			claim(o.ID, o.Name, o.Bind, o.Protocol, spans)
		}
	}
	for _, r := range inventory.Resources {
		if r.Role == "entrance" && r.Port > 0 {
			claim(r.ID, r.Name, r.Bind, r.Protocol, []model.Span{{First: r.Port, Last: r.Port}})
		}
	}
	for _, l := range listeners(proc, p.protocols) {
		key := l.protocol + strconv.Itoa(l.port)
		if len(out) >= testConflicts {
			break
		}
		if managed[key] || !p.has(l.port) || !p.meets(l.address) {
			continue
		}
		managed[key] = true
		out = append(out, PortConflict{Port: l.port, Protocol: l.protocol, Process: processName(proc, l.inode)})
	}
	return out[:min(len(out), testConflicts)]
}

func (c ConnectionTest) reach(ctx context.Context, prober health.Prober) []TargetResult {
	out := make([]TargetResult, len(c.Targets))
	targets := make([]health.Target, len(c.Targets))
	for i, t := range c.Targets {
		out[i] = TargetResult{Address: t.Address, Port: t.Port, Kind: health.KindTCP}
		if c.Protocol == "udp" {
			out[i].Kind = "ping"
		}
		targets[i] = health.Target{Key: strconv.Itoa(i), Kind: health.KindTCP, Address: t.Address, Port: t.Port}
		if c.Protocol == "udp" {
			targets[i].Kind, targets[i].Port = health.KindICMP, 0
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for key, r := range health.Run(ctx, prober, targets, 4) {
		i, _ := strconv.Atoi(key)
		out[i].OK, out[i].Error = r.OK, r.Error
		if r.OK {
			rtt := r.RTT
			out[i].RTT = &rtt
		}
	}
	return out
}

func (m *Manager) connectionTest(ctx context.Context, c ConnectionTest) (ConnectionTestReport, error) {
	p, e := c.plan()
	if e != nil {
		return ConnectionTestReport{}, e
	}
	report := ConnectionTestReport{Conflicts: []PortConflict{}}
	if len(p.spans) > 0 {
		inventory, e := m.Inventory(ctx)
		if e != nil {
			return report, e
		}
		report.Conflicts = c.conflicts(p, inventory, "/proc")
	}
	report.Targets = c.reach(ctx, health.NetProber{Timeout: 3 * time.Second})
	return report, nil
}
