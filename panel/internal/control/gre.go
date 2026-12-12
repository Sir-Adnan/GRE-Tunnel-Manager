package control

// GRE tunnel edits, bulk creation and before-change snapshots. The checks here
// mirror the engine's (src/link_edit.sh), which checks again under its lock.
import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// GREBatchMax is the most tunnels one bulk create may hold (engine limit).
const GREBatchMax = 32

var greSnapshotName = regexp.MustCompile(`^([0-9]{8}T[0-9]{6})-[0-9]{19}-gre-tun-([1-9][0-9]{0,2})-(update|delete|readdress|restore)\.service$`)
var greMTULine = regexp.MustCompile(`(?m)^ExecStart=/sbin/ip link set dev \S+ mtu ([0-9]+)$`)

// GREPoint is one saved tunnel: its unit as it was before Action changed or
// removed it. Current is same, changed or absent compared with the tunnel now.
type GREPoint struct {
	Point   string    `json:"point"`
	Time    time.Time `json:"time"`
	ID      int       `json:"id"`
	Action  string    `json:"action"`
	Role    string    `json:"role"`
	Remote  string    `json:"remote"`
	Bind    string    `json:"bind"`
	MTU     int       `json:"mtu,omitempty"`
	Inner   string    `json:"inner"`
	Current string    `json:"current"`
	Name    string    `json:"name,omitempty"`
}

type GREHistory struct {
	Points []GREPoint `json:"points"`
}

// GREResult is one tunnel of a bulk create.
type GREResult struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// greInnerValid accepts a private IPv4 /30 network address. Empty means the
// default 10.0.ID.0/30 that every release uses.
func greInnerValid(s string) bool {
	if s == "" {
		return true
	}
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is4() || a.String() != s {
		return false
	}
	b := a.As4()
	if b[3]%4 != 0 {
		return false
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return true
		}
	}
	return false
}

// greInner returns the /30 network of a unit's inner IPv4 address.
func greInner(unit string) string {
	m := greAddress.FindStringSubmatch(unit)
	if m == nil {
		return ""
	}
	a, e := netip.ParseAddr(m[1])
	if e != nil || !a.Is4() {
		return ""
	}
	p, _ := a.Prefix(30)
	return p.Addr().String()
}

// endpoints checks the public addresses and MTU every GRE request carries.
func (g GRE) endpoints() error {
	a, e := netip.ParseAddr(g.Remote)
	if e != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return errors.New("invalid peer IP")
	}
	b, e := netip.ParseAddr(g.Bind)
	if e != nil || b.Zone() != "" || b.IsUnspecified() || b.IsMulticast() || b.IsLoopback() || a.Is4() != b.Is4() || a == b {
		return errors.New("invalid local IP")
	}
	if g.MTU < 1280 || g.MTU > 1472 || (!a.Is4() && g.MTU > 1452) {
		return errors.New("invalid MTU")
	}
	return nil
}

// validate checks a tunnel to create.
func (g GRE) validate() error {
	if g.ID < 1 || g.ID > 250 || !oneOf(g.Role, "kharej", "iran") {
		return errors.New("invalid GRE settings")
	}
	if !greInnerValid(g.Inner) {
		return errors.New("the inner network must be a private IPv4 /30 network address")
	}
	return g.endpoints()
}

// createArgs are the engine's gre-create arguments; the inner network only
// when it is not the default, so the call matches older engines otherwise.
func (g GRE) createArgs() []string {
	args := []string{strconv.Itoa(g.ID), g.Role, g.Remote, g.Bind, strconv.Itoa(g.MTU)}
	if g.Inner != "" && g.Inner != fmt.Sprintf("10.0.%d.0", g.ID) {
		args = append(args, g.Inner)
	}
	return args
}

func (m *Manager) gre(ctx context.Context, r Request) (any, error) {
	switch r.Action {
	case "gre-create":
		if e := r.GRE.validate(); e != nil {
			return nil, e
		}
		return m.call(ctx, "gre-create", "", r.GRE.createArgs()...)
	case "gre-update":
		g := r.GRE
		if g.ID < 1 || g.ID > 250 {
			return nil, errors.New("invalid GRE ID")
		}
		if e := g.endpoints(); e != nil {
			return nil, e
		}
		return m.call(ctx, "gre-update", "", strconv.Itoa(g.ID), g.Remote, g.Bind, strconv.Itoa(g.MTU))
	case "gre-options":
		if e := r.GREOptions.validate(); e != nil {
			return nil, e
		}
		return m.call(ctx, "gre-options", "", r.GREOptions.args()...)
	case "gre-create-many":
		input, e := greBatch(r.GREs)
		if e != nil {
			return nil, e
		}
		out, e := m.call(ctx, "gre-create-many", input)
		results := greResults(out)
		if e != nil && len(results) > 0 {
			return results, greBatchError(results)
		}
		if e != nil {
			return nil, e
		}
		return results, nil
	case "gre-history":
		out, e := m.call(ctx, "gre-history", "")
		if e != nil {
			return nil, e
		}
		return parseGREHistory(out), nil
	case "gre-restore":
		if !greSnapshotName.MatchString(r.GREPoint) {
			return nil, errors.New("invalid restore point")
		}
		return m.call(ctx, "gre-restore", "", r.GREPoint)
	}
	return nil, errors.New("unknown GRE action")
}

// greBatch renders up to GREBatchMax checked tunnels as engine rows.
func greBatch(list []GRE) (string, error) {
	if len(list) < 1 || len(list) > GREBatchMax {
		return "", fmt.Errorf("create 1–%d tunnels at once", GREBatchMax)
	}
	seen := map[int]bool{}
	var b strings.Builder
	for i, g := range list {
		if e := g.validate(); e != nil {
			return "", fmt.Errorf("tunnel %d: %w", i+1, e)
		}
		if seen[g.ID] {
			return "", fmt.Errorf("GRE ID %d appears twice", g.ID)
		}
		seen[g.ID] = true
		b.WriteString(strings.Join(g.createArgs(), "\t") + "\n")
	}
	return b.String(), nil
}

func greResults(out string) []GREResult {
	results := []GREResult{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if len(f) == 3 && f[0] == "result" && greID.MatchString(f[1]) && oneOf(f[2], "done", "failed") {
			results = append(results, GREResult{ID: f[1], State: f[2]})
		}
	}
	return results
}

func greBatchError(results []GREResult) error {
	failed := []string{}
	for _, r := range results {
		if r.State == "failed" {
			failed = append(failed, r.ID)
		}
	}
	return fmt.Errorf("%d of %d tunnels created; not created: %s", len(results)-len(failed), len(results), strings.Join(failed, ", "))
}

func parseGREHistory(out string) GREHistory {
	view := GREHistory{Points: []GREPoint{}}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 11 || f[0] != "point" {
			continue
		}
		m := greSnapshotName.FindStringSubmatch(f[1])
		id, e := strconv.Atoi(f[2])
		if m == nil || e != nil || m[2] != f[2] || m[3] != f[3] || !oneOf(f[4], "kharej", "iran") || !oneOf(f[9], "same", "changed", "absent") {
			continue
		}
		p := GREPoint{Point: f[1], Time: pointTime(m[1] + "-0-0.tsv"), ID: id, Action: f[3], Role: f[4], Remote: f[5], Bind: f[6], Inner: f[8], Current: f[9]}
		if _, e := netip.ParseAddr(p.Remote); e != nil {
			continue
		}
		if _, e := netip.ParseAddr(p.Bind); e != nil {
			continue
		}
		p.MTU, _ = strconv.Atoi(f[7])
		if f[10] != "-" && resourceNameValid(f[10]) {
			p.Name = f[10]
		}
		view.Points = append(view.Points, p)
	}
	return view
}
