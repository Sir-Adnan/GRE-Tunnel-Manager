package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// FlowCounts are new connections per destination of one nftables forward,
// counted in the kernel since its rules were last applied.
type FlowCounts struct {
	Revision     string               `json:"revision,omitempty"`
	Epoch        string               `json:"epoch,omitempty"`
	Owner        string               `json:"owner"`
	Total        uint64               `json:"total"`
	Traffic      []DestinationTraffic `json:"traffic"`
	Destinations []uint64             `json:"destinations"`
	Time         string               `json:"time"`
}

// Bytes come from accept rules in the forward hook. A paused destination
// has no such rules. A missing direction is unavailable, never a made-up zero.
type DestinationTraffic struct {
	Endpoint    string  `json:"endpoint"`
	Maintenance string  `json:"maintenance,omitempty"`
	Out         *uint64 `json:"out,omitempty"`
	Back        *uint64 `json:"back,omitempty"`
}

var errCounters = errors.New("cannot read the owned nftables table")

func newFlowCounts(id string, targets []model.Target) FlowCounts {
	result := FlowCounts{Owner: id, Time: time.Now().UTC().Format(time.RFC3339Nano), Destinations: make([]uint64, len(targets))}
	for _, t := range targets {
		result.Traffic = append(result.Traffic, DestinationTraffic{Endpoint: t.Endpoint(), Maintenance: t.Maintenance})
	}
	return result
}

// The renderer emits one ordered pair of forward rules per non-paused
// destination per protocol. Verify their identities before using chain indexes.
func parseFlowCounts(c model.Connection, targets []model.Target, data string) (FlowCounts, error) {
	result := newFlowCounts(c.ID, targets)
	result.Revision = c.Revision
	protocols := []string{c.Protocol}
	if c.Protocol == "both" {
		protocols = []string{"tcp", "udp"}
	}
	type metric struct {
		proto, kind string
		index       int
	}
	values := map[metric]uint64{}
	positions := map[string]int{}
	total := 0
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			return FlowCounts{}, errCounters
		}
		n, err := strconv.ParseUint(f[len(f)-1], 10, 64)
		if err != nil {
			return FlowCounts{}, errCounters
		}
		if f[0] == "epoch" && len(f) == 3 && result.Epoch == "" {
			if _, err := strconv.ParseUint(f[1], 10, 64); err != nil {
				return FlowCounts{}, errCounters
			}
			result.Epoch = f[1] + "-" + f[2]
			continue
		}
		if f[0] == "total" && len(f) == 2 {
			result.Total += n
			total++
			continue
		}
		proto := f[1]
		if !oneOf(proto, protocols...) {
			return FlowCounts{}, errCounters
		}
		key := metric{proto: proto}
		switch {
		case f[0] == "flows" && len(f) == 4:
			key.kind = "new"
			key.index, err = strconv.Atoi(f[2])
			if err != nil || key.index < 0 || key.index >= len(targets) || len(targets) == 1 {
				return FlowCounts{}, errCounters
			}
		case f[0] == "bytes" && len(f) == 6 && oneOf(f[2], "saddr", "daddr"):
			key.kind = f[2]
			k := proto + key.kind
			i := positions[k]
			for i < len(targets) && targets[i].Maintenance == "off" {
				i++
			}
			ip, e := netip.ParseAddr(f[3])
			if i >= len(targets) || e != nil || ip.String() != targets[i].IP || f[4] != targets[i].PortText() {
				return FlowCounts{}, errCounters
			}
			positions[k] = i + 1
			key.index = i
		default:
			return FlowCounts{}, errCounters
		}
		if _, dup := values[key]; dup {
			return FlowCounts{}, errCounters
		}
		values[key] = n
	}
	if total != len(protocols) {
		return FlowCounts{}, errCounters
	}
	for i, t := range targets {
		var out, back uint64
		for _, p := range protocols {
			if len(targets) == 1 {
				result.Destinations[i] = result.Total
			} else {
				n, ok := values[metric{p, "new", i}]
				if !ok {
					return FlowCounts{}, errCounters
				}
				result.Destinations[i] += n
			}
			if t.Maintenance == "off" {
				continue
			}
			sent, ok := values[metric{p, "daddr", i}]
			received, ok2 := values[metric{p, "saddr", i}]
			if !ok || !ok2 {
				return FlowCounts{}, errCounters
			}
			out += sent
			back += received
		}
		if t.Maintenance != "off" {
			result.Traffic[i].Out = &out
			result.Traffic[i].Back = &back
		}
	}
	return result, nil
}

func (m *Manager) flowCounts(ctx context.Context, id string) (FlowCounts, error) {
	if !model.IDPattern.MatchString(id) {
		return FlowCounts{}, errors.New("invalid connection ID")
	}
	// Coalesce simultaneous readers and bound rule dumps even with several tabs.
	cache := &m.flowCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if ctx.Err() != nil {
		return FlowCounts{}, ctx.Err()
	}
	if cache.last.Owner == id && time.Since(cache.at) < 3*time.Second {
		return cache.last, nil
	}
	connections, _, e := m.state(ctx)
	if e != nil {
		return FlowCounts{}, e
	}
	for i, c := range connections {
		if c.ID != id {
			continue
		}
		if c.Engine != "nftables" || !c.Enabled {
			return FlowCounts{}, errors.New("flow counts are available for enabled nftables forwards")
		}
		m.fillResolved(ctx, connections[i:i+1])
		c = connections[i]
		out, e := invoke(ctx, m.Runner, "forward-counters", "", id)
		if e != nil {
			return FlowCounts{}, errCounters
		}
		targets := effectiveTargets(c)
		if len(targets) == 0 {
			return FlowCounts{}, errors.New("resolved destinations are unavailable; refresh inventory")
		}
		result, err := parseFlowCounts(c, targets, out)
		if err == nil {
			cache.last = result
			cache.at = time.Now()
		}
		return result, err
	}
	return FlowCounts{}, errors.New("connection not found")
}

// pathMTU tests one GRE link on request: largest unfragmented packet to the
// peer's inner address, compared with the local interface MTU.
func (m *Manager) pathMTU(ctx context.Context, id string) (health.MTUResult, error) {
	if !greID.MatchString(id) || !ServiceOK(id) {
		return health.MTUResult{}, errors.New("invalid GRE ID")
	}
	inventory, e := m.Inventory(ctx)
	if e != nil {
		return health.MTUResult{}, e
	}
	for _, r := range inventory.Resources {
		if r.ID != id {
			continue
		}
		peer, e := netip.ParseAddr(r.Peer)
		if e != nil {
			return health.MTUResult{}, errors.New("the tunnel has no inner peer address")
		}
		link, e := net.InterfaceByName(r.Interface)
		if e != nil {
			return health.MTUResult{}, errors.New("the tunnel interface is not up")
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return health.PathMTU(ctx, peer, link.MTU)
	}
	return health.MTUResult{}, errors.New("GRE link not found")
}
