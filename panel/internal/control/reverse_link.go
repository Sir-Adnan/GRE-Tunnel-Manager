package control

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
)

// A reverse tunnel holds at least one TCP connection between its two ends for
// as long as it works. The kernel already measures that connection's round
// trip, so reading it tells whether the far side is connected and how far it
// is, from either end and without sending a packet. The kernel's own variance
// is not jitter (it starts at half the round trip and settles only with
// traffic), so jitter and loss come from a few pings to the same address.

// readReverseLink fills the tunnel link of a reverse resource: the control
// port, its transport, the service it ends at and, on the destination, the
// entrance it dials.
func readReverseLink(directory string, r *Resource) {
	raw, e := os.ReadFile(filepath.Join(directory, reverseConfigName(r.ID)))
	if e != nil {
		return
	}
	gateway := []byte{}
	if r.Engine == "frp" && r.Role == "entrance" {
		// Only the WSS transport has one: TLS ends in a local HAProxy.
		gateway, _ = os.ReadFile(filepath.Join(directory, "gtm-gateway-"+strings.TrimPrefix(r.ID, "gtm-frp-entrance-")+".conf"))
	}
	v, e := recoveryReverse(r.ID, string(raw), string(gateway))
	if e != nil || v.Control < 1 {
		return
	}
	r.Control, r.Transport = v.Control, v.Transport
	if r.Role == "destination" {
		r.Remote = v.Host
	}
	unknown := unknownReverse(v)
	if !oneOf("target", unknown...) {
		r.Target = net.JoinHostPort(v.LocalIP, strconv.Itoa(v.LocalPort))
	}
	if r.Role == "destination" && !oneOf("public", unknown...) {
		r.Public = v.Public
		r.Protocol = v.Protocol
	}
}

// linkMeasurable reports whether the tunnel rides on TCP. Over UDP (KCP, QUIC,
// Backhaul udp) the kernel sees no connection to measure.
func linkMeasurable(r Resource) bool {
	return r.Control > 0 && !oneOf(r.Transport, "kcp", "quic", "udp")
}

func linkKey(id string) string { return id + "|link" }

var linkRTT = regexp.MustCompile(`(?:^|\s)rtt:([0-9.]+)/`)

// linkSample is the kernel's view of one established connection.
type linkSample struct {
	local, peer netip.AddrPort
	rtt         float64
}

// parseLinks reads "ss -Htin state established": an address line, then an
// indented line with the TCP details.
func parseLinks(out string) []linkSample {
	samples := []linkSample{}
	var current *linkSample
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			current = nil
			// Recv-Q Send-Q Local:Port Peer:Port, without the state column.
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			local, e1 := linkAddress(f[2])
			peer, e2 := linkAddress(f[3])
			if e1 != nil || e2 != nil {
				continue
			}
			samples = append(samples, linkSample{local: local, peer: peer})
			current = &samples[len(samples)-1]
		}
		if current != nil {
			if m := linkRTT.FindStringSubmatch(line); m != nil {
				current.rtt, _ = strconv.ParseFloat(m[1], 64)
			}
		}
	}
	return samples
}

func linkAddress(s string) (netip.AddrPort, error) {
	// A bound interface is shown as 192.0.2.1%eth0:443.
	if at := strings.IndexByte(s, '%'); at > 0 {
		if end := strings.LastIndexByte(s, ':'); end > at {
			s = s[:at] + s[end:]
		}
	}
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return a, e
	}
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()), nil
}

func median(values []float64) float64 {
	sort.Float64s(values)
	return values[len(values)/2]
}

// linkResult picks the far end with the most connections (a stray visitor on
// the control port never outweighs a tunnel's pool) and its median round trip.
func linkResult(r Resource, samples []linkSample) health.Result {
	byPeer := map[netip.Addr][]linkSample{}
	for _, s := range samples {
		if r.Role == "entrance" {
			if int(s.local.Port()) == r.Control && !s.peer.Addr().IsLoopback() {
				byPeer[s.peer.Addr()] = append(byPeer[s.peer.Addr()], s)
			}
		} else if int(s.peer.Port()) == r.Control && s.peer.Addr().String() == r.Remote {
			byPeer[s.peer.Addr()] = append(byPeer[s.peer.Addr()], s)
		}
	}
	var best []linkSample
	peers := make([]netip.Addr, 0, len(byPeer))
	for a := range byPeer {
		peers = append(peers, a)
	}
	slices.SortFunc(peers, netip.Addr.Compare)
	for _, a := range peers {
		if len(byPeer[a]) > len(best) {
			best = byPeer[a]
		}
	}
	if len(best) == 0 {
		return health.Result{Error: "not connected"}
	}
	rtts := []float64{}
	for _, s := range best {
		if s.rtt > 0 {
			rtts = append(rtts, s.rtt)
		}
	}
	out := health.Result{OK: true, Peer: best[0].peer.Addr().String()}
	if len(rtts) > 0 {
		out.RTT = median(rtts)
	}
	return out
}

// linkResults measures every running reverse tunnel in targets with one
// kernel query. A stopped service already says why its link is missing, so
// it gets no link result; without ss nothing is claimed either way.
func (m *Manager) linkResults(ctx context.Context, inventory Inventory, targets []health.Target) map[string]health.Result {
	out := map[string]health.Result{}
	wanted := map[string]bool{}
	for _, t := range targets {
		if t.Kind == health.KindLink {
			wanted[t.Owner] = true
		}
	}
	links, filters := []Resource{}, []string{}
	for _, r := range inventory.Resources {
		if !wanted[r.ID] || r.Status != "active" || !linkMeasurable(r) {
			continue
		}
		links = append(links, r)
		side := "sport"
		if r.Role == "destination" {
			side = "dport"
		}
		filters = append(filters, side+" = :"+strconv.Itoa(r.Control))
	}
	if len(links) == 0 {
		return out
	}
	text, e := m.Runner.Run(ctx, "ss", []string{"-Htin", "state", "established", "( " + strings.Join(filters, " or ") + " )"}, "")
	if e != nil {
		return out
	}
	samples := parseLinks(text)
	for _, r := range links {
		out[linkKey(r.ID)] = linkResult(r, samples)
	}
	return out
}

// pingPeers adds jitter and loss to connected links. Many servers drop pings;
// the link then keeps the kernel's round trip and claims no jitter or loss.
func pingPeers(ctx context.Context, p health.Prober, links map[string]health.Result) {
	targets := []health.Target{}
	for key, r := range links {
		if r.OK && r.Peer != "" {
			targets = append(targets, health.Target{Key: key, Kind: health.KindICMP, Address: r.Peer})
		}
	}
	if len(targets) == 0 {
		return
	}
	limit, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	for key, ping := range health.Run(limit, p, targets, 16) {
		if !ping.OK {
			continue
		}
		r := links[key]
		r.RTT, r.Jitter, r.Sent, r.Lost = ping.RTT, ping.Jitter, ping.Sent, ping.Lost
		links[key] = r
	}
}
