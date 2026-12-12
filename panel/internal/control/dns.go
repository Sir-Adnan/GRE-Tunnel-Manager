package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// DNSName is one cached domain destination (Bash resolve.sh).
type DNSName struct {
	Name      string   `json:"name"`
	Family    int      `json:"family"`
	Checked   int64    `json:"checked"`
	Every     int      `json:"every"`
	Mode      string   `json:"mode"`
	Addresses []string `json:"addresses"`
	// TTL is the answer's lowest TTL in seconds; 0 when unknown.
	TTL int `json:"ttl"`
}

// DNSPolicy is the refresh interval (minutes; 0 follows the answer's TTL) and
// multi-address mode of a name.
type DNSPolicy struct {
	Name  string `json:"name"`
	Every int    `json:"every"`
	Mode  string `json:"mode"`
}

func (p DNSPolicy) valid() bool {
	return model.ValidHostname(p.Name) && p.Every >= 0 && p.Every <= 60 && (p.Mode == "all" || p.Mode == "first")
}

// parseDNSView reads `dns-cache`: name and record lines.
func parseDNSView(out string) ([]DNSName, map[string][]model.Target) {
	names := []DNSName{}
	records := map[string][]model.Target{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case (len(f) == 7 || len(f) == 8) && f[0] == "name" && model.ValidHostname(f[1]):
			family, _ := strconv.Atoi(f[2])
			checked, _ := strconv.ParseInt(f[3], 10, 64)
			every, _ := strconv.Atoi(f[4])
			n := DNSName{Name: f[1], Family: family, Checked: checked, Every: every, Mode: f[5], Addresses: []string{}}
			if len(f) == 8 {
				n.TTL, _ = strconv.Atoi(f[7])
			}
			for _, a := range strings.Split(f[6], ",") {
				if ip, e := netip.ParseAddr(a); e == nil {
					n.Addresses = append(n.Addresses, ip.String())
				}
			}
			names = append(names, n)
		case len(f) == 3 && f[0] == "record" && model.IDPattern.MatchString(f[1]):
			targets := []model.Target{}
			if f[2] != "-" {
				for _, item := range strings.Split(f[2], ",") {
					if t, e := model.ParseTarget(item); e == nil && !t.IsHost() {
						targets = append(targets, t)
					}
				}
			}
			records[f[1]] = targets
		}
	}
	return names, records
}

func hasHosts(c model.Connection) bool {
	for _, t := range c.Targets {
		if t.IsHost() {
			return true
		}
	}
	return false
}

// effectiveTargets are the literal destinations rules use: the resolved list
// for a connection with a DNS name, otherwise its own targets.
func effectiveTargets(c model.Connection) []model.Target {
	if hasHosts(c) {
		return c.Resolved
	}
	return c.Targets
}

// fillResolved attaches resolved destinations to connections that name a domain.
func (m *Manager) fillResolved(ctx context.Context, connections []model.Connection) []DNSName {
	need := false
	for _, c := range connections {
		need = need || hasHosts(c)
	}
	if !need {
		return nil
	}
	out, e := invoke(ctx, m.Runner, "dns-cache", "")
	if e != nil {
		return nil
	}
	names, records := parseDNSView(out)
	for i := range connections {
		if hasHosts(connections[i]) {
			connections[i].Resolved = records[connections[i].ID]
			if connections[i].Resolved == nil {
				connections[i].Resolved = []model.Target{}
			}
		}
	}
	return names
}

// --- Server DNS --------------------------------------------------------------

var dnsPresets = model.DNSPresets()

// ServerDNS is the host resolver state from `dns-status`.
type ServerDNS struct {
	Mode     string   `json:"mode"`
	Managed  bool     `json:"managed"`
	Current  []string `json:"current"`
	Upstream []string `json:"upstream"`
	Active   []string `json:"active"`
	Servers  []string `json:"servers"`
	Original []string `json:"original"`
	// TLS is the saved encrypted DNS mode: off, opportunistic or strict.
	TLS     string            `json:"tls"`
	Presets []model.DNSPreset `json:"presets"`
}

func parseServerDNS(out string) ServerDNS {
	v := ServerDNS{Current: []string{}, Upstream: []string{}, Servers: []string{}, Original: []string{}, TLS: "off", Presets: dnsPresets}
	// Entries may carry a TLS name (ADDRESS#NAME); the address is kept.
	list := func(s string) []string {
		items := []string{}
		for _, w := range strings.Fields(s) {
			w, _, _ = strings.Cut(w, "#")
			if a, e := netip.ParseAddr(w); e == nil {
				items = append(items, a.String())
			}
		}
		return items
	}
	for _, line := range strings.Split(out, "\n") {
		k, value, _ := strings.Cut(line, "\t")
		switch k {
		case "mode":
			switch value {
			case "resolved", "file", "resolvconf", "networkmanager":
				v.Mode = value
			default:
				v.Mode = "unknown"
			}
		case "managed":
			v.Managed = value == "1"
		case "current":
			v.Current = list(value)
		case "upstream":
			v.Upstream = list(value)
		case "active":
			v.Active = list(value)
		case "servers":
			v.Servers = list(value)
		case "original":
			v.Original = list(value)
		case "tls":
			if oneOf(value, "opportunistic", "strict") {
				v.TLS = value
			}
		}
	}
	return v
}

// DNSInput carries server DNS and domain-destination requests.
type DNSInput struct {
	// Servers are addresses, optionally with a TLS name (ADDRESS#NAME).
	Servers []string `json:"servers,omitempty"`
	// TLS is the encrypted DNS mode for dns-apply: off, opportunistic or strict.
	TLS    string     `json:"tls,omitempty"`
	Name   string     `json:"name,omitempty"`
	Family int        `json:"family,omitempty"`
	Policy *DNSPolicy `json:"policy,omitempty"`
}

// publicResolver accepts addresses a server may query: no loopback,
// unspecified, link-local or multicast (private ranges are valid resolvers).
func publicResolver(value string) (netip.Addr, bool) {
	a, e := netip.ParseAddr(value)
	if e != nil || a.Zone() != "" || a.Is4In6() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	return a, true
}

func (in DNSInput) servers(limit int) ([]string, error) {
	if len(in.Servers) < 1 || len(in.Servers) > limit {
		return nil, fmt.Errorf("choose 1–%d DNS servers", limit)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in.Servers {
		address, name, named := strings.Cut(strings.TrimSpace(s), "#")
		a, ok := publicResolver(address)
		if !ok {
			return nil, fmt.Errorf("not a usable DNS server: %q", s)
		}
		if named && !model.ValidHostname(name) {
			return nil, fmt.Errorf("not a valid TLS name: %q", s)
		}
		if !seen[a.String()] {
			seen[a.String()] = true
			entry := a.String()
			if named {
				entry += "#" + name
			}
			out = append(out, entry)
		}
	}
	return out, nil
}

// tlsServers prepares dns-apply servers for an encrypted DNS mode. Strict
// mode needs a certificate name per server: the one given, or the preset's.
// Other modes send plain addresses.
func tlsServers(servers []string, mode string) ([]string, error) {
	names := map[string]string{}
	for _, p := range dnsPresets {
		if p.TLS != "" {
			for _, s := range append(slices.Clone(p.Servers), p.IPv6...) {
				names[s] = p.TLS
			}
		}
	}
	out := []string{}
	for _, s := range servers {
		address, name, _ := strings.Cut(s, "#")
		switch {
		case mode != "strict":
			out = append(out, address)
		case name != "":
			out = append(out, s)
		case names[address] != "":
			out = append(out, address+"#"+names[address])
		default:
			return nil, fmt.Errorf("encrypted DNS needs the certificate name of %s (enter it as %s#dns.example)", address, address)
		}
	}
	return out, nil
}

// DNSProbe is one resolver test: median latency over a few names and whether
// its answers can be trusted. Check is "ok", "wrong" (a fixed address came
// back different: the answer was changed), "nxdomain" (a name that does not
// exist got an address) or empty when the server did not answer.
type DNSProbe struct {
	Server string  `json:"server"`
	OK     int     `json:"ok"`
	Tried  int     `json:"tried"`
	RTT    float64 `json:"rtt_ms"`
	Error  string  `json:"error,omitempty"`
	Check  string  `json:"check,omitempty"`
}

var probeNames = []string{"example.com", "cloudflare.com", "github.com"}

// checkNames are root server names whose addresses have not changed in
// decades; no filter or regional resolver has a reason to rewrite them.
var checkNames = map[string]string{"a.root-servers.net.": "198.41.0.4", "k.root-servers.net.": "193.0.14.129"}

// dnsQuery is replaceable in tests; it resolves name through server only.
var dnsQuery = func(ctx context.Context, server, name string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	}}
	return r.LookupNetIP(ctx, "ip4", name)
}

func dnsCheckQuery(ctx context.Context, server, name string) ([]netip.Addr, error) {
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return dnsQuery(qctx, server, name)
}

// checkAnswers asks server for the fixed root server addresses and for a
// random name that cannot exist (the trailing dot skips search domains).
func checkAnswers(ctx context.Context, server string) string {
	verdict := ""
	for name, want := range checkNames {
		addresses, e := dnsCheckQuery(ctx, server, name)
		if e != nil {
			continue
		}
		if !slices.ContainsFunc(addresses, func(a netip.Addr) bool { return a.String() == want }) {
			return "wrong"
		}
		verdict = "ok"
	}
	if verdict == "" {
		return ""
	}
	var random [6]byte
	_, _ = rand.Read(random[:])
	if addresses, e := dnsCheckQuery(ctx, server, "gtm-check-"+hex.EncodeToString(random[:])+".example.com."); e == nil && len(addresses) > 0 {
		return "nxdomain"
	}
	return verdict
}

// testResolvers queries every server for each probe name with a 2 s timeout,
// eight servers at a time, then checks the answers of those that replied. It
// sends nothing but DNS queries.
func testResolvers(ctx context.Context, servers []string) []DNSProbe {
	results := make([]DNSProbe, len(servers))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s string) {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			p := DNSProbe{Server: s, Tried: len(probeNames)}
			rtts := []float64{}
			for _, name := range probeNames {
				qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				start := time.Now()
				_, e := dnsQuery(qctx, s, name)
				cancel()
				if e != nil {
					p.Error = "timeout"
					var de *net.DNSError
					if errors.As(e, &de) && de.IsNotFound {
						p.Error = "refused"
					}
					continue
				}
				p.OK++
				rtts = append(rtts, float64(time.Since(start).Microseconds())/1000)
			}
			if len(rtts) > 0 {
				sort.Float64s(rtts)
				p.RTT = rtts[len(rtts)/2]
				p.Error = ""
				p.Check = checkAnswers(ctx, s)
			}
			results[i] = p
		}(i, s)
	}
	wg.Wait()
	return results
}

// dnsTestServers is the request's servers or, when empty, every preset.
func dnsTestServers(in DNSInput) ([]string, error) {
	if len(in.Servers) == 0 {
		out := []string{}
		for _, p := range dnsPresets {
			out = append(out, p.Servers...)
		}
		return out, nil
	}
	return in.servers(32)
}
