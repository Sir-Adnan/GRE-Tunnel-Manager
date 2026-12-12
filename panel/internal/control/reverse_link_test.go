package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
)

// Captured layout of "ss -Htin state established".
const linkListing = "0      0      203.0.113.10:3080     198.51.100.23:40112\n" +
	"\t cubic wscale:7,7 rto:244 rtt:41.5/3.25 ato:40 mss:1448 pmtu:1500 rcvmss:536 advmss:1448 cwnd:10 bytes_sent:120 minrtt:40.1\n" +
	"0      0      [::ffff:203.0.113.10]:3080     [::ffff:198.51.100.23]:40114\n" +
	"\t cubic wscale:7,7 rto:248 rtt:47/5 mss:1448\n" +
	"0      0      203.0.113.10:3080     192.0.2.99:51000\n" +
	"\t cubic wscale:7,7 rto:204 rtt:0.2/0.1 mss:1448\n" +
	"0      0      203.0.113.10%eth0:39000     198.51.100.50:8443\n" +
	"\t cubic wscale:7,7 rto:204 rtt:90/9 mss:1448\n"

func TestLinkSamplesPickTheTunnelPeer(t *testing.T) {
	samples := parseLinks(linkListing)
	if len(samples) != 4 {
		t.Fatalf("samples = %+v", samples)
	}
	entrance := linkResult(Resource{Role: "entrance", Control: 3080}, samples)
	if !entrance.OK || entrance.Peer != "198.51.100.23" || entrance.RTT != 47 || entrance.Jitter != nil {
		t.Fatalf("entrance = %+v", entrance)
	}
	destination := linkResult(Resource{Role: "destination", Control: 8443, Remote: "198.51.100.50"}, samples)
	if !destination.OK || destination.RTT != 90 || destination.Peer != "198.51.100.50" {
		t.Fatalf("destination = %+v", destination)
	}
	if other := linkResult(Resource{Role: "destination", Control: 8443, Remote: "198.51.100.51"}, samples); other.OK || other.Error != "not connected" {
		t.Fatalf("another host's connection counted: %+v", other)
	}
}

type linkRunner struct {
	calls [][]string
	fail  bool
}

func (r *linkRunner) Run(_ context.Context, name string, args []string, _ string) (string, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if r.fail {
		return "", errors.New("ss: command not found")
	}
	return linkListing, nil
}

func TestLinkResultsAskTheKernelOnce(t *testing.T) {
	inventory := Inventory{Resources: []Resource{
		{ID: "gtm-backhaul-entrance-a", Engine: "backhaul", Role: "entrance", Status: "active", Control: 3080, Transport: "wssmux"},
		{ID: "gtm-gost-destination-b", Engine: "gost", Role: "destination", Status: "active", Control: 8443, Transport: "wss", Remote: "198.51.100.50"},
		{ID: "gtm-frp-entrance-c", Engine: "frp", Role: "entrance", Status: "active", Control: 7000, Transport: "kcp"},
		{ID: "gtm-rathole-entrance-d", Engine: "rathole", Role: "entrance", Status: "failed", Control: 2333, Transport: "noise"},
	}}
	targets := healthTargets(inventory)
	links := 0
	for _, x := range targets {
		if x.Kind == health.KindLink {
			links++
		}
	}
	if links != 3 {
		t.Fatalf("UDP transports have no link to read: %d link targets", links)
	}
	r := &linkRunner{}
	results := (&Manager{Runner: r}).linkResults(context.Background(), inventory, targets)
	if len(results) != 2 || len(r.calls) != 1 || !strings.Contains(strings.Join(r.calls[0], " "), "( sport = :3080 or dport = :8443 )") {
		t.Fatalf("%v %v", results, r.calls)
	}
	// Without ss nothing is claimed, so no false outage appears.
	if none := (&Manager{Runner: &linkRunner{fail: true}}).linkResults(context.Background(), inventory, targets); len(none) != 0 {
		t.Fatal(none)
	}
}

type peerPinger struct{}

func (peerPinger) Probe(_ context.Context, t health.Target) health.Result {
	if t.Address == "198.51.100.23" {
		jitter := 2.5
		return health.Result{OK: true, RTT: 44, Jitter: &jitter, Sent: 4, Lost: 1}
	}
	return health.Result{Error: "timeout"}
}

func TestPeerPingsAddJitterWithoutTurningALinkDown(t *testing.T) {
	links := map[string]health.Result{
		"a": {OK: true, RTT: 47, Peer: "198.51.100.23"},
		"b": {OK: true, RTT: 90, Peer: "198.51.100.50"},
		"c": {Error: "not connected"},
	}
	pingPeers(context.Background(), peerPinger{}, links)
	if a := links["a"]; a.RTT != 44 || a.Jitter == nil || *a.Jitter != 2.5 || a.Lost != 1 || a.Peer == "" {
		t.Fatalf("a = %+v", a)
	}
	if b := links["b"]; !b.OK || b.RTT != 90 || b.Jitter != nil || b.Sent != 0 {
		t.Fatalf("a server that drops pings is still connected: %+v", b)
	}
	if links["c"].OK {
		t.Fatal("an unconnected link was pinged")
	}
}

func TestReverseLinkIsReadFromTheConfiguration(t *testing.T) {
	dir := t.TempDir()
	config := "[client]\nremote_addr = \"198.51.100.9:3080\"\ntoken = \"abcdefghijklmnopqrstuvwxyz\"\ntransport = \"wsmux\"\n"
	if e := os.WriteFile(filepath.Join(dir, "gtm-backhaul-destination-x.toml"), []byte(config), 0600); e != nil {
		t.Fatal(e)
	}
	r := Resource{ID: "gtm-backhaul-destination-x", Engine: "backhaul", Role: "destination"}
	readReverseLink(dir, &r)
	if r.Control != 3080 || r.Transport != "wsmux" || r.Remote != "198.51.100.9" || !linkMeasurable(r) {
		t.Fatalf("%+v", r)
	}
	missing := Resource{ID: "gtm-backhaul-destination-y", Engine: "backhaul", Role: "destination"}
	readReverseLink(dir, &missing)
	if missing.Control != 0 || linkMeasurable(missing) {
		t.Fatalf("%+v", missing)
	}
}
