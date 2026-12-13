package nodes

import (
	"crypto/ecdh"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// reversePairFixture is a local entrance and a remote destination whose
// Agent reports version.
func reversePairFixture(t *testing.T, version, kind, transport, protocol string) (*fixture, PairRequest) {
	t.Helper()
	f, in, id := pairFixture(t)
	r := sample(t)
	r.Version = version
	r.Capabilities = []string{"inventory.read", control.NodeOperationCapability}
	if e := send(t, f, id, r); e != nil {
		t.Fatal(e)
	}
	in.Destination.Revision = f.h.Views().Nodes[0].Revision
	in.Kind, in.GREID, in.MTU = kind, 0, 0
	in.ControlPort, in.PublicPort, in.LocalIP, in.LocalPort = 7000, 443, "127.0.0.1", 8443
	in.Protocol, in.Transport = protocol, transport
	return f, in
}

func pairSpecs(t *testing.T, f *fixture, in PairRequest) (control.Reverse, control.Reverse) {
	t.Helper()
	a := workFor(t, f.h, "local", nil)
	b := workFor(t, f.h, in.Destination.ID, nil)
	if a.Task == nil || b.Task == nil {
		t.Fatal("no prepare tasks")
	}
	for _, task := range []*control.NodeTask{a.Task, b.Task} {
		if task.Spec.Kind != in.Kind || task.Spec.Validate() != nil {
			t.Fatal(task.Spec)
		}
	}
	return a.Task.Spec.Reverse, b.Task.Spec.Reverse
}

func TestPairEveryReverseEngine(t *testing.T) {
	cases := [][3]string{{"backhaul", "tcp", "both"}, {"backhaul", "wssmux", "tcp"}, {"gost", "mwss", "both"}, {"gost", "grpc", "udp"}, {"rathole", "plain", "tcp"}, {"rathole", "websocket", "both"}, {"frp", "quic", "tcp"}}
	for _, c := range cases {
		f, in := reversePairFixture(t, "1.8.0", c[0], c[1], c[2])
		if _, e := f.h.CreatePair(in); e != nil {
			t.Fatal(c, e)
		}
		a, b := pairSpecs(t, f, in)
		if a.Role != "entrance" || b.Role != "destination" || a.Token != b.Token || a.Transport != c[1] || b.Host != "192.0.2.1" || a.Key != "" || b.Key != "" {
			t.Fatal(c, a, b)
		}
		if got := (control.NodeSpec{Kind: in.Kind, Reverse: a}).Service(); got != "gtm-"+c[0]+"-entrance-"+a.Name {
			t.Fatal(got)
		}
	}
}

func TestPairRatholeNoiseKeysMatch(t *testing.T) {
	f, in := reversePairFixture(t, "1.8.0", "rathole", "noise", "tcp")
	if _, e := f.h.CreatePair(in); e != nil {
		t.Fatal(e)
	}
	a, b := pairSpecs(t, f, in)
	raw, e := base64.StdEncoding.DecodeString(a.Key)
	if e != nil {
		t.Fatal(e)
	}
	private, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil || base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()) != b.Key || a.Certificate != "" {
		t.Fatal("the destination must get the public half of the entrance key")
	}
}

func TestPairRatholeTLSSendsCertificateAndKeepsKeyAtEntrance(t *testing.T) {
	for _, transport := range []string{"tls", "wss"} {
		f, in := reversePairFixture(t, "1.8.0", "rathole", transport, "both")
		if _, e := f.h.CreatePair(in); e != nil {
			t.Fatal(e)
		}
		a, b := pairSpecs(t, f, in)
		if a.Certificate == "" || a.Certificate != b.Certificate || a.Key == "" || b.Key != "" {
			t.Fatal("certificate on both ends, key on the entrance only")
		}
		if _, e := a.Input(); e != nil {
			t.Fatal(e)
		}
		if _, e := b.Input(); e != nil {
			t.Fatal(e)
		}
	}
}

func TestPairReverseNeedsCurrentAgents(t *testing.T) {
	f, in := reversePairFixture(t, "1.7.1", "gost", "tcp", "tcp")
	if _, e := f.h.CreatePair(in); e == nil || !strings.Contains(e.Error(), "1.8.0") {
		t.Fatal("an older Agent must be refused before queueing", e)
	}
	// FRP pairs keep working with older Agents.
	in.Kind, in.Transport = "frp", "tcp"
	if _, e := f.h.CreatePair(in); e != nil {
		t.Fatal(e)
	}
	// Settings an engine cannot use are refused, not silently changed.
	g, bad := reversePairFixture(t, "1.8.0", "backhaul", "ws", "udp")
	if _, e := g.h.CreatePair(bad); e == nil {
		t.Fatal("Backhaul WebSocket cannot carry UDP")
	}
	bad.Transport, bad.Protocol, bad.ID = "tcp", "tcp", strings.Repeat("d", 32)
	bad.LocalIP = "2001:db8::1"
	if _, e := g.h.CreatePair(bad); e == nil {
		t.Fatal("Backhaul 0.7.2 cannot reach an IPv6 service")
	}
}

func TestTunnelNamesReadLikeTheirServer(t *testing.T) {
	id := strings.Repeat("ab", 16)
	for name, want := range map[string]string{
		"fra-exit":               "fra-exit-ababab",
		"Germany #1 (Frankfurt)": "Germany-1-Frankfurt-ababab",
		"سرور آلمان":             "pair-ababab",
		strings.Repeat("x", 64):  strings.Repeat("x", 24) + "-ababab",
		"-- ":                    "pair-ababab",
	} {
		got := tunnelName(name, id)
		r := control.Reverse{Engine: "gost", Name: got, Role: "entrance", Host: "192.0.2.1", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 443, Protocol: "tcp", Transport: "tcp", Token: strings.Repeat("a", 64)}
		if _, e := r.Input(); got != want || e != nil {
			t.Fatal(name, got, e)
		}
	}
}
