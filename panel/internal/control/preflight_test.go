package control

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

func fakeProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "net"), 0700); e != nil {
		t.Fatal(e)
	}
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for name, body := range map[string]string{
		// sshd on 0.0.0.0:22, a local-only service on 127.0.0.1:53, and an
		// established connection that must be ignored.
		"tcp":  "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 501 1\n   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 502 1\n   2: 0100007F:1F90 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 503 1\n",
		"tcp6": "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 504 1\n",
		"udp":  "   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 505 1\n",
	} {
		if e := os.WriteFile(filepath.Join(root, "net", name), []byte(head+body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func TestProcAddress(t *testing.T) {
	a, port, ok := procAddress("0100007F:0050")
	if !ok || a != netip.MustParseAddr("127.0.0.1") || port != 80 {
		t.Fatal(a, port, ok)
	}
	if a, _, ok = procAddress("B80D01200000000000000000010000000:0050"); ok {
		t.Fatal("accepted a long address", a)
	}
	if a, _, ok = procAddress("B80D0120000000000000000001000000:0050"); !ok || a != netip.MustParseAddr("2001:db8::1") {
		t.Fatal(a, ok)
	}
}

func TestConnectionTestFindsTakenPorts(t *testing.T) {
	proc := fakeProc(t)
	inventory := Inventory{Connections: []model.Connection{{ID: "F000001", Name: "Reality", Engine: "haproxy", Bind: "0.0.0.0", Ports: "443", Protocol: "tcp", Enabled: true}, {ID: "F000002", Name: "Off", Engine: "haproxy", Bind: "0.0.0.0", Ports: "900", Protocol: "tcp"}}}
	find := func(c ConnectionTest) []PortConflict {
		p, e := c.plan()
		if e != nil {
			t.Fatal(e)
		}
		return c.conflicts(p, inventory, proc)
	}
	// A range over SSH, and a managed port reported once, by its name.
	if got := find(ConnectionTest{Engine: "nftables", Protocol: "tcp", Bind: "0.0.0.0", Ports: "20-30, 443"}); len(got) != 2 || got[0].Name != "Reality" || got[1].Port != 22 || got[1].Owner != "" {
		t.Fatal(got)
	}
	// Local-only listeners stop a relay on every address, not a kernel rule.
	if got := find(ConnectionTest{Engine: "haproxy", Protocol: "tcp", Bind: "0.0.0.0", Ports: "53"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := find(ConnectionTest{Engine: "nftables", Protocol: "tcp", Bind: "0.0.0.0", Ports: "53"}); len(got) != 0 {
		t.Fatal(got)
	}
	// The edited connection's own listener, a disabled one and the other
	// protocol are free.
	if got := find(ConnectionTest{ID: "F000001", Engine: "haproxy", Protocol: "tcp", Bind: "0.0.0.0", Ports: "443, 900, 5353"}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := find(ConnectionTest{Engine: "nftables", Protocol: "both", Bind: "0.0.0.0", Ports: "5353"}); len(got) != 1 || got[0].Protocol != "udp" {
		t.Fatal(got)
	}
}

type dialRecorder struct {
	mu    sync.Mutex
	kinds []string
}

func (d *dialRecorder) Probe(_ context.Context, t health.Target) health.Result {
	d.mu.Lock()
	d.kinds = append(d.kinds, t.Kind)
	d.mu.Unlock()
	if t.Port == 81 {
		return health.Result{Error: "refused"}
	}
	return health.Result{OK: true, RTT: 12}
}

func TestConnectionTestReachesDestinationsAndValidates(t *testing.T) {
	c := ConnectionTest{Protocol: "tcp", Targets: []TestTarget{{"198.51.100.2", 443}, {"198.51.100.2", 81}}}
	got := c.reach(context.Background(), &dialRecorder{})
	if !got[0].OK || got[0].RTT == nil || got[1].OK || got[1].Error != "refused" {
		t.Fatal(got)
	}
	d := &dialRecorder{}
	if got = (ConnectionTest{Protocol: "udp", Targets: []TestTarget{{"198.51.100.2", 443}}}).reach(context.Background(), d); got[0].Kind != "ping" || d.kinds[0] != health.KindICMP {
		t.Fatal(got, d.kinds)
	}
	for _, bad := range []ConnectionTest{{Protocol: "sctp"}, {Protocol: "tcp", ID: "../x"}, {Protocol: "tcp", Ports: "80", Bind: "host"}, {Protocol: "tcp", Targets: []TestTarget{{"example.com", 443}}}, {Protocol: "tcp", Targets: []TestTarget{{"0.0.0.0", 443}}}, {Protocol: "tcp", Targets: make([]TestTarget, testTargets+1)}} {
		if _, e := bad.plan(); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}
