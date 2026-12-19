package control

import (
	"context"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"strings"
	"testing"
)

func TestEngineCheckMetadata(t *testing.T) {
	s, l := upstreamVersions("haproxy", `<tr>(LTS)<a href="/download/3.4/src/haproxy-3.4.10.tar.gz"></tr><tr><a href="/download/3.6/src/haproxy-3.6.0-dev1.tar.gz"></tr><tr><a href="/download/3.5/src/haproxy-3.5.1.tar.gz"></tr>`)
	if s != "3.5.1" || l != "3.4.10" {
		t.Fatal(s, l)
	}
	s, _ = upstreamVersions("nftables", `href="files/nftables-1.1.10.tar.xz" href="files/nftables-1.1.9.tar.xz" href="files/iptables-2.0.0.tar.xz"`)
	if s != "1.1.10" {
		t.Fatal(s)
	}
	digest := strings.Repeat("a", 64)
	h := parseEngineHistory("frp\t0.71.1\t1777777777\t" + digest + "\nrealm\tbad\t1777777777\t" + digest)
	if len(h) != 1 || h["frp"].Previous != "0.71.1" {
		t.Fatal(h)
	}
	units := parseEngineUnits("Id=gtm-F000001.service\nCPUUsageNSec=50000000\nMemoryCurrent=18446744073709551615\nNRestarts=0\n\nId=ssh.service")
	if len(units) != 1 || units[0].Memory != nil || *units[0].CPU != 50000000 || *units[0].Restarts != 0 {
		t.Fatal(units)
	}
	for _, id := range []string{"../frp", "iptables", "haproxy", "nftables"} {
		if _, e := (&Manager{Runner: &fakeRunner{}}).Execute(context.Background(), Request{Action: "engine-rollback", Components: []string{id}, EngineRevision: digest}); e == nil {
			t.Fatal(id)
		}
	}
}
func TestGreInnerCheck(t *testing.T) {
	id := "gre-tun-100"
	inv := Inventory{Resources: []Resource{{ID: id, Engine: "gre", Peer: "10.0.100.1", Remote: "192.0.2.1"}}}
	s := health.Defaults()
	c := health.Check{Method: "tcp", Port: 2053}
	s = s.WithCheck(id, c)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	got := monitoredTargets(inv, s)
	if len(got) != 2 || got[0].Kind != "service" || got[1].Key != id+"|tcp|10.0.100.1|2053" || got[1].Address != "10.0.100.1" {
		t.Fatal(got)
	}
	if monitoredTargets(inv, s.WithCheck(id, health.Check{Method: "auto"}))[1].Kind != "icmp" {
		t.Fatal("default changed")
	}
	for _, c := range []health.Check{{Method: "tcp"}, {Method: "tcp", Port: 65536}, {Method: "https", Port: 443}, {Method: "passive"}} {
		if s.WithCheck(id, c).Validate() == nil {
			t.Fatal(c)
		}
	}
}
func TestFrpAdvancedRecovery(t *testing.T) {
	r, e := recoveryReverse("gtm-frp-destination-lab", `serverAddr = "192.0.2.11"
serverPort = 7000
transport.protocol = "tcp"
transport.wireProtocol = "v2"
auth.token = "abcdef0123456789abcdef0123456789"
metricsServer.addr = "127.0.0.1"
metricsServer.port = 8990
metricsServer.pprofEnable = false
[[proxies]]
name = "lab"
type = "udp"
localIP = "127.0.0.1"
localPort = 3333
remotePort = 4444`, "")
	if e != nil || r.MetricsPort != 8990 || r.Wire != "v2" {
		t.Fatal(e)
	}
	line, e := r.Input()
	if e != nil || !strings.Contains(line, "\tv2:8990\t") {
		t.Fatal(e)
	}
	for _, port := range []int{-1, 22, 3333, 4444, 7000, 65536} {
		r.MetricsPort = port
		if _, e = r.Input(); e == nil {
			t.Fatal(port)
		}
	}
	r.MetricsPort = 0
	r.Role = "entrance"
	if _, e = r.Input(); e == nil {
		t.Fatal("client setting on server")
	}
}
