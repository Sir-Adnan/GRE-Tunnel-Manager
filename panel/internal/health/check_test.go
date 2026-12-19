package health

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckSettingsAndPassive(t *testing.T) {
	s := Defaults()
	for _, c := range []Check{{Method: "post"}, {Method: KindTCP, Port: -1}, {Method: KindHTTPS, Name: "localhost:8080"}, {Method: KindTLS, Name: "a\r\nx"}, {Method: KindICMP, Port: 443}, {Method: KindHTTP, Name: strings.Repeat("x", 64)}} {
		if s.WithCheck("F000001", c).Validate() == nil {
			t.Fatal(c)
		}
	}
	next := s.WithCheck("F000001", Check{Method: KindPassive})
	reset := next.WithCheck("F000001", Check{Method: "auto"})
	if len(s.Checks) != 0 || len(next.Checks) != 1 || len(reset.Checks) != 0 {
		t.Fatal("mutated active settings")
	}
	next.Failover = []string{"F000001"}
	if next.Validate() == nil {
		t.Fatal("passive failover")
	}
	n := New()
	now := time.Now()
	v := Target{Owner: "F000001", Key: "example", Kind: KindPassive}
	for _, state := range []string{"unknown", "one", "both", "idle"} {
		v.Activity = state
		n.Record(now, []Target{v}, nil, nil)
		st := n.data.Targets[v.Key]
		if (st.Status == StatusUp) != (state == "both") || st.RTT != nil || st.Fails != 0 || len(st.Recent) != 0 || len(n.data.Outages) != 0 {
			t.Fatal(st)
		}
	}
}

func TestBoundedHTTPCheck(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.RequestURI != "/" || !strings.HasPrefix(r.Host, "test.invalid:") {
			t.Errorf("unexpected request %q %q %q", r.Method, r.RequestURI, r.Host)
		}
		if hits.Add(1) == 1 {
			w.Header().Set("Location", "http://example.invalid/")
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(503)
	}))
	defer server.Close()
	target := Target{Kind: KindHTTP, Address: "127.0.0.1", Port: server.Listener.Addr().(*net.TCPAddr).Port, ServerName: "test.invalid"}
	p := NetProber{}
	if r := p.Probe(context.Background(), target); !r.OK || hits.Load() != 1 {
		t.Fatal(r)
	}
	if r := p.Probe(context.Background(), target); r.OK || r.Error != "HTTP 503" {
		t.Fatal(r)
	}
	target.ServerName = "invalid/path"
	if r := p.Probe(context.Background(), target); r.OK || hits.Load() != 2 {
		t.Fatal(r)
	}
}

func TestVerifiedApplicationChecks(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, kind := range []string{KindTLS, KindHTTPS} {
		target := Target{Kind: kind, Address: "127.0.0.1", Port: srv.Listener.Addr().(*net.TCPAddr).Port}
		if r := probeWithRoots(ctx, netip.MustParseAddr(target.Address), target, roots); !r.OK {
			t.Fatal(kind, r)
		}
		target.ServerName = "wrong.invalid"
		if r := probeWithRoots(ctx, netip.MustParseAddr(target.Address), target, roots); r.OK {
			t.Fatal("identity ignored")
		}
	}
}
