package control

import (
	"strings"
	"testing"
	"time"
)

func TestRatholeTLSCertificateBindsNameAndKey(t *testing.T) {
	cert, key, e := NewRatholeCertificate("pair-Ab_c", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if RatholeHostname("pair-Ab_c") != "pair-ab-c" {
		t.Fatal(RatholeHostname("pair-Ab_c"))
	}
	r := Reverse{Engine: "rathole", Name: "pair-Ab_c", Role: "entrance", Host: "192.0.2.1", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Transport: "tls", Token: strings.Repeat("a", 32), Certificate: cert, Key: key}
	if e := ratholeTLS(r); e != nil {
		t.Fatal(e)
	}
	in, e := r.Input()
	if e != nil || !strings.Contains(in, "\ttls\t") || !strings.Contains(in, cert) {
		t.Fatal(in, e)
	}
	other, otherKey, _ := NewRatholeCertificate("pair-ab-c", time.Now())
	for name, bad := range map[string]Reverse{
		"another tunnel's name":               func() Reverse { x := r; x.Name = "other"; return x }(),
		"a key that is not the certificate's": func() Reverse { x := r; x.Key = otherKey; return x }(),
		"no certificate":                      func() Reverse { x := r; x.Certificate = ""; return x }(),
		"a key on the destination":            func() Reverse { x := r; x.Role = "destination"; return x }(),
		"text instead of DER":                 func() Reverse { x := r; x.Certificate = strings.Repeat("A", 64); return x }(),
	} {
		if ratholeTLS(bad) == nil {
			t.Fatal("accepted " + name)
		}
	}
	d := r
	d.Role, d.Key, d.Certificate = "destination", "", other
	if e := ratholeTLS(d); e != nil {
		t.Fatal("hostnames compare case-insensitively", e)
	}
	// Non-TLS rathole drops certificate material instead of passing it on.
	p := r
	p.Transport = "plain"
	if in, _ := p.Input(); strings.Contains(in, cert) || strings.Contains(in, key) {
		t.Fatal("plain rathole must not carry TLS material")
	}
}

func TestNodeSpecReverseEngines(t *testing.T) {
	base := Reverse{Name: "pair-0123456789abcdef", Role: "entrance", Host: "192.0.2.1", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Token: strings.Repeat("a", 64)}
	ok := map[string]string{"backhaul": "wssmux", "gost": "mwss", "frp": "quic", "rathole": "plain"}
	for engine, transport := range ok {
		r := base
		r.Engine, r.Transport = engine, transport
		if engine == "frp" {
			r.Group, r.Mux = r.Name, true
		}
		s := NodeSpec{Kind: engine, Reverse: r}
		if e := s.Validate(); e != nil {
			t.Fatal(engine, e)
		}
		if s.Service() != "gtm-"+engine+"-entrance-"+r.Name {
			t.Fatal(s.Service())
		}
	}
	for name, s := range map[string]NodeSpec{
		"kind differs from engine":        {Kind: "gost", Reverse: func() Reverse { r := base; r.Engine, r.Transport = "backhaul", "tcp"; return r }()},
		"FRP WSS needs local paths":       {Kind: "frp", Reverse: func() Reverse { r := base; r.Engine, r.Transport = "frp", "wss"; return r }()},
		"unknown GOST transport":          {Kind: "gost", Reverse: func() Reverse { r := base; r.Engine, r.Transport = "gost", "ssh"; return r }()},
		"Backhaul with a key":             {Kind: "backhaul", Reverse: func() Reverse { r := base; r.Engine, r.Transport, r.Key = "backhaul", "tcp", "x"; return r }()},
		"rathole TLS without certificate": {Kind: "rathole", Reverse: func() Reverse { r := base; r.Engine, r.Transport = "rathole", "tls"; return r }()},
		"plain rathole with a key":        {Kind: "rathole", Reverse: func() Reverse { r := base; r.Engine, r.Transport, r.Key = "rathole", "plain", "x"; return r }()},
	} {
		if s.Validate() == nil {
			t.Fatal("accepted " + name)
		}
	}
}

func TestNodeTaskReverseUsesItsOperations(t *testing.T) {
	x, r, now := newNodeExecutor(t)
	task := nodeTestTask(*now)
	task.Spec = NodeSpec{Kind: "gost", Reverse: Reverse{Engine: "gost", Name: "pair-0123456789abcdef", Role: "entrance", Host: "192.0.2.1", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp", Transport: "tcp", Token: strings.Repeat("a", 64)}}
	p := executeNode(t, x, task)
	task.Stage, task.Revision = "apply", p.Revision
	if a := executeNode(t, x, task); a.State != "applied" {
		t.Fatal(a)
	}
	if strings.Join(r.calls, ",") != "pair-check-reverse,pair-apply-reverse" {
		t.Fatal(r.calls)
	}
}

func TestRatholeTLSConfigViewAndBackupParse(t *testing.T) {
	server := `[server]
bind_addr = "192.0.2.1:7000"

[server.transport]
type = "websocket"

[server.transport.tcp]
nodelay = true
keepalive_secs = 20
keepalive_interval = 8

[server.transport.websocket]
tls = true

[server.transport.tls]
pkcs12 = "/etc/gre-manager/gtm-rathole-entrance-pair-x.p12"
pkcs12_password = "abcdefghijklmnopqrstuvwx"

[server.services."pair-x_tcp"]
type = "tcp"
token = "abcdefghijklmnopqrstuvwx"
bind_addr = "192.0.2.1:443"
`
	view, e := redactReverse(server)
	if e != nil || strings.Contains(view, "abcdefghijklmnopqrstuvwx") || !strings.Contains(view, "pkcs12 = ") {
		t.Fatal(view, e)
	}
	r, e := recoveryReverse("gtm-rathole-entrance-pair-x", server, "")
	if e != nil || r.Transport != "wss" || r.Public != 443 || r.Control != 7000 {
		t.Fatal(r, e)
	}
	r, e = recoveryReverse("gtm-rathole-entrance-pair-x", strings.Replace(strings.Replace(server, `type = "websocket"`, `type = "tls"`, 1), "[server.transport.websocket]\ntls = true\n", "", 1), "")
	if e != nil || r.Transport != "tls" {
		t.Fatal(r, e)
	}
}
