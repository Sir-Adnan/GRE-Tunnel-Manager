package health

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Check overrides one forward or the inner peer probe of a GRE tunnel. Only the configured destination IP is dialed.
// Name optionally supplies the HTTP host and certificate identity, never a URL.
type Check struct {
	Method string `json:"method"`
	Port   int    `json:"port,omitempty"`
	Name   string `json:"name,omitempty"`
}

const (
	KindTLS     = "tls"
	KindHTTP    = "http"
	KindHTTPS   = "https"
	KindPassive = "passive"
	Hybrid      = "hybrid"
)

var dnsLabel = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

func (c Check) Validate() error {
	invalid := errors.New("invalid health check method, port or server name")
	if c.Port < 0 || c.Port > 65535 {
		return invalid
	}
	switch c.Method {
	case "auto", KindICMP, KindPassive, Hybrid:
		if c.Port != 0 || c.Name != "" {
			return invalid
		}
	case KindTCP:
		if c.Name != "" {
			return invalid
		}
	case KindTLS, KindHTTP, KindHTTPS:
		if c.Name != "" {
			if len(c.Name) > 253 {
				return invalid
			}
			for _, label := range strings.Split(c.Name, ".") {
				if !dnsLabel.MatchString(label) {
					return invalid
				}
			}
		}
	default:
		return invalid
	}
	return nil
}

// WithCheck is copy-on-write. The old map may still be in use by a probe round.
func (s Settings) WithCheck(id string, c Check) Settings {
	s.Checks = maps.Clone(s.Checks)
	if c.Method == "auto" {
		delete(s.Checks, id)
		return s
	}
	if s.Checks == nil {
		s.Checks = map[string]Check{}
	}
	s.Checks[id] = c
	return s
}

func (s Settings) validateChecks() error {
	if len(s.Checks) > MaxOwners {
		return errors.New("too many health check overrides")
	}
	for id, c := range s.Checks {
		if strings.HasPrefix(id, "gre-tun-") && ownerID.MatchString(id) {
			if c.Method != KindTCP || c.Port < 1 {
				return errors.New("GRE requires an inner TCP service port")
			}
		} else if !forwardID.MatchString(id) {
			return errors.New("invalid health check owner")
		}
		if err := c.Validate(); err != nil {
			return err
		}
	}
	for _, id := range s.Failover {
		if s.Checks[id].Method == KindPassive {
			return errors.New("passive observation cannot trigger failover")
		}
	}
	return nil
}

// One bounded handshake or HEAD /. No redirect, proxy, arbitrary path, cookies,
// custom headers, response body processing or unverified certificates.
func applicationProbe(ctx context.Context, addr netip.Addr, t Target) Result {
	return probeWithRoots(ctx, addr, t, nil)
}
func probeWithRoots(ctx context.Context, addr netip.Addr, t Target, roots *x509.CertPool) Result {
	check := Check{Method: t.Kind, Port: t.Port, Name: t.ServerName}
	if check.Validate() != nil || t.Port == 0 {
		return Result{Error: "invalid check"}
	}
	start := time.Now()
	endpoint := netip.AddrPortFrom(addr.Unmap(), uint16(t.Port)).String()
	name := t.ServerName
	if name == "" {
		name = addr.Unmap().String()
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12}
	if t.Kind == KindTLS {
		conn, e := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", endpoint)
		if e != nil {
			return Result{Error: classify(e)}
		}
		_ = conn.Close()
	} else {
		tr := &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
			TLSClientConfig: cfg,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", endpoint)
			},
		}
		host := net.JoinHostPort(name, strconv.Itoa(t.Port))
		req, e := http.NewRequestWithContext(ctx, http.MethodHead, t.Kind+"://"+host+"/", nil)
		if e != nil {
			return Result{Error: "invalid check"}
		}
		res, e := tr.RoundTrip(req)
		if e != nil {
			return Result{Error: classify(e)}
		}
		_ = res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode >= 400 {
			return Result{Error: "HTTP " + strconv.Itoa(res.StatusCode)}
		}
	}
	return Result{OK: true, RTT: float64(time.Since(start).Microseconds()) / 1000}
}
