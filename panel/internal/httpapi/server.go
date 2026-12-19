package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/auth"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/certificates"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/nodes"
)

type Server struct {
	Auth              *auth.Store
	Client            control.Client
	Jobs              *Jobs
	Assets            http.Handler
	Demo              bool
	Nodes             *nodes.Hub
	Access            func() certificates.Status
	ReloadCertificate func() error
	gate              chan struct{}
	backupGate        chan struct{}
	security          security
}

func New(ctx context.Context, a *auth.Store, c control.Client, assets http.Handler, demo bool) *Server {
	s := &Server{Auth: a, Client: c, Jobs: NewJobs(ctx, c), Assets: assets, Demo: demo, gate: make(chan struct{}, 16), backupGate: make(chan struct{}, 1)}
	s.security.pending = map[string]pendingSecret{}
	if a.Recover == nil {
		a.Recover = s.recoverCode
	}
	return s
}
func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
func failure(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, data any) bool {
	return decodeLimit(w, r, data, 131072)
}
func decodeLimit(w http.ResponseWriter, r *http.Request, data any, limit int64) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		failure(w, 415, "use application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(data) != nil {
		failure(w, 400, "invalid request")
		return false
	}
	var next any
	if d.Decode(&next) != io.EOF {
		failure(w, 400, "one request required")
		return false
	}
	return true
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if r.URL.Path == "/metrics" {
		s.prometheus(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			failure(w, 405, "method not allowed")
			return
		}
		s.Assets.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		failure(w, 503, "panel busy")
		return
	}
	if r.URL.Path == "/api/session" && r.Method == "GET" {
		session, ok := s.Auth.Get(r)
		reply(w, 200, map[string]any{"authenticated": ok, "session": session, "demo": s.Demo})
		return
	}
	if r.Method != "GET" && !auth.OriginOK(r) {
		failure(w, 403, "same-origin request required")
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		var input struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Code     string `json:"code,omitempty"`
		}
		if !decode(w, r, &input) {
			return
		}
		if len(input.Username) > 40 || len(input.Password) > 72 || len(input.Code) > 32 {
			failure(w, 401, "invalid credentials")
			return
		}
		session, e := s.Auth.LoginWithCode(w, r, input.Username, input.Password, input.Code)
		if e != nil {
			loginFailure(w, e)
			return
		}
		reply(w, 200, map[string]any{"authenticated": true, "session": session, "demo": s.Demo})
		return
	}
	session, ok := s.Auth.Get(r)
	if !ok {
		failure(w, 401, "sign in to continue")
		return
	}
	if r.Method != "GET" && !auth.CSRFOK(r, session) {
		failure(w, 403, "invalid CSRF token")
		return
	}
	switch {
	case r.URL.Path == "/api/security" || strings.HasPrefix(r.URL.Path, "/api/security/"):
		s.securityRoutes(w, r, session)
	case r.URL.Path == "/api/update" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "panel-update"})
	case r.URL.Path == "/api/access" && r.Method == "GET":
		if s.Access != nil {
			reply(w, 200, s.Access())
		} else {
			reply(w, 200, certificates.Status{Protocol: "http"})
		}
	case r.URL.Path == "/api/access/reload" && r.Method == "POST":
		var input struct{}
		if !decodeLimit(w, r, &input, 1024) {
			return
		}
		if s.ReloadCertificate == nil {
			failure(w, 409, "certificate reload is available on the HTTPS panel only")
			return
		}
		if e := s.ReloadCertificate(); e != nil {
			failure(w, 409, "certificate reload failed; the previous certificate remains loaded; check the certificate files and public host")
			return
		}
		reply(w, 200, s.Access())
	case r.URL.Path == "/api/host/telemetry" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "host-telemetry"})
	case r.URL.Path == "/api/health" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "health"})
	case r.URL.Path == "/api/health/report" && r.Method == "GET":
		week, e1 := strconv.Atoi(r.URL.Query().Get("week"))
		start, e2 := strconv.Atoi(r.URL.Query().Get("week_start"))
		if e1 != nil || e2 != nil {
			failure(w, 400, "invalid report week")
			return
		}
		s.forward(w, r, control.Request{Action: "health-report", Health: control.HealthInput{Week: week, WeekStart: start}})
	case r.URL.Path == "/api/health/latency" && r.Method == "GET":
		q := r.URL.Query()
		s.forward(w, r, control.Request{Action: "health-latency", Health: control.HealthInput{Owner: q.Get("owner"), Target: q.Get("target"), Range: q.Get("range")}})
	case r.URL.Path == "/api/health/snat" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "health-snat", Health: control.HealthInput{Owner: r.URL.Query().Get("owner")}})
	case r.URL.Path == "/api/health/events" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "health-events"})
	case (r.URL.Path == "/api/health/active" || r.URL.Path == "/api/health/memory") && r.Method == "GET":
		action := "health-active"
		if r.URL.Path == "/api/health/memory" {
			action = "health-memory"
		}
		s.forward(w, r, control.Request{Action: action, Configuration: control.ConfigInput{ID: r.URL.Query().Get("owner"), Revision: r.URL.Query().Get("revision")}})
	case r.URL.Path == "/api/health/flows" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "health-flows", Health: control.HealthInput{Owner: r.URL.Query().Get("owner")}})
	case r.URL.Path == "/api/health/mtu" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "health-mtu", Health: control.HealthInput{Owner: r.URL.Query().Get("owner")}})
	case r.URL.Path == "/api/optimize" && r.Method == "GET":
		q := r.URL.Query()
		s.forward(w, r, control.Request{Action: "optimize", Optimize: control.OptimizeInput{Level: q.Get("level"), Goal: q.Get("goal")}})
	case r.URL.Path == "/api/optimize/plan" && r.Method == "GET":
		q := r.URL.Query()
		in := control.OptimizeInput{Groups: strings.Split(q.Get("groups"), ","), Level: q.Get("level"), Goal: q.Get("goal")}
		// Custom values arrive as repeated set=key=value.
		for _, pair := range q["set"] {
			key, value, ok := strings.Cut(pair, "=")
			if !ok {
				failure(w, 400, "custom values are key=value")
				return
			}
			if in.Set == nil {
				in.Set = map[string]string{}
			}
			in.Set[key] = value
		}
		s.forward(w, r, control.Request{Action: "optimize-plan", Optimize: in})
	case r.URL.Path == "/api/prometheus" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "prometheus-settings"})
	case r.URL.Path == "/api/snapshots" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "snapshots"})
	case r.URL.Path == "/api/history" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "history"})
	case r.URL.Path == "/api/gre/history" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "gre-history"})
	case r.URL.Path == "/api/reverse/history" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "reverse-history"})
	case r.URL.Path == "/api/reverse/settings" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "reverse-settings", Service: r.URL.Query().Get("id")})
	case r.URL.Path == "/api/reverse/peer" && r.Method == "POST":
		// Sends the shared token: a POST, so only this panel's own pages can ask.
		var input struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "reverse-peer", Service: input.ID})
	case r.URL.Path == "/api/history/review" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "history-review", History: control.HistoryInput{Point: r.URL.Query().Get("point")}})
	case r.URL.Path == "/api/health/quality" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "gre-quality", Health: control.HealthInput{Owner: r.URL.Query().Get("owner")}})
	case r.URL.Path == "/api/diagnose" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "diagnose", Health: control.HealthInput{Owner: r.URL.Query().Get("owner")}})
	case r.URL.Path == "/api/connection/path" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "connection-path", Health: control.HealthInput{Owner: r.URL.Query().Get("id")}})
	case r.URL.Path == "/api/notifications" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "notifications"})
	case r.URL.Path == "/api/notifications/read" && r.Method == "POST":
		var input control.NotifyInput
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "notifications-read", Notify: control.NotifyInput{IDs: input.IDs, All: input.All}})
	case r.URL.Path == "/api/notifications/clear" && r.Method == "POST":
		s.forward(w, r, control.Request{Action: "notifications-clear"})
	case r.URL.Path == "/api/dns" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "dns"})
	case r.URL.Path == "/api/firewall" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "firewall"})
	case r.URL.Path == "/api/addresses" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "addresses"})
	case r.URL.Path == "/api/dns/test" && r.Method == "POST":
		var input control.DNSInput
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "dns-test", DNS: control.DNSInput{Servers: input.Servers}})
	case r.URL.Path == "/api/dns/resolve" && r.Method == "GET":
		family, _ := strconv.Atoi(r.URL.Query().Get("family"))
		s.forward(w, r, control.Request{Action: "dns-resolve", DNS: control.DNSInput{Name: r.URL.Query().Get("name"), Family: family}})
	case r.URL.Path == "/api/order" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "ui-order"})
	case r.URL.Path == "/api/order" && r.Method == "POST":
		var input control.OrderInput
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "ui-order-save", Order: input})
	case r.URL.Path == "/api/changes/pending" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "change-pending"})
	case r.URL.Path == "/api/maintenance" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "maintenance"})
	case r.URL.Path == "/api/engines/releases" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "engine-releases"})
	case r.URL.Path == "/api/configuration/import/review" && r.Method == "POST":
		var input control.ImportInput
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "configuration-import-review", Import: input})
	case strings.HasPrefix(r.URL.Path, "/api/backups/"):
		s.backupRoutes(w, r)
	case r.URL.Path == "/api/configuration" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "configuration", Configuration: control.ConfigInput{ID: r.URL.Query().Get("id"), Revision: r.URL.Query().Get("revision")}})
	case r.URL.Path == "/api/configuration/review" && r.Method == "POST":
		var input control.ConfigInput
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "configuration-review", Configuration: input})
	case r.URL.Path == "/api/nodes" || strings.HasPrefix(r.URL.Path, "/api/nodes/"):
		s.nodeRoutes(w, r)
	case r.URL.Path == "/api/logout" && r.Method == "POST":
		s.Auth.Logout(w, r)
		reply(w, 200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/inventory" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "inventory"})
	case r.URL.Path == "/api/metrics" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "metrics"})
	case r.URL.Path == "/api/metrics/live" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "metrics-live"})
	case r.URL.Path == "/api/metrics/usage" && r.Method == "GET":
		zone, _ := strconv.Atoi(r.URL.Query().Get("zone"))
		s.forward(w, r, control.Request{Action: "metrics-usage", Usage: control.UsageInput{Range: r.URL.Query().Get("range"), Zone: zone}})
	case r.URL.Path == "/api/connection/test" && r.Method == "POST":
		var input control.ConnectionTest
		if !decode(w, r, &input) {
			return
		}
		s.forward(w, r, control.Request{Action: "connection-test", Test: input})
	case r.URL.Path == "/api/metrics/history" && r.Method == "GET":
		s.forward(w, r, control.Request{Action: "metrics-history", Traffic: control.TrafficChange{ID: r.URL.Query().Get("id")}})
	case strings.HasPrefix(r.URL.Path, "/api/jobs/") && r.Method == "GET":
		job, ok := s.Jobs.Get(strings.TrimPrefix(r.URL.Path, "/api/jobs/"))
		if !ok {
			failure(w, 404, "job not found")
			return
		}
		reply(w, 200, job)
	case r.URL.Path == "/api/operations" && r.Method == "POST":
		var request control.Request
		if !decode(w, r, &request) {
			return
		}
		if !control.PublicOperation(request.Action) {
			failure(w, 400, "unknown operation")
			return
		}
		job, e := s.Jobs.Start(request)
		if e != nil {
			failure(w, 409, e.Error())
			return
		}
		reply(w, 202, job)
	default:
		failure(w, 404, "not found")
	}
}
func (s *Server) forward(w http.ResponseWriter, r *http.Request, request control.Request) {
	data, e := s.Client.Do(r.Context(), request)
	if e != nil {
		failure(w, 502, e.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

// prometheus serves /metrics to a scraper with a bearer token. It needs no
// session; the broker checks the token against its stored hash and renders
// only aggregate health, traffic and host gauges.
func (s *Server) prometheus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" {
		failure(w, 405, "method not allowed")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		failure(w, 401, "bearer token required")
		return
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		failure(w, 503, "panel busy")
		return
	}
	data, e := s.Client.Do(r.Context(), control.Request{Action: "prometheus", Prometheus: control.PrometheusInput{Token: token}})
	if e != nil {
		if e.Error() == "unauthorized" {
			failure(w, 401, "unauthorized")
			return
		}
		failure(w, 502, "metrics unavailable")
		return
	}
	var text string
	if json.Unmarshal(data, &text) != nil {
		failure(w, 502, "metrics unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, text)
}
