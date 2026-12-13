package control

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// DiagnoseCheck is one step of the guided check. Status is ok, warn, fail
// or info; the panel translates Key and suggests a fix.
type DiagnoseCheck struct {
	Key    string   `json:"key"`
	Status string   `json:"status"`
	Detail string   `json:"detail,omitempty"`
	RTT    *float64 `json:"rtt_ms,omitempty"`
}

// DiagnoseReport answers "why is this down" for one owner. Status is the
// worst check; Outage is the newest recorded outage when Health is on.
type DiagnoseReport struct {
	Owner  string          `json:"owner"`
	Time   time.Time       `json:"time"`
	Status string          `json:"status"`
	Checks []DiagnoseCheck `json:"checks"`
	Outage *health.Outage  `json:"outage,omitempty"`
}

var statusRank = map[string]int{"ok": 0, "info": 0, "warn": 1, "fail": 2}

func worst(checks []DiagnoseCheck) string {
	out := "ok"
	for _, c := range checks {
		if statusRank[c.Status] > statusRank[out] {
			out = c.Status
		}
	}
	return out
}

type diagnoseProbe struct {
	kind, address, key string
	port               int
}

func parseDiagnosis(out string) ([]DiagnoseCheck, []diagnoseProbe) {
	checks, probes := []DiagnoseCheck{}, []diagnoseProbe{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) == 4 && f[0] == "check" && oneOf(f[2], "ok", "warn", "fail", "info"):
			checks = append(checks, DiagnoseCheck{Key: f[1], Status: f[2], Detail: f[3]})
		case len(f) == 5 && f[0] == "probe" && len(probes) < 10:
			port, _ := strconv.Atoi(f[3])
			probes = append(probes, diagnoseProbe{kind: f[1], address: f[2], port: port, key: f[4]})
		}
	}
	return checks, probes
}

// diagnose runs the read-only Bash checks, then probes the listed
// endpoints from this server. UDP has no reliable probe: its destinations
// get a ping instead, reported as such.
func (m *Manager) diagnose(ctx context.Context, owner string) (DiagnoseReport, error) {
	if !model.IDPattern.MatchString(owner) && !greID.MatchString(owner) {
		return DiagnoseReport{}, errors.New("diagnosis supports connections and GRE tunnels")
	}
	out, e := m.call(ctx, "diagnose", "", owner)
	if e != nil {
		return DiagnoseReport{}, e
	}
	checks, probes := parseDiagnosis(out)
	targets := make([]health.Target, len(probes))
	for i, p := range probes {
		t := health.Target{Key: strconv.Itoa(i), Owner: owner, Kind: health.KindTCP, Address: p.address, Port: p.port}
		if p.kind != "tcp" {
			t.Kind, t.Port = health.KindICMP, 0
		}
		targets[i] = t
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	results := health.Run(probeCtx, health.NetProber{Timeout: 3 * time.Second}, targets, 4)
	cancel()
	for i, p := range probes {
		r := results[strconv.Itoa(i)]
		c := DiagnoseCheck{Key: p.key, Status: "ok", Detail: targets[i].Endpoint()}
		if p.kind == "udp" {
			c.Key, c.Detail = p.key+"-ping", p.address
		}
		if r.OK {
			rtt := r.RTT
			c.RTT = &rtt
		} else {
			c.Status = "fail"
			if r.Error != "" {
				c.Detail += " · " + r.Error
			}
		}
		// A destination behind UDP may simply not answer pings.
		if p.kind == "udp" && !r.OK {
			c.Status = "warn"
		}
		checks = append(checks, c)
	}
	checks = append(checks, m.lossChecks(ctx, owner, targets, results)...)
	report := DiagnoseReport{Owner: owner, Time: time.Now().UTC(), Checks: checks, Status: worst(checks)}
	if m.Ops != nil {
		view := m.Ops.Health.View(time.Now().UTC(), time.UTC)
		for i := range view.Outages {
			if view.Outages[i].Owner == owner {
				o := view.Outages[i]
				report.Outage = &o
				break
			}
		}
	}
	return report, nil
}

// A short check that succeeds says little about a path that loses one packet
// in ten, so the diagnosis also counts packets.
const (
	lossTries   = 8
	lossTargets = 6
)

// lossChecks measures packet loss to the destinations that answered and to
// this server's gateway, and adds what Health saw in the last hour. They are
// the figures the Health page grades a path by, so both give one answer.
func (m *Manager) lossChecks(ctx context.Context, owner string, targets []health.Target, results map[string]health.Result) []DiagnoseCheck {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tries := []health.Target{}
	for _, t := range targets {
		if results[t.Key].OK && len(tries) < lossTargets {
			tries = append(tries, t)
		}
	}
	var line health.LineSample
	var lined bool
	var wait sync.WaitGroup
	if m.Ops != nil && m.Ops.line != nil {
		wait.Go(func() { line, lined = m.Ops.line.Sample(ctx, time.Now().UTC()) })
	}
	sent, lost := countLoss(ctx, health.NetProber{Timeout: 3 * time.Second, Burst: lossTries}, tries)
	wait.Wait()
	var quality *health.Quality
	var hour *health.LineView
	if m.Ops != nil {
		view := m.Ops.Health.View(time.Now().UTC(), time.UTC)
		hour = view.Line
		for _, o := range view.Owners {
			if o.Owner == owner {
				quality = o.Quality
			}
		}
	}
	if !lined {
		line = health.LineSample{}
	}
	return lossResult(sent, lost, quality, line, hour)
}

// countLoss sends a burst to every target at once. Pings come as one burst; a
// TCP destination gets separate connections, closed before any data.
func countLoss(ctx context.Context, p health.Prober, targets []health.Target) (sent, lost int) {
	tries := []health.Target{}
	for _, t := range targets {
		n := 1
		if t.Kind == health.KindTCP {
			n = lossTries
		}
		for i := range n {
			next := t
			next.Key = fmt.Sprintf("%s/%d", t.Key, i)
			tries = append(tries, next)
		}
	}
	for _, r := range health.Run(ctx, p, tries, 2*lossTries) {
		// An unanswered try counts as one lost packet.
		a, b := max(1, r.Sent), r.Lost
		if !r.OK {
			b = a
		}
		sent, lost = sent+a, lost+b
	}
	return sent, lost
}

// lossResult turns the counts into checks. The last hour decides together with
// the count of this moment: a short look can miss what an hour shows.
func lossResult(sent, lost int, hour *health.Quality, line health.LineSample, lineHour *health.LineView) []DiagnoseCheck {
	checks := []DiagnoseCheck{}
	if sent > 0 || hour != nil {
		c := DiagnoseCheck{Key: "loss", Status: "ok"}
		parts := []string{}
		if sent > 0 {
			parts = append(parts, fmt.Sprintf("%d/%d", lost, sent))
		}
		if hour != nil {
			parts = append(parts, fmt.Sprintf("1h %s%%", strconv.FormatFloat(hour.Loss, 'f', -1, 64)))
		}
		if health.Lossy(sent, lost) || hour != nil && hour.Checks >= 10 && health.Lossy(hour.Checks, int(math.Round(hour.Loss*float64(hour.Checks)/100))) {
			c.Status = "warn"
		}
		c.Detail = strings.Join(parts, " · ")
		checks = append(checks, c)
	}
	if line.RTT != nil {
		c := DiagnoseCheck{Key: "gateway", Status: "ok", Detail: fmt.Sprintf("%s · %d/%d", line.Gateway, line.Lost, line.Sent), RTT: line.RTT}
		if health.Lossy(line.Sent, line.Lost) {
			c.Status = "warn"
		}
		if lineHour != nil && lineHour.Gateway == line.Gateway && lineHour.Loss != nil {
			c.Detail += fmt.Sprintf(" · 1h %s%%", strconv.FormatFloat(*lineHour.Loss, 'f', -1, 64))
			if health.Lossy(lineHour.Sent, int(math.Round(*lineHour.Loss*float64(lineHour.Sent)/100))) {
				c.Status = "warn"
			}
		}
		checks = append(checks, c)
	}
	if hour != nil && hour.Jitter != nil && *hour.Jitter > 20 {
		checks = append(checks, DiagnoseCheck{Key: "jitter", Status: "warn", Detail: fmt.Sprintf("1h ±%s ms", strconv.FormatFloat(*hour.Jitter, 'f', -1, 64))})
	}
	return checks
}
