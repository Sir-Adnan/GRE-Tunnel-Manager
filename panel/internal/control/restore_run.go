package control

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// A restore first saves everything turned off (one checked import), then turns
// on what was on in the source: engines, tunnels, forwards, traffic collection
// and panel settings, in that order. Every step keeps its own result, so one
// broken tunnel never hides or stops the others, and what failed or stayed
// off can be started again from the same list.

// Restore step states.
const (
	stepWaiting = "waiting"
	stepRunning = "running"
	stepOK      = "ok"
	stepFailed  = "failed"
	stepPaused  = "paused" // saved but left off by choice; can be turned on later
	stepOff     = "off"    // was off in the source, so it stays off
)

// RestoreStep is one line of a restore. Code names a known reason the panel
// translates; Detail is the engine's own message.
type RestoreStep struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Engine string `json:"engine,omitempty"`
	State  string `json:"state"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// RestoreRun is the progress and result of the last restore since the broker
// started.
type RestoreRun struct {
	Started  time.Time     `json:"started"`
	Ended    *time.Time    `json:"ended,omitempty"`
	Host     string        `json:"host"`
	Activate bool          `json:"activate"`
	Steps    []RestoreStep `json:"steps"`
}

type restoreProgress struct {
	mu  sync.Mutex
	run *RestoreRun
	// settings, pauses and collect are applied after the tunnels and forwards.
	settings *recoverySettings
	pauses   []string
	collect  *MetricsSettings
	// settle is how long a started service must survive; tests shorten it.
	settle time.Duration
}

func (p *restoreProgress) view() RestoreRun {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run == nil {
		return RestoreRun{Steps: []RestoreStep{}}
	}
	v := *p.run
	v.Steps = slices.Clone(v.Steps)
	return v
}

func (p *restoreProgress) set(kind, id, state, code, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run == nil {
		return
	}
	for i := range p.run.Steps {
		s := &p.run.Steps[i]
		if s.Kind == kind && s.ID == id {
			s.State, s.Code, s.Detail = state, code, truncate(strings.TrimSpace(detail), 300)
		}
	}
}

func (p *restoreProgress) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run != nil {
		now := time.Now().UTC()
		p.run.Ended = &now
	}
}

// pending lists the steps of one kind that still have to run.
func (p *restoreProgress) pending(kinds ...string) []RestoreStep {
	out := []RestoreStep{}
	for _, s := range p.view().Steps {
		if s.State == stepWaiting && oneOf(s.Kind, kinds...) {
			out = append(out, s)
		}
	}
	return out
}

// reverseEngines lists what one reverse tunnel needs installed.
func reverseEngines(r Reverse) []string {
	if r.Engine == "frp" && r.Transport == "wss" && r.Role == "entrance" {
		return []string{"frp", "haproxy"}
	}
	return []string{r.Engine}
}

// recoveryEngines lists the engines the items that were on need.
func recoveryEngines(d recoveryDocument) []string {
	need := map[string]bool{}
	for _, r := range d.Resources {
		if r.Reverse != nil && r.on() {
			for _, engine := range reverseEngines(*r.Reverse) {
				need[engine] = true
			}
		}
	}
	for _, c := range d.Connections {
		if c.Enabled {
			need[c.Engine] = true
		}
	}
	out := []string{}
	for _, engine := range []string{"nftables", "iptables", "haproxy", "realm", "frp", "rathole", "backhaul", "gost"} {
		if need[engine] {
			out = append(out, engine)
		}
	}
	return out
}

// missingEngines keeps the needed engines this server does not have.
func missingEngines(needed []string, components []Component) []string {
	out := []string{}
	for _, engine := range needed {
		if !slices.ContainsFunc(components, func(c Component) bool { return c.ID == engine && c.Installed }) {
			out = append(out, engine)
		}
	}
	return out
}

// newRestoreRun lists every step of a restore before the first change.
func newRestoreRun(d recoveryDocument, v BackupReview, in BackupInput, now time.Time) *RestoreRun {
	run := &RestoreRun{Started: now, Host: d.Host, Activate: in.Activate, Steps: []RestoreStep{{ID: "save", Kind: "save", State: stepRunning}}}
	waiting := func(on bool) string {
		switch {
		case !on:
			return stepOff
		case in.Activate:
			return stepWaiting
		}
		return stepPaused
	}
	for _, engine := range v.Engines {
		run.Steps = append(run.Steps, RestoreStep{ID: engine, Name: engine, Kind: "engine", Engine: engine, State: waiting(true)})
	}
	for _, kind := range []string{"gre", "reverse", "forward"} {
		for _, item := range v.Items {
			if item.Kind == kind {
				run.Steps = append(run.Steps, RestoreStep{ID: item.ID, Name: item.Name, Kind: kind, Engine: item.Engine, State: waiting(item.On)})
			}
		}
	}
	if in.IncludeTraffic && d.Traffic != nil {
		state := stepOK
		if d.Traffic.Settings.Enabled {
			state = waiting(true)
		}
		run.Steps = append(run.Steps, RestoreStep{ID: "traffic", Kind: "traffic", State: state})
	}
	if in.IncludeSettings && d.Settings != nil {
		run.Steps = append(run.Steps, RestoreStep{ID: "settings", Kind: "settings", State: waiting(true)})
	}
	return run
}

// ActivateRestore starts every step of the last restore that is still off or
// failed. The caller holds the broker's mutation lock.
func (m *Manager) ActivateRestore(ctx context.Context) (RestoreRun, error) {
	p := &m.restore
	p.mu.Lock()
	if p.run == nil || p.run.Steps[0].State != stepOK {
		p.mu.Unlock()
		return RestoreRun{}, errors.New("no restored setup is waiting; turn the items on from their own pages")
	}
	p.run.Activate, p.run.Ended = true, nil
	for i := range p.run.Steps {
		if s := &p.run.Steps[i]; s.State != stepOK && s.State != stepOff {
			s.State, s.Code, s.Detail = stepWaiting, "", ""
		}
	}
	p.mu.Unlock()
	m.activateRestore(ctx)
	return p.view(), nil
}

func (m *Manager) activateRestore(ctx context.Context) {
	p := &m.restore
	defer p.finish()
	missing := map[string]bool{}
	for _, step := range p.pending("engine") {
		p.set("engine", step.ID, stepRunning, "", "")
		install, cancel := context.WithTimeout(ctx, 4*time.Minute)
		out, e := m.call(install, "install", "", step.ID)
		cancel()
		if e != nil {
			missing[step.ID] = true
			p.set("engine", step.ID, stepFailed, "restoreEngineFailed", failureLine(out, e))
			continue
		}
		p.set("engine", step.ID, stepOK, "", "")
	}
	// A tunnel needs its engine; say so instead of starting a service that
	// can only fail.
	for _, step := range p.pending("reverse", "forward") {
		if missing[step.Engine] {
			p.set(step.Kind, step.ID, stepFailed, "restoreEngineMissing", "")
		}
	}
	m.startTunnels(ctx, "gre")
	m.startTunnels(ctx, "reverse")
	m.startForwards(ctx)
	if len(p.pending("traffic")) > 0 {
		p.set("traffic", "traffic", stepRunning, "", "")
		if e := m.restoreCollection(ctx); e != nil {
			p.set("traffic", "traffic", stepFailed, "", e.Error())
		} else {
			p.set("traffic", "traffic", stepOK, "", "")
		}
	}
	if len(p.pending("settings")) > 0 {
		p.set("settings", "settings", stepRunning, "", "")
		if e := m.restoreSettings(p.settings, true, time.Now().UTC()); e != nil {
			p.set("settings", "settings", stepFailed, "", e.Error())
		} else {
			p.set("settings", "settings", stepOK, "", "")
		}
	}
}

// startTunnels enables one stage of services, then checks together that they
// stayed up: an enabled relay may exit a moment after systemd started it.
func (m *Manager) startTunnels(ctx context.Context, kind string) {
	p := &m.restore
	started := []RestoreStep{}
	for _, step := range p.pending(kind) {
		if ctx.Err() != nil {
			p.set(kind, step.ID, stepFailed, "restoreTimeout", "")
			continue
		}
		p.set(kind, step.ID, stepRunning, "", "")
		out, e := m.Runner.Run(ctx, "systemctl", []string{"enable", "--now", step.ID}, "")
		if e != nil {
			p.set(kind, step.ID, stepFailed, "restoreStartFailed", m.serviceReason(ctx, step.ID, failureLine(out, e)))
			continue
		}
		started = append(started, step)
	}
	if len(started) == 0 {
		return
	}
	settle := p.settle
	if settle == 0 {
		settle = 2 * time.Second
	}
	select {
	case <-ctx.Done():
	case <-time.After(settle):
	}
	inventory, e := m.Inventory(ctx)
	for _, step := range started {
		i := slices.IndexFunc(inventory.Resources, func(r Resource) bool { return r.ID == step.ID })
		switch {
		case e != nil || i < 0:
			p.set(kind, step.ID, stepFailed, "restoreUnknown", "")
		case inventory.Resources[i].Status != "active":
			p.set(kind, step.ID, stepFailed, "restoreStopped", m.serviceReason(ctx, step.ID, ""))
		default:
			p.set(kind, step.ID, stepOK, "", "")
		}
	}
}

// startForwards enables the forwards in one change; when that is refused it
// goes one by one, so the refusal names the forward that caused it.
func (m *Manager) startForwards(ctx context.Context) {
	p := &m.restore
	steps := p.pending("forward")
	if len(steps) == 0 {
		return
	}
	for _, step := range steps {
		p.set("forward", step.ID, stepRunning, "", "")
	}
	enable := func(ids ...string) error {
		connections, _, e := m.state(ctx)
		if e != nil {
			return e
		}
		selected := []Selection{}
		for _, c := range connections {
			if slices.Contains(ids, c.ID) && !c.Enabled {
				selected = append(selected, Selection{ID: c.ID, Revision: c.Revision})
			}
		}
		if len(selected) == 0 {
			return nil
		}
		_, e = m.Execute(ctx, Request{Action: "enable", Selected: selected})
		return e
	}
	ids := []string{}
	for _, step := range steps {
		ids = append(ids, step.ID)
	}
	failed := map[string]string{}
	if e := enable(ids...); e != nil {
		for _, id := range ids {
			if ctx.Err() != nil {
				failed[id] = ctx.Err().Error()
			} else if len(ids) == 1 {
				failed[id] = failureLine("", e)
			} else if single := enable(id); single != nil {
				failed[id] = failureLine("", single)
			}
		}
	}
	inventory, e := m.Inventory(ctx)
	for _, id := range ids {
		i := slices.IndexFunc(inventory.Connections, func(c model.Connection) bool { return c.ID == id })
		switch {
		case failed[id] != "":
			p.set("forward", id, stepFailed, "restoreStartFailed", failed[id])
		case e != nil || i < 0:
			p.set("forward", id, stepFailed, "restoreUnknown", "")
		case !inventory.Connections[i].Enabled || oneOf(inventory.Connections[i].Status, "failed", "inactive"):
			p.set("forward", id, stepFailed, "restoreStopped", m.serviceReason(ctx, "gtm-"+id, ""))
		default:
			p.set("forward", id, stepOK, "", "")
		}
	}
}

// restoreCollection turns traffic collection back on, then the automatic
// quota pauses the import kept off.
func (m *Manager) restoreCollection(ctx context.Context) error {
	if m.Metrics == nil || m.restore.collect == nil {
		return errors.New("traffic collection is unavailable on this broker")
	}
	inventory, e := m.Inventory(ctx)
	if e != nil {
		return e
	}
	settings := *m.restore.collect
	settings.Enabled = true
	if _, e = m.Metrics.Configure(ctx, settings, inventory); e != nil {
		return e
	}
	return m.Metrics.resumePauses(m.restore.pauses)
}

// resumePauses sets the automatic pause of these quotas again.
func (m *Metrics) resumePauses(ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := cloneMetrics(m.view)
	for _, id := range ids {
		if p, ok := m.view.Policies[id]; ok && p.Limit > 0 && wanted(m.view.Settings.IDs, id) {
			p.StopOnLimit = true
			m.view.Policies[id] = p
		}
	}
	m.view.Revision++
	if e := m.save(); e != nil {
		m.view = previous
		return e
	}
	return nil
}

// serviceReason finds the newest line a service itself logged; systemd's own
// "Failed with result" lines say nothing about the cause.
func (m *Manager) serviceReason(ctx context.Context, unit, fallback string) string {
	out, e := m.Runner.Run(ctx, "journalctl", []string{"-u", unit, "-n", "20", "--no-pager", "--output=cat"}, "")
	if e != nil {
		return fallback
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.Contains(line, unit+".service") || strings.HasPrefix(line, "Started ") || strings.HasPrefix(line, "Starting ") || strings.HasPrefix(line, "Stopped ") {
			continue
		}
		return line
	}
	return fallback
}

var commandWrapper = regexp.MustCompile(`^operation failed: (?:exit status \d+|signal: \w+):?\s*`)

// failureLine is the last line a command printed, without the wrappers that
// only say that it failed.
func failureLine(out string, e error) string {
	text := strings.TrimSpace(out)
	if text == "" && e != nil {
		text = strings.TrimSpace(e.Error())
	}
	lines := strings.Split(text, "\n")
	line := commandWrapper.ReplaceAllString(strings.TrimSpace(lines[len(lines)-1]), "")
	return strings.TrimSpace(strings.TrimPrefix(line, "Error:"))
}
