//go:build linux

package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/maintenance"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// restoreRunner answers systemd, engine installation and forward enabling;
// the import itself still runs the real Bash engine.
type restoreRunner struct {
	recoveryTestRunner
	calls  []string
	active map[string]bool
	// broken services start but exit at once; refused forwards do not enable.
	broken  map[string]bool
	refused map[string]bool
	offline map[string]bool
}

func (r *restoreRunner) Run(ctx context.Context, name string, args []string, input string) (string, error) {
	switch {
	case name == "systemctl" && args[0] == "show":
		out := []string{}
		for _, unit := range args[3:] {
			state := "inactive"
			if r.active[unit] {
				state = "active"
			} else if r.broken[unit] {
				state = "activating"
			}
			out = append(out, "Id="+unit+".service\nActiveState="+state+"\nUnitFileState=enabled")
		}
		return strings.Join(out, "\n\n"), nil
	case name == "systemctl":
		r.calls = append(r.calls, strings.Join(args, " "))
		if !r.broken[args[len(args)-1]] {
			r.active[args[len(args)-1]] = true
		}
		return "", nil
	case name == "journalctl":
		return "listen tcp: address already in use\n" + args[1] + ".service: Failed with result 'exit-code'.", nil
	case name == "/bin/bash" && args[2] == "install":
		r.calls = append(r.calls, "install "+args[3])
		if r.offline[args[3]] {
			return "Could not download.", errors.New("exit status 1")
		}
		return "", nil
	case name == "/bin/bash" && args[2] == "enable":
		rows := strings.Split(strings.TrimSpace(input), "\n")
		r.calls = append(r.calls, "enable "+strings.Join(firstFields(rows), ","))
		for _, row := range rows {
			if r.refused[strings.SplitN(row, "\t", 2)[0]] {
				return "Port 443 is in use.", errors.New("exit status 1")
			}
		}
		path := filepath.Join(r.config, "connections.tsv")
		data, _ := os.ReadFile(path)
		text := string(data)
		connections, raw, e := model.ParseState(text)
		if e != nil {
			return "", e
		}
		for _, c := range connections {
			if slices.Contains(rows, raw[c.ID]) {
				c.Enabled = true
				next, _ := c.Rows(c.ID)
				text = strings.Replace(text, raw[c.ID], next[0], 1)
			}
		}
		return "", os.WriteFile(path, []byte(text), 0600)
	}
	return r.recoveryTestRunner.Run(ctx, name, args, input)
}

func firstFields(rows []string) []string {
	out := []string{}
	for _, row := range rows {
		out = append(out, strings.SplitN(row, "\t", 2)[0])
	}
	return out
}

func restoreFixture(t *testing.T) (*Manager, *restoreRunner) {
	t.Helper()
	m := recoveryManager(t)
	r := &restoreRunner{recoveryTestRunner: m.Runner.(recoveryTestRunner), active: map[string]bool{}, broken: map[string]bool{}, refused: map[string]bool{}, offline: map[string]bool{}}
	m.Runner = r
	m.restore.settle = time.Millisecond
	ops, e := NewOperations(filepath.Join(t.TempDir(), "ops"))
	if e != nil {
		t.Fatal(e)
	}
	m.Ops = ops
	previous := hostNetwork
	hostNetwork = func() ([]HostAddressView, string, []string) {
		return []HostAddressView{{Interface: "eth0", Address: "192.0.2.99", Uplink: true}}, "eth0", []string{"eth0"}
	}
	t.Cleanup(func() { hostNetwork = previous })
	return m, r
}

// restoreDocument holds one GRE link that was on, one reverse tunnel that was
// on, one that was off, and two forwards (one on).
func restoreDocument(t *testing.T) recoveryDocument {
	t.Helper()
	doc := backupFixture(t)
	doc.Version = recoveryVersion
	on, off := true, false
	doc.Resources[0].Active = &on
	edge := Reverse{Engine: "backhaul", Name: "edge", Role: "entrance", Host: "192.0.2.10", Control: 3080, Public: 8443, LocalIP: "127.0.0.1", LocalPort: 443, Protocol: "tcp", Transport: "tcpmux", Token: strings.Repeat("B", 32)}
	spare := edge
	spare.Name, spare.Control, spare.Public = "spare", 3081, 8444
	doc.Resources = append(doc.Resources, BackupResource{Reverse: &edge, Active: &on}, BackupResource{Reverse: &spare, Active: &off})
	doc.Connections[0].Enabled = true
	second := doc.Connections[0]
	second.ID, second.Name, second.Ports = "F000002", "Second", "9443"
	second.Targets = slices.Clone(second.Targets)
	doc.Connections = append(doc.Connections, second)
	return doc
}

func restoreInput(t *testing.T, m *Manager, doc recoveryDocument, in BackupInput) (BackupInput, BackupReview) {
	t.Helper()
	in.Password = "recovery-password"
	in.Archive, _ = sealBackup(doc, in.Password)
	_, review, e := m.ReviewBackup(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	in.Revision = review.Revision
	return in, review
}

func stepStates(run RestoreRun) map[string]string {
	out := map[string]string{}
	for _, s := range run.Steps {
		out[s.Kind+":"+s.ID] = s.State
	}
	return out
}

func TestRestoreTurnsOnInStagesWhatWasOn(t *testing.T) {
	ctx := context.Background()
	m, runner := restoreFixture(t)
	doc := restoreDocument(t)
	in, review := restoreInput(t, m, doc, BackupInput{Activate: true})
	if len(review.Items) != 5 || !slices.Contains(review.Engines, "backhaul") {
		t.Fatal(review.Items, review.Engines)
	}
	result, e := m.RestoreBackup(ctx, in)
	if e != nil {
		t.Fatal(e)
	}
	run := result.(map[string]any)["run"].(RestoreRun)
	want := map[string]string{"save:save": "ok", "engine:backhaul": "ok", "gre:gre-tun-2": "ok", "reverse:gtm-backhaul-entrance-edge": "ok", "reverse:gtm-backhaul-entrance-spare": "off", "forward:F000001": "ok", "forward:F000002": "ok"}
	got := stepStates(run)
	for id, state := range want {
		if got[id] != state {
			t.Fatalf("%s is %q, want %q: %+v", id, got[id], state, run.Steps)
		}
	}
	if run.Ended == nil || !run.Activate {
		t.Fatal(run)
	}
	// Engines first, then links, then forwards; the tunnel that was off stays.
	order := []int{}
	for _, call := range []string{"install backhaul", "enable --now gre-tun-2", "enable --now gtm-backhaul-entrance-edge", "enable F000001,F000002"} {
		order = append(order, slices.Index(runner.calls, call))
	}
	if slices.Contains(order, -1) || !slices.IsSorted(order) || slices.Contains(runner.calls, "enable --now gtm-backhaul-entrance-spare") {
		t.Fatal(runner.calls)
	}
}

func TestRestoreKeepsGoingPastFailuresAndRetries(t *testing.T) {
	ctx := context.Background()
	m, runner := restoreFixture(t)
	runner.broken["gtm-backhaul-entrance-edge"] = true
	runner.refused["F000002"] = true
	in, _ := restoreInput(t, m, restoreDocument(t), BackupInput{Activate: true})
	if _, e := m.RestoreBackup(ctx, in); e != nil {
		t.Fatal(e)
	}
	run := m.restore.view()
	states := stepStates(run)
	if states["reverse:gtm-backhaul-entrance-edge"] != "failed" || states["forward:F000002"] != "failed" || states["forward:F000001"] != "ok" || states["gre:gre-tun-2"] != "ok" {
		t.Fatal(states)
	}
	for _, s := range run.Steps {
		if s.ID == "gtm-backhaul-entrance-edge" && (s.Code != "restoreStopped" || s.Detail != "listen tcp: address already in use") {
			t.Fatal("the reason must be the service's own line", s)
		}
		if s.ID == "F000002" && !strings.Contains(s.Detail, "Port 443 is in use") {
			t.Fatal(s)
		}
	}
	runner.broken, runner.refused, runner.calls = map[string]bool{}, map[string]bool{}, nil
	again, e := m.ActivateRestore(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range again.Steps {
		if s.State == "failed" || s.State == "waiting" {
			t.Fatal(s)
		}
	}
	// What already runs is not touched a second time.
	if slices.Contains(runner.calls, "enable --now gre-tun-2") || !slices.Contains(runner.calls, "enable F000002") {
		t.Fatal(runner.calls)
	}
}

func TestRestoreReportsAMissingEngineOnce(t *testing.T) {
	m, runner := restoreFixture(t)
	runner.offline["backhaul"] = true
	in, _ := restoreInput(t, m, restoreDocument(t), BackupInput{Activate: true})
	if _, e := m.RestoreBackup(context.Background(), in); e != nil {
		t.Fatal(e)
	}
	for _, s := range m.restore.view().Steps {
		if s.ID == "gtm-backhaul-entrance-edge" && (s.State != "failed" || s.Code != "restoreEngineMissing") {
			t.Fatal(s)
		}
	}
	if slices.Contains(runner.calls, "enable --now gtm-backhaul-entrance-edge") {
		t.Fatal("started a tunnel without its engine")
	}
}

func TestPausedRestoreCanBeTurnedOnLater(t *testing.T) {
	ctx := context.Background()
	m, runner := restoreFixture(t)
	doc := restoreDocument(t)
	doc.Resources[1].Active = nil // a version 1 file did not record it
	view := m.Metrics.View()
	view.Since = time.Now().UTC()
	view.Settings.Enabled = true
	view.Policies["gre-tun-2"] = TrafficPolicy{Label: "Customer", Limit: 10000, Direction: "total", StopOnLimit: true}
	doc.Traffic = &view
	healthOn := m.Ops.Health.Settings()
	healthOn.Enabled = true
	doc.Settings = &recoverySettings{Health: &healthOn, Maintenance: &recoveryMaintenance{Settings: maintenance.Settings{Timezone: "Asia/Tehran"}, Plans: []maintenance.Plan{}}, Order: map[string][]string{"gre": {"gre-tun-2"}, "dashboard": {"health", "figures"}, "dashboard-hidden": {"map"}}}
	in, review := restoreInput(t, m, doc, BackupInput{IncludeTraffic: true, IncludeSettings: true})
	if !review.Settings {
		t.Fatal("panel settings not reported")
	}
	if _, e := m.RestoreBackup(ctx, in); e != nil {
		t.Fatal(e)
	}
	if len(runner.calls) != 0 || m.Ops.Health.Settings().Enabled || m.Metrics.View().Settings.Enabled {
		t.Fatal("a paused restore started something", runner.calls)
	}
	states := stepStates(m.restore.view())
	if states["gre:gre-tun-2"] != "paused" || states["traffic:traffic"] != "paused" || states["settings:settings"] != "paused" {
		t.Fatal(states)
	}
	if _, e := m.ActivateRestore(ctx); e != nil {
		t.Fatal(e)
	}
	states = stepStates(m.restore.view())
	if states["gre:gre-tun-2"] != "ok" || states["reverse:gtm-backhaul-entrance-edge"] != "ok" || states["settings:settings"] != "ok" || states["traffic:traffic"] != "ok" {
		t.Fatalf("%+v", m.restore.view().Steps)
	}
	if !m.Ops.Health.Settings().Enabled || !m.Metrics.View().Settings.Enabled || !m.Metrics.View().Policies["gre-tun-2"].StopOnLimit {
		t.Fatal("monitoring, collection or the automatic pause stayed off")
	}
	order := m.Ops.readOrder()
	if len(order["gre"]) != 1 || order["gre"][0] != "gre-tun-2" || len(order["dashboard"]) != 2 || order["dashboard"][0] != "health" || len(order["dashboard-hidden"]) != 1 {
		t.Fatal(order)
	}
}

func TestActivateNeedsARestore(t *testing.T) {
	m, _ := restoreFixture(t)
	if _, e := m.ActivateRestore(context.Background()); e == nil {
		t.Fatal("activated without a restore")
	}
}

func TestExportRecordsStateAndSettings(t *testing.T) {
	ctx := context.Background()
	m, _ := restoreFixture(t)
	in, _ := restoreInput(t, m, restoreDocument(t), BackupInput{Activate: true})
	if _, e := m.RestoreBackup(ctx, in); e != nil {
		t.Fatal(e)
	}
	m.Runner.(*restoreRunner).active["gtm-backhaul-entrance-spare"] = false
	info, e := m.createSnapshot(ctx, false)
	if e != nil {
		t.Fatal(e)
	}
	saved, e := m.Ops.Snapshots.read(info.Name)
	if e != nil || saved.Version != recoveryVersion || saved.Settings == nil || saved.Settings.Health == nil {
		data, _ := json.Marshal(saved)
		t.Fatal(e, string(data))
	}
	for _, r := range saved.Resources {
		if r.Active == nil {
			t.Fatal("tunnel state not recorded", r)
		}
	}
	// The same snapshot opens for a restore here, without a password; this
	// installation is no longer empty, so it is blocked.
	_, review, e := m.ReviewBackup(ctx, BackupInput{Snapshot: info.Name})
	if e != nil || len(review.Blockers) == 0 || len(review.Items) != 5 {
		t.Fatal(review, e)
	}
	if _, _, e = m.ReviewBackup(ctx, BackupInput{Snapshot: "../../etc/shadow"}); e == nil {
		t.Fatal("snapshot name escaped its directory")
	}
}

func TestLocalAddressPlan(t *testing.T) {
	doc := backupFixture(t)
	own := []BackupLocal{}
	for _, value := range ownAddresses(doc) {
		own = append(own, BackupLocal{Value: value})
	}
	if len(own) != 1 || own[0].Value != "192.0.2.10" {
		t.Fatal("peer or inner addresses taken as local", own)
	}
	host := []HostAddressView{{Interface: "eth0", Address: "10.0.0.4"}, {Interface: "eth0", Address: "192.0.2.99"}, {Interface: "docker0", Address: "172.17.0.1", Container: true}}
	plan := localAddressPlan(own, host)
	if plan[0].Here || plan[0].Suggest != "192.0.2.99" {
		t.Fatal(plan)
	}
	// Two old addresses cannot share one new address.
	for _, item := range localAddressPlan([]BackupLocal{{Value: "192.0.2.10"}, {Value: "192.0.2.11"}}, host) {
		if item.Suggest != "" {
			t.Fatal(item)
		}
	}
	interfaces := localInterfacePlan([]BackupLocal{{Value: "ens3"}, {Value: "eth0"}, {Value: "gre7"}}, []string{"eth0"}, "eth0")
	if interfaces[0].Suggest != "eth0" || !interfaces[1].Here || interfaces[2].Suggest != "" {
		t.Fatal(interfaces)
	}
}

func TestFailureLineDropsCommandWrappers(t *testing.T) {
	for want, e := range map[string]error{
		"A local service already uses 203.0.113.9:443": errors.New("operation failed: exit status 1: Error: A local service already uses 203.0.113.9:443"),
		"no route to host": errors.New("no route to host"),
	} {
		if got := failureLine("", e); got != want {
			t.Fatal(got)
		}
	}
	if got := failureLine("starting\nError: bad config\n", errors.New("exit status 1")); got != "bad config" {
		t.Fatal(got)
	}
}
