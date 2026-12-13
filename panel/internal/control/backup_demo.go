package control

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

func (d *Demo) backup(_ context.Context, r Request) (json.RawMessage, error) {
	if r.Action == "backup-export" || r.Action == "backup-snapshot" {
		doc := recoveryDocument{Version: recoveryVersion, Created: time.Now().UTC(), ManagerVersion: d.inventory.Version, Host: d.inventory.Host.Hostname, Counter: d.counter, Connections: d.inventory.Connections, Resources: []BackupResource{}}
		used := backupDomainNames(doc.Connections)
		for name, p := range d.extras().policies {
			if used[name] {
				doc.DNSPolicies = append(doc.DNSPolicies, p)
			}
		}
		for _, resource := range d.inventory.Resources {
			if item, ok := d.demoBackupResource(resource); ok {
				doc.Resources = append(doc.Resources, item)
			}
		}
		defaults := DefaultSnapshotSettings()
		doc.Settings = &recoverySettings{Snapshots: &defaults, Order: d.extras().order}
		if r.Backup.IncludeTraffic {
			doc.Traffic = &d.metrics
		}
		archive, e := sealBackup(doc, r.Backup.Password)
		if e != nil {
			return nil, e
		}
		return json.Marshal(BackupDownload{"tunnel-manager-demo.gtm-backup", archive})
	}
	if r.Backup.Snapshot != "" {
		return nil, errors.New("demo snapshots hold no data; upload a backup file instead")
	}
	doc, review, e := prepareRecovery(r.Backup)
	if e != nil {
		return nil, e
	}
	host := []HostAddressView{}
	for _, address := range d.inventory.Host.Addresses {
		host = append(host, HostAddressView{Interface: "eth0", Address: address, Uplink: true})
	}
	review.Local = localAddressPlan(review.Local, host)
	review.LocalInterfaces = localInterfacePlan(review.LocalInterfaces, []string{"eth0"}, "eth0")
	review.Engines = missingEngines(recoveryEngines(doc), d.inventory.Components)
	data, _ := json.Marshal(d.inventory)
	review.Revision = model.Revision(string(data)) + ":" + model.Revision(string(mustMetricsJSON(d.metrics)))
	if len(d.inventory.Connections) > 0 || len(d.inventory.Resources) > 0 {
		review.Blockers = append(review.Blockers, "recoveryExisting")
	}
	if r.Backup.IncludeTraffic && doc.Traffic != nil && (d.metrics.Settings.Enabled || len(d.metrics.Counters) > 0 || len(d.metrics.Policies) > 0) {
		review.Blockers = append(review.Blockers, "recoveryTrafficExisting")
	}
	if r.Action == "backup-review" {
		return json.Marshal(review)
	}
	if r.Backup.Revision != review.Revision || len(review.Blockers) > 0 {
		return nil, errors.New("review again on an empty demo installation")
	}
	now := time.Now().UTC()
	d.restored = newRestoreRun(doc, review, r.Backup, now)
	d.inventory.Connections = doc.Connections
	for _, p := range doc.DNSPolicies {
		d.extras().policies[p.Name] = p
	}
	if r.Backup.IncludeSettings && doc.Settings != nil && len(doc.Settings.Order) > 0 {
		d.extras().order = doc.Settings.Order
	}
	d.counter = doc.Counter
	for i := range d.inventory.Connections {
		c := &d.inventory.Connections[i]
		c.Enabled = c.Enabled && r.Backup.Activate
		c.Status = "disabled"
		if c.Enabled {
			c.Status = "active"
		}
		rows, _ := c.Rows(c.ID)
		c.Revision = model.Revision(rows[0])
		n, _ := strconv.Atoi(strings.TrimPrefix(c.ID, "F"))
		if n > d.counter {
			d.counter = n
		}
	}
	// Simulate restored resource inventory without making host files.
	if d.configs == nil {
		d.configs = map[string]string{}
	}
	for _, r := range doc.Resources {
		resource := Resource{Name: r.Name, Configured: true, Status: "inactive", Boot: "disabled"}
		if d.restored.Activate && r.on() {
			resource.Status, resource.Boot = "active", "enabled"
		}
		if g := r.GRE; g != nil {
			resource.Bind, resource.Remote, resource.MTU, resource.Inner = g.Bind, g.Remote, g.MTU, g.Inner
			resource.ID = "gre-tun-" + strconv.Itoa(g.ID)
			resource.Engine = "gre"
			resource.Role = g.Role
			resource.ReturnRoute, resource.FOUPort = g.ReturnRoute, g.FOUPort
		} else {
			saved := demoReverseResource(*r.Reverse)
			saved.Status, saved.Boot = resource.Status, resource.Boot
			if resource.Name != "" {
				saved.Name = resource.Name
			}
			resource = saved
			d.configs[resource.ID] = demoReverseConfig(*r.Reverse)
		}
		resource.Revision = model.Revision("demo unit "+resource.ID) + ":-"
		if resource.Name == "" {
			resource.Name = resource.ID
		}
		d.inventory.Resources = append(d.inventory.Resources, resource)
	}
	if r.Backup.IncludeTraffic && doc.Traffic != nil {
		d.metrics = cloneMetrics(*doc.Traffic)
		d.metrics.Settings.Enabled = false
		d.metrics.Blocked = nil
		for id, p := range d.metrics.Policies {
			p.StopOnLimit = false
			d.metrics.Policies[id] = p
		}
		d.metrics.Revision++
		for id, c := range d.metrics.Counters {
			c.LastReceived = 0
			c.LastSent = 0
			d.metrics.Counters[id] = c
		}
	}
	return json.Marshal(map[string]any{"ok": true, "paused": !r.Backup.Activate, "restored": len(review.Items), "run": d.demoRestore(now)})
}

// demoRestoreStep is how long one simulated step takes.
const demoRestoreStep = 450 * time.Millisecond

// demoRestore plays the saved steps back over time; nothing is started.
func (d *Demo) demoRestore(now time.Time) RestoreRun {
	if d.restored == nil {
		return RestoreRun{Steps: []RestoreStep{}}
	}
	v := *d.restored
	v.Steps = append([]RestoreStep{}, v.Steps...)
	done := int(now.Sub(v.Started) / demoRestoreStep)
	position := 0
	for i := range v.Steps {
		s := &v.Steps[i]
		if s.State != stepWaiting && s.State != stepRunning {
			continue
		}
		switch {
		case position < done:
			s.State = stepOK
		case position == done:
			s.State = stepRunning
		default:
			s.State = stepWaiting
		}
		position++
	}
	if done >= position {
		end := v.Started.Add(time.Duration(position) * demoRestoreStep)
		v.Ended = &end
	}
	return v
}

// demoActivate turns on what a paused demo restore left off.
func (d *Demo) demoActivate(now time.Time) (RestoreRun, error) {
	if d.restored == nil {
		return RestoreRun{}, errors.New("no restored setup is waiting; turn the items on from their own pages")
	}
	d.restored.Started, d.restored.Activate = now, true
	on := map[string]bool{}
	for i := range d.restored.Steps {
		s := &d.restored.Steps[i]
		if s.State == stepPaused {
			s.State = stepWaiting
			on[s.ID] = true
		} else if s.State == stepWaiting || s.State == stepRunning {
			s.State = stepOK
		}
	}
	for i := range d.inventory.Connections {
		if c := &d.inventory.Connections[i]; on[c.ID] {
			c.Enabled, c.Status = true, "active"
			rows, _ := c.Rows(c.ID)
			c.Revision = model.Revision(rows[0])
		}
	}
	for i := range d.inventory.Resources {
		if v := &d.inventory.Resources[i]; on[v.ID] {
			v.Status, v.Boot = "active", "enabled"
		}
	}
	return d.demoRestore(now), nil
}

// demoBackupResource rebuilds a typed tunnel with an invented secret.
func (d *Demo) demoBackupResource(resource Resource) (BackupResource, bool) {
	active := resource.Status == "active"
	out := BackupResource{Active: &active}
	if resourceNameValid(resource.Name) {
		out.Name = resource.Name
	}
	if resource.Engine == "gre" {
		id, _ := strconv.Atoi(strings.TrimPrefix(resource.ID, "gre-tun-"))
		out.GRE = &GRE{ID: id, Role: resource.Role, Bind: resource.Bind, Remote: resource.Remote, MTU: resource.MTU, Inner: resource.Inner, ReturnRoute: resource.ReturnRoute, FOUPort: resource.FOUPort}
		return out, resource.Bind != "" && resource.Remote != "" && resource.MTU > 0
	}
	v, ok := d.reverseOf(resource.ID)
	if !ok {
		return out, false
	}
	_, e := v.Input()
	out.Reverse = &v
	return out, e == nil
}
func mustMetricsJSON(v MetricsView) []byte { b, _ := json.Marshal(v); return b }
