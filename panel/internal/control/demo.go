package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/version"
)

// Demo is explicitly simulated and cannot execute system commands.
type Demo struct {
	mu        sync.Mutex
	inventory Inventory
	cleared   map[string]bool
	counter   int
	metrics   MetricsView
	usage     usageLog
	configs   map[string]string
	ops       *demoOps
	optimizer *demoOptimizer
	notices   *notify.Center
	points    []demoPoint
	snaps     *demoSnapshots
	restored  *RestoreRun
	prom      *Prometheus
	extra     *demoExtras
	admin     *demoAdmin
	grePoints *demoGREPoints
	// reversePoints are the copies of reverse tunnels, like grePoints.
	reversePoints *demoReversePoints
}

func NewDemo() *Demo {
	d := &Demo{counter: 4, inventory: Inventory{Presets: model.Presets(), Version: version.Number, Demo: true, Host: Host{Hostname: "edge-01", OS: "Ubuntu 24.04 LTS", Addresses: []string{"203.0.113.10", "203.0.113.12", "2001:db8::10"}, Uptime: "72h0m", MemoryTotal: 1073741824, MemoryAvailable: 805306368, Load: "0.03 0.02 0.01"}, Capabilities: model.Capabilities(), Resources: []Resource{}, Components: []Component{{ID: "nftables", Installed: true}, {ID: "iptables", Installed: true}, {ID: "haproxy", Installed: true}, {ID: "realm", Installed: true}, {ID: "frp", Installed: false}, {ID: "rathole", Installed: false}, {ID: "backhaul", Installed: true}, {ID: "gost", Installed: false}}}}
	d.inventory.EngineProfiles = model.EngineProfiles()
	for index := range d.inventory.Components {
		c := &d.inventory.Components[index]
		c.Version = map[string]string{"haproxy": "2.8.5", "nftables": "1.0.9", "iptables": "1.8.10", "realm": "2.9.6", "backhaul": "0.7.2"}[c.ID]
		c.Compatibility = compatibility(c.ID, c.Version)
	}
	for index, engine := range []string{"haproxy", "nftables", "realm"} {
		c := model.Connection{ID: fmt.Sprintf("F%06d", index+1), Name: []string{"Reality · Frankfurt", "WireGuard · Stockholm", "Private relay"}[index], Engine: engine, Protocol: []string{"tcp", "udp", "both"}[index], Bind: "203.0.113.10", Ports: []string{"443", "51820", "8443"}[index], Strategy: "single", Enabled: true, SNAT: "masquerade", Interface: "any", Targets: []model.Target{{IP: []string{"198.51.100.21", "198.51.100.30", "10.0.7.1"}[index], Port: []int{443, 51820, 8443}[index], Weight: 1}}, Options: map[string]string{}, Status: "active"}
		c.Name = []string{"Reality Frankfurt", "WireGuard Stockholm", "Private relay"}[index]
		rows, _ := c.Rows(c.ID)
		c.Revision = model.Revision(rows[0])
		d.inventory.Connections = append(d.inventory.Connections, c)
	}
	// A balanced kernel forward shows failover and per-destination flows.
	pool := model.Connection{ID: "F000004", Name: "Reality pool", Engine: "nftables", Protocol: "tcp", Bind: "203.0.113.10", Ports: "2053", Strategy: "roundrobin", Enabled: true, SNAT: "masquerade", Interface: "any", Targets: []model.Target{{IP: "198.51.100.61", Port: 443, Weight: 1}, {IP: "198.51.100.62", Port: 443, Weight: 1}, {IP: "198.51.100.63", Port: 443, Weight: 1}}, Options: map[string]string{}, Status: "configured"}
	if rows, e := pool.Rows(pool.ID); e == nil {
		pool.Revision = model.Revision(rows[0])
		d.inventory.Connections = append(d.inventory.Connections, pool)
	}
	d.metrics, d.usage = demoTraffic(demoResources(d.inventory), time.Now().UTC())
	return d
}
func (d *Demo) Do(ctx context.Context, r Request) (json.RawMessage, error) {
	if r.Protect != nil || r.SafeMinutes != 0 {
		return d.guarded(ctx, r)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.demoExpire(time.Now().UTC())
	d.advanceWindows(time.Now())
	d.demoResolve()
	var result any = "Demo operation completed. No server settings were changed."
	if oneOf(r.Action, "pool-action", "group-apply", "create", "update", "enable", "disable", "delete", "configuration-apply", "configuration-import-apply") {
		if d.points == nil {
			d.seedHistory()
		}
		defer d.rememberChange(slices.Clone(d.inventory.Connections))
	}
	switch r.Action {
	case "pool-action":
		next, _, err := poolChange(d.inventory.Connections, r, time.Now())
		if err != nil {
			return nil, err
		}
		if r.Pool.Kind != "reset" {
			d.replaceGroup([]model.Connection{next})
		}
	case "group-apply":
		if err := d.applyGroup(r, time.Now()); err != nil {
			return nil, err
		}
	case "panel-update", "panel-update-check", "panel-update-install", "certificate-issue", "certificate-renew", "certificate-self-signed", "two-factor-enable", "two-factor-disable", "two-factor-recover", "panel-password":
		return d.adminDemo(r)
	case "health-memory", "health-active", "memory-clear":
		return d.destinationScan(r)
	case "host-telemetry":
		return json.Marshal(demoTelemetry())
	case "health", "health-report", "health-latency", "health-configure", "maintenance", "maintenance-configure", "maintenance-save", "maintenance-delete", "maintenance-run", "maintenance-cancel", "health-flows", "health-snat", "health-events", "health-mtu":
		return d.operations(r)
	case "optimize", "optimize-plan", "optimize-apply", "optimize-undo", "optimize-remove":
		return d.optimizeDemo(r)
	case "notifications", "notifications-read", "notifications-clear", "notifications-node", "notifications-configure", "notifications-test":
		return d.notificationsDemo(r)
	case "history", "history-review", "history-restore":
		return d.historyDemo(r)
	case "gre-create", "gre-update", "gre-create-many", "gre-history", "gre-restore", "gre-options":
		v, e := d.greDemo(r)
		if e != nil {
			return nil, e
		}
		return json.Marshal(v)
	case "reverse-create", "reverse-delete", "reverse-settings", "reverse-peer", "reverse-update", "reverse-history", "reverse-restore":
		v, e := d.reverseDemo(r)
		if e != nil {
			return nil, e
		}
		return json.Marshal(v)
	case "diagnose":
		return d.diagnoseDemo(r.Health.Owner)
	case "connection-path":
		return d.pathDemo(r.Health.Owner)
	case "dns", "dns-test", "dns-resolve", "dns-apply", "dns-restore", "dns-policy", "dns-refresh":
		return d.dnsDemo(r)
	case "firewall", "firewall-apply", "firewall-confirm", "firewall-revert", "firewall-repair":
		return d.firewallDemo(r)
	case "addresses", "address-replace", "address-extra-add", "address-extra-keep", "address-extra-delete":
		return d.addressesDemo(r)
	case "ui-order", "ui-order-save":
		return d.orderDemo(r)
	case "change-pending", "change-confirm", "change-revert":
		return d.safeDemo(r)
	case "health-protect":
		return json.Marshal(map[string]bool{"ok": true})
	case "connection-test":
		return d.connectionTestDemo(r.Test)
	case "gre-quality":
		if !greID.MatchString(r.Health.Owner) {
			return nil, errors.New("the quality test runs on GRE tunnels")
		}
		return json.Marshal(runQuality(context.Background(), demoPinger{n: new(int)}, r.Health.Owner, "10.0.1.2", 0))
	case "backup-progress":
		return json.Marshal(d.demoRestore(time.Now().UTC()))
	case "backup-activate":
		v, e := d.demoActivate(time.Now().UTC())
		if e != nil {
			return nil, e
		}
		return json.Marshal(v)
	case "snapshots", "snapshots-configure", "snapshots-run", "snapshots-delete":
		return d.snapshotsDemo(r)
	case "quick-setup":
		return d.quickSetupDemo(r.Setup)
	case "prometheus", "prometheus-settings", "prometheus-configure":
		return d.prometheusDemo(r)
	case "engine-releases":
		var releases []EngineRelease
		for _, c := range d.inventory.Components {
			r := EngineRelease{ID: c.ID, PeerVersion: c.PeerVersion, Installed: c.Version, Version: c.Version, Supported: c.Version, Source: "distribution", URL: "https://www.netfilter.org/"}
			if p, ok := pinnedEngines[c.ID]; ok {
				r.Source = "upstream"
				r.Version = p.version
				r.Supported = p.version
				r.URL = "https://github.com/" + p.repo + "/releases"
			}
			r.Official = r.Version
			r.Checked = time.Now().Unix()
			if r.Source == "distribution" {
				r.Official = map[string]string{"nftables": "1.1.7", "iptables": "1.8.13", "haproxy": "3.5.1"}[c.ID]
				r.URL = distributionSources[c.ID]
			}
			if c.ID == "haproxy" {
				r.LTS = "3.4.10"
				r.Native = "unavailable"
			}
			if c.ID == "nftables" {
				r.Native = "verified"
			}
			if c.ID == "realm" {
				r.Build = "balance, transport, multi-thread"
			}
			r.Revision = releaseRevision(r)
			releases = append(releases, r)
		}
		return json.Marshal(releases)
	case "engine-rollback", "engine-update":
		return nil, errors.New("Demo engine updates are simulated; no system package is changed")
	case "configuration-import-review", "configuration-import-apply":
		manager := &Manager{Runner: demoConfigRunner{connections: d.inventory.Connections}}
		if r.Action == "configuration-import-review" {
			v, e := manager.importConfiguration(ctx, r.Import, false)
			if e != nil {
				return nil, e
			}
			return json.Marshal(v)
		}
		value, e := manager.importConfiguration(ctx, r.Import, false)
		if e != nil {
			return nil, e
		}
		v := value.(ImportView)
		if r.Import.Review != v.Review {
			return nil, errors.New("configuration or server changed; review the import again")
		}
		for _, c := range v.Connections {
			d.counter++
			c.ID = fmt.Sprintf("F%06d", d.counter)
			rows, _ := c.Rows(c.ID)
			c.Revision = model.Revision(rows[0])
			c.Status = "disabled"
			if c.Enabled {
				c.Status = "configured"
			}
			d.inventory.Connections = append(d.inventory.Connections, c)
		}
		return json.Marshal(map[string]any{"ok": true, "count": len(v.Connections)})
	case "backup-export", "backup-review", "backup-restore", "backup-snapshot":
		return d.backup(ctx, r)
	case "configuration", "configuration-review", "configuration-apply":
		if r.Action == "configuration" && !model.IDPattern.MatchString(r.Configuration.ID) {
			for _, resource := range d.inventory.Resources {
				if resource.ID == r.Configuration.ID {
					if resource.Revision != r.Configuration.Revision {
						return nil, errors.New("resource changed; refresh inventory")
					}
					return json.Marshal(ConfigView{ID: resource.ID, Revision: resource.Revision, Engine: resource.Engine, SavedState: "saved", Files: []ConfigFile{{Name: resource.ID + ".demo.txt", Path: "Demo only", Kind: "redacted", Text: "# DEMO: illustrative settings, no server file\n" + d.configs[resource.ID]}}})
				}
			}
			return nil, errors.New("resource not found")
		}
		manager := &Manager{Runner: demoConfigRunner{connections: d.inventory.Connections}}
		if r.Action == "configuration" {
			v, e := manager.Configuration(ctx, r.Configuration)
			if e != nil {
				return nil, e
			}
			return json.Marshal(v)
		}
		next, v, e := manager.ReviewConfiguration(ctx, r.Configuration)
		if e != nil {
			return nil, e
		}
		if r.Action == "configuration-review" {
			return json.Marshal(v)
		}
		rows, e := next.Rows(next.ID)
		if e != nil {
			return nil, e
		}
		next.Revision = model.Revision(rows[0])
		for i, c := range d.inventory.Connections {
			if c.ID == next.ID {
				next.Status = c.Status
				if !next.Enabled {
					next.Status = "disabled"
				} else if next.Status == "disabled" {
					next.Status = "configured"
				}
				d.inventory.Connections[i] = next
			}
		}
		return json.Marshal(map[string]bool{"ok": true})

	case "inventory":
		result = d.withTunnelEnds()
	case "metrics":
		m := Metrics{view: d.metrics, usage: d.usage}
		m.rememberNames(demoResources(d.inventory))
		result = m.Summary()
	case "metrics-usage":
		view, e := d.usage.view(r.Usage, d.metrics.Settings.RetentionHours, time.Now().UTC())
		if e != nil {
			return nil, e
		}
		result = view
	case "metrics-live":
		result = demoLive(d.metrics.Settings, demoResources(d.inventory), time.Now().UTC())
	case "metrics-history":
		m := Metrics{view: d.metrics}
		archive, e := m.Archive(r.Traffic.ID)
		if e != nil {
			return nil, e
		}
		result = archive
	case "metrics-configure":
		if r.MetricsRevision != nil && *r.MetricsRevision != d.metrics.Revision {
			return nil, errors.New("traffic settings changed; refresh before saving")
		}
		if e := metricsValid(r.Metrics); e != nil {
			return nil, e
		}
		if !quotaSelectionsValid(d.metrics, r.Metrics, d.inventory) {
			return nil, errors.New("turn off automatic pause policies before excluding their resources")
		}
		d.metrics.Settings = r.Metrics
		d.metrics.Revision++
		result = map[string]any{"ok": true, "revision": d.metrics.Revision}
	case "metrics-reset", "metrics-policy", "metrics-forget":
		m := &Metrics{view: cloneMetrics(d.metrics)}
		if r.Traffic.Revision != m.view.Revision || !trafficID(r.Traffic.ID) {
			return nil, errors.New("refresh traffic settings")
		}
		_, known := m.view.Counters[r.Traffic.ID]
		_, policyKnown := m.view.Policies[r.Traffic.ID]
		available := trafficAvailable(d.inventory, r.Traffic.ID)
		if !available && !known && !policyKnown {
			return nil, errors.New("resource not found")
		}
		if r.Action == "metrics-forget" && available {
			return nil, errors.New("remove connection first")
		}
		if r.Action == "metrics-policy" && !validTrafficPolicy(r.Traffic.Policy) {
			return nil, errors.New("invalid policy")
		}
		if r.Action == "metrics-policy" && r.Traffic.Policy.StopOnLimit && (!available || !m.view.Settings.Enabled || !wanted(m.view.Settings.IDs, r.Traffic.ID)) {
			return nil, errors.New("enable collection for this resource first")
		}
		m.applyTrafficChange(r.Action, r.Traffic, time.Now().UTC())
		if e := m.validateLedger(); e != nil {
			return nil, e
		}

		m.view.Revision++
		m.view.Blocked = quotaBlocks(m.view)
		d.metrics = m.view
		result = map[string]any{"ok": true, "revision": d.metrics.Revision}
	case "create":
		if r.Connection.Group != "" {
			return nil, errGroupInput
		}
		r.Connection = r.Connection.WithCreationDefaults()
		rows, e := r.Connection.Rows("F000000")
		if e != nil {
			return nil, e
		}
		added, e := d.newConnections(rows, "")
		if e != nil {
			return nil, e
		}
		d.inventory.Connections = append(d.inventory.Connections, added...)
	case "delete", "enable", "disable", "update":
		next := []model.Connection{}
		added := []model.Connection{}
		for _, c := range d.inventory.Connections {
			selected := false
			for _, s := range r.Selected {
				if s.ID == c.ID {
					if s.Revision != c.Revision {
						return nil, errors.New("refresh the list")
					}
					selected = true
				}
			}
			if selected {
				switch r.Action {
				case "delete":
					continue
				case "enable":
					c.Enabled = true
				case "disable":
					c.Enabled = false
				case "update":
					if (c.Group != "" || r.Connection.Group != "") && targetsText(c) != targetsText(r.Connection) {
						return nil, errGroupInput
					}
					rows, e := r.Connection.EditRows(c.ID)
					if e != nil {
						return nil, e
					}
					if len(rows) == 1 && len(r.Selected) == 1 && model.Revision(rows[0]) == c.Revision {
						return json.Marshal("unchanged")
					}
					parsed, _, e := model.ParseState(rows[0])
					if e != nil {
						return nil, e
					}
					if e = d.portTaken(parsed[0], c.ID); e != nil {
						return nil, e
					}
					if added, e = d.newConnections(rows[1:], c.ID); e != nil {
						return nil, e
					}
					c = parsed[0]
				}
				finalRows, e := c.Rows(c.ID)
				if e != nil {
					return nil, e
				}
				c.Revision = model.Revision(finalRows[0])
				c.Status = "configured"
				if !c.Enabled {
					c.Status = "disabled"
				}
			}
			next = append(next, c)
		}
		d.inventory.Connections = append(next, added...)
	case "install":
		for i := range d.inventory.Components {
			for _, id := range r.Components {
				if d.inventory.Components[i].ID == id {
					c := &d.inventory.Components[i]
					c.Installed = true
					if pin, ok := pinnedEngines[id]; ok {
						c.Version = pin.version
						if id == "frp" {
							c.PeerVersion = c.Version
						}
						c.Compatibility = compatibility(id, c.Version)
					}
				}
			}
		}
	case "gre-delete":
		delete(d.configs, r.Service)
		next := []Resource{}
		for _, v := range d.inventory.Resources {
			if v.ID != r.Service {
				next = append(next, v)
			} else if v.Engine == "gre" {
				d.greSave(v, "delete")
			}
		}
		d.inventory.Resources = next
	case "resource-rename":
		if r.ResourceName.Name != "" && !resourceNameValid(r.ResourceName.Name) {
			return nil, errors.New("invalid display name")
		}
		d.adopt(r.ResourceName.ID)
		for i := range d.inventory.Resources {
			if d.inventory.Resources[i].ID == r.ResourceName.ID {
				if r.ResourceName.Revision != d.inventory.Resources[i].Revision {
					return nil, errors.New("refresh resource")
				}
				d.inventory.Resources[i].Name = r.ResourceName.Name
				if d.inventory.Resources[i].Name == "" {
					resource := d.inventory.Resources[i]
					d.inventory.Resources[i].Name = strings.TrimPrefix(resource.ID, "gtm-"+resource.Engine+"-"+resource.Role+"-")
				}
				rowHash := "-"
				if r.ResourceName.Name != "" {
					rowHash = model.Revision(r.ResourceName.Name)
				}
				d.inventory.Resources[i].Revision = model.Revision("demo unit "+r.ResourceName.ID) + ":" + rowHash
			}
		}
	case "service":
		d.adopt(r.Service)
		for i := range d.inventory.Resources {
			if d.inventory.Resources[i].ID == r.Service {
				d.inventory.Resources[i].Status = "active"
				if r.Verb == "stop" || r.Verb == "disable" {
					d.inventory.Resources[i].Status = "inactive"
				}
				if r.Verb == "enable" || r.Verb == "disable" {
					d.inventory.Resources[i].Boot = r.Verb + "d"
				}
			}
		}
	case "plan":
		result = "Demo configuration preview. Native validation is performed on a Linux installation."
	case "logs":
		result = "Demo log viewer. Production loads only the last 100 lines of the selected managed service."
	case "doctor":
		result = "Demo diagnostics. No live network probes were run."
	default:
		return nil, errors.New("unsupported operation")
	}
	return json.Marshal(result)
}
