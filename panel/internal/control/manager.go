package control

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/config"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/version"
)

type Selection struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}
type GRE struct {
	ID     int    `json:"id"`
	Role   string `json:"role"`
	Remote string `json:"remote"`
	Bind   string `json:"bind"`
	MTU    int    `json:"mtu"`
	// Inner is the /30 network inside the tunnel; empty means 10.0.ID.0.
	// Paired creation does not take one (older Agents would ignore it).
	Inner string `json:"inner,omitempty"`
	// ReturnRoute and FOUPort are the tunnel's options (gre_options.go); a
	// backup carries them, requests that create or edit a tunnel ignore them.
	ReturnRoute bool `json:"return_route,omitempty"`
	FOUPort     int  `json:"fou_port,omitempty"`
}
type Reverse struct {
	Wire        string `json:"wire,omitempty"`
	MetricsPort int    `json:"metrics_port,omitempty"`
	Engine      string `json:"engine"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Host        string `json:"host"`
	Control     int    `json:"control"`
	Public      int    `json:"public"`
	LocalIP     string `json:"local_ip"`
	LocalPort   int    `json:"local_port"`
	Protocol    string `json:"protocol"`
	Transport   string `json:"transport"`
	Mux         bool   `json:"mux"`
	Token       string `json:"token"`
	Group       string `json:"group"`
	Key         string `json:"key"`
	Certificate string `json:"certificate"`
	Internal    int    `json:"internal"`
}
type Resource struct {
	ID          string `json:"id"`
	Engine      string `json:"engine"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Interface   string `json:"interface,omitempty"`
	Description string `json:"description"`
	Configured  bool   `json:"configured"`
	Bind        string `json:"bind,omitempty"`
	Port        int    `json:"port,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Revision    string `json:"revision,omitempty"`
	// Control and Transport describe the link a reverse tunnel's two ends
	// share; on the destination, Remote is the entrance it dials.
	Control   int    `json:"control,omitempty"`
	Transport string `json:"transport,omitempty"`
	// Target is the service a reverse tunnel ends at, on the end that sets it;
	// Public is the entrance's port as a destination that knows it has it.
	Target string `json:"target,omitempty"`
	Public int    `json:"public,omitempty"`
	// Peer is the far end's inner GRE address, read from the owned unit.
	Peer string `json:"peer,omitempty"`
	// Remote is the far end's public GRE address; Bind holds the local one.
	Remote string `json:"remote,omitempty"`
	// MTU and Inner (the /30 network inside the tunnel) are read from a GRE unit.
	MTU   int    `json:"mtu,omitempty"`
	Inner string `json:"inner,omitempty"`
	// ReturnRoute sends replies from this end's inner addresses back through
	// the tunnel; FOUPort wraps it in UDP (0: plain GRE).
	ReturnRoute bool `json:"return_route,omitempty"`
	FOUPort     int  `json:"fou_port,omitempty"`
	// Boot is the unit's start-at-boot state: enabled, disabled or empty.
	Boot string `json:"boot,omitempty"`
}

var greTunnelLine = regexp.MustCompile(`(?m)^ExecStart=/sbin/ip(?: -6)? tunnel add \S+ mode (?:gre|ip6gre) remote (\S+) local (\S+)(?: |$)`)

// greEndpoints reads the public remote and local addresses of a GRE unit.
func greEndpoints(unit string) (remote, local string) {
	m := greTunnelLine.FindStringSubmatch(unit)
	if m == nil {
		return "", ""
	}
	a, e := netip.ParseAddr(m[1])
	b, f := netip.ParseAddr(m[2])
	if e != nil || f != nil {
		return "", ""
	}
	return a.String(), b.String()
}

type Component struct {
	ID            string `json:"id"`
	Installed     bool   `json:"installed"`
	Version       string `json:"version,omitempty"`
	PeerVersion   string `json:"peer_version,omitempty"`
	Compatibility string `json:"compatibility,omitempty"`
}
type Host struct {
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`
	Addresses       []string `json:"addresses"`
	Uptime          string   `json:"uptime"`
	MemoryTotal     uint64   `json:"memory_total"`
	MemoryAvailable uint64   `json:"memory_available"`
	Load            string   `json:"load"`
	PublicIP        string   `json:"public_ip,omitempty"`
}
type Inventory struct {
	Presets        []model.Preset        `json:"presets,omitempty"`
	Connections    []model.Connection    `json:"connections"`
	Resources      []Resource            `json:"resources"`
	Components     []Component           `json:"components"`
	Capabilities   []model.Capability    `json:"capabilities"`
	EngineProfiles []model.EngineProfile `json:"engine_profiles,omitempty"`
	Host           Host                  `json:"host"`
	Version        string                `json:"version"`
	Demo           bool                  `json:"demo"`
	// DNS lists cached domain destinations (only when a connection uses one).
	DNS []DNSName `json:"dns,omitempty"`
}
type Request struct {
	Pool            PoolAction       `json:"pool,omitzero"`
	Group           GroupChange      `json:"group,omitzero"`
	EngineRevision  string           `json:"engine_revision,omitempty"`
	Import          ImportInput      `json:"import,omitzero"`
	Backup          BackupInput      `json:"backup,omitzero"`
	Configuration   ConfigInput      `json:"configuration,omitzero"`
	NodeTask        *NodeTask        `json:"node_task,omitempty"`
	Action          string           `json:"action"`
	Connection      model.Connection `json:"connection"`
	Selected        []Selection      `json:"selected"`
	GRE             GRE              `json:"gre"`
	GREs            []GRE            `json:"gres,omitempty"`
	GREPoint        string           `json:"gre_point,omitempty"`
	GREOptions      GREOptions       `json:"gre_options,omitzero"`
	Reverse         Reverse          `json:"reverse"`
	ReverseRevision string           `json:"reverse_revision,omitempty"`
	ReversePoint    string           `json:"reverse_point,omitempty"`
	Service         string           `json:"service"`
	Verb            string           `json:"verb"`
	Components      []string         `json:"components"`
	Metrics         MetricsSettings  `json:"metrics"`
	MetricsRevision *uint64          `json:"metrics_revision,omitempty"`
	Traffic         TrafficChange    `json:"traffic"`
	Usage           UsageInput       `json:"usage,omitzero"`
	Test            ConnectionTest   `json:"test,omitzero"`
	ResourceName    ResourceName     `json:"resource_name"`
	Health          HealthInput      `json:"health,omitzero"`
	Maintenance     MaintenanceInput `json:"maintenance,omitzero"`
	Optimize        OptimizeInput    `json:"optimize,omitzero"`
	Notify          NotifyInput      `json:"notify,omitzero"`
	History         HistoryInput     `json:"history,omitzero"`
	Snapshot        SnapshotInput    `json:"snapshot,omitzero"`
	Setup           QuickSetup       `json:"setup,omitzero"`
	Prometheus      PrometheusInput  `json:"prometheus,omitzero"`
	DNS             DNSInput         `json:"dns,omitzero"`
	Firewall        FirewallInput    `json:"firewall,omitzero"`
	Address         AddressInput     `json:"address,omitzero"`
	Order           OrderInput       `json:"order,omitzero"`
	Certificate     CertificateInput `json:"certificate,omitzero"`
	TwoFactor       TwoFactorInput   `json:"two_factor,omitzero"`
	Password        PasswordInput    `json:"password,omitzero"`
	// Protect applies health monitoring choices made in a connection or GRE form.
	Protect *Protection `json:"protect,omitempty"`
	// SafeMinutes arms an automatic revert of this change unless confirmed.
	SafeMinutes int `json:"safe_minutes,omitempty"`
}
type Manager struct {
	scan       scanGuard
	memoryScan scanGuard
	flowCache  flowCache
	telemetry  hostSampler
	releases   releaseCache
	probes     componentProbe
	restore    restoreProgress
	Runner     Runner
	ConfigDir  string
	UnitDir    string
	Metrics    *Metrics
	// Ops is nil on Agent brokers, which offer no health or maintenance.
	Ops *Operations
	// Admin is nil on Agent brokers: no panel certificate, update or sign-in.
	Admin *PanelAdmin
}

func NewManager() *Manager {
	return &Manager{Runner: Executor{}, ConfigDir: "/etc/gre-manager", UnitDir: "/etc/systemd/system"}
}

var reverseID = regexp.MustCompile(`^` + model.ReverseIDPattern + `$`)
var greID = regexp.MustCompile(`^gre-tun-([0-9]{1,3})$`)

func ServiceOK(id string) bool {
	if reverseID.MatchString(id) {
		return true
	}
	if model.IDPattern.MatchString(strings.TrimPrefix(id, "gtm-")) && strings.HasPrefix(id, "gtm-") {
		return true
	}
	m := greID.FindStringSubmatch(id)
	if m != nil {
		n, _ := strconv.Atoi(m[1])
		return n >= 1 && n <= 250
	}
	return false
}
func (m *Manager) state(ctx context.Context) ([]model.Connection, map[string]string, error) {
	out, e := invoke(ctx, m.Runner, "state", "")
	if e != nil {
		return nil, nil, fmt.Errorf("%w: %s", e, out)
	}
	return model.ParseState(out)
}
func (m *Manager) Inventory(ctx context.Context) (Inventory, error) {
	connections, _, e := m.state(ctx)
	if e != nil {
		return Inventory{}, e
	}
	resources := []Resource{}
	names, e := m.resourceNames()
	if e != nil {
		return Inventory{}, e
	}
	units := []string{}
	for _, c := range connections {
		if c.Engine == "haproxy" || c.Engine == "realm" {
			units = append(units, "gtm-"+c.ID)
		}
	}
	files, e := os.ReadDir(m.UnitDir)
	if e != nil && !os.IsNotExist(e) {
		return Inventory{}, e
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".service") {
			continue
		}
		id := strings.TrimSuffix(file.Name(), ".service")
		if !reverseID.MatchString(id) && !greID.MatchString(id) {
			continue
		}
		if !ServiceOK(id) {
			continue
		}
		data, e := os.ReadFile(filepath.Join(m.UnitDir, file.Name()))
		if e != nil {
			return Inventory{}, e
		}
		text := string(data)
		resource := Resource{ID: id, Name: id, Status: "unknown"}
		if greID.MatchString(id) {
			resource.Engine = "gre"
			resource.Role = "kharej"
			tid := strings.TrimPrefix(id, "gre-tun-")
			resource.Interface = "gre" + tid
			if strings.Contains(text, "gre-out-"+tid) {
				resource.Role = "iran"
				resource.Interface = "gre-out-" + tid
			}
			resource.Peer = grePeer(text)
			resource.Remote, resource.Bind = greEndpoints(text)
			resource.Inner = greInner(text)
			if n, e := strconv.Atoi(tid); e == nil {
				resource.ReturnRoute, resource.FOUPort = greOptions(n, text)
			}
			if m := greMTULine.FindStringSubmatch(text); m != nil {
				resource.MTU, _ = strconv.Atoi(m[1])
			}
			resource.Configured = true
		} else {
			resource = reverseResource(id)
			resource.Status = "unknown"
			readReverseListener(m.ConfigDir, &resource)
			readReverseLink(m.ConfigDir, &resource)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "Description=") {
				resource.Description = strings.TrimPrefix(line, "Description=")
			}
		}
		applyResourceName(&resource, data, names[id])
		resources = append(resources, resource)
		units = append(units, id)
	}
	states, boots := map[string]string{}, map[string]string{}
	if len(units) > 0 {
		args := append([]string{"show", "--no-pager", "--property=Id,ActiveState,UnitFileState"}, units...)
		out, _ := m.Runner.Run(ctx, "systemctl", args, "")
		for _, block := range strings.Split(out, "\n\n") {
			id, state, boot := "", "", ""
			for _, line := range strings.Split(block, "\n") {
				if strings.HasPrefix(line, "Id=") {
					id = strings.TrimSuffix(strings.TrimPrefix(line, "Id="), ".service")
				}
				if strings.HasPrefix(line, "ActiveState=") {
					state = strings.TrimPrefix(line, "ActiveState=")
				}
				if strings.HasPrefix(line, "UnitFileState=") {
					boot = strings.TrimPrefix(line, "UnitFileState=")
				}
			}
			if id != "" && state != "" {
				states[id] = state
			}
			if id != "" && oneOf(boot, "enabled", "disabled") {
				boots[id] = boot
			}
		}
	}
	for i := range connections {
		c := &connections[i]
		c.Status = "disabled"
		if c.Enabled {
			if c.Engine == "haproxy" || c.Engine == "realm" {
				c.Status = states["gtm-"+c.ID]
				if c.Status == "" {
					c.Status = "unknown"
				}
			} else {
				c.Status = "configured"
			}
		}
	}
	for i := range resources {
		if value := states[resources[i].ID]; value != "" {
			resources[i].Status = value
		}
		resources[i].Boot = boots[resources[i].ID]
	}
	dns := m.fillResolved(ctx, connections)
	return Inventory{Presets: model.Presets(), Connections: connections, Resources: resources, Components: m.components(ctx), Capabilities: model.Capabilities(), EngineProfiles: model.EngineProfiles(), Host: hostInfo(), Version: version.Number, DNS: dns}, nil
}
func (m *Manager) Execute(ctx context.Context, r Request) (any, error) {
	if r.Protect != nil || r.SafeMinutes != 0 {
		return m.executeGuarded(ctx, r)
	}
	switch r.Action {
	case "group-apply":
		return m.changeGroup(ctx, r, time.Now())
	case "health-protect":
		if len(r.Selected) < 1 || len(r.Selected) > 128 {
			return nil, errors.New("select 1–128 connections or tunnels")
		}
		return map[string]bool{"ok": true}, nil
	case "host-telemetry":
		return m.telemetry.Sample(), nil
	case "panel-update", "panel-update-check", "panel-update-install", "certificate-issue", "certificate-renew", "certificate-self-signed", "two-factor-enable", "two-factor-disable", "two-factor-recover", "panel-password":
		if m.Admin == nil {
			return nil, errors.New("panel administration is unavailable on this broker")
		}
		return m.Admin.execute(ctx, m.Runner, r)
	case "health", "health-report", "health-latency", "health-configure", "maintenance", "maintenance-configure", "maintenance-save", "maintenance-delete", "maintenance-run", "maintenance-cancel":
		if m.Ops == nil {
			return nil, errors.New("health and maintenance are unavailable on this broker")
		}
		return m.Ops.execute(time.Now().UTC(), r, m.Metrics)
	case "health-snat":
		return m.portPressure(ctx, r.Health.Owner)
	case "health-events":
		return m.conntrackEvents(ctx), nil
	case "health-active", "health-memory":
		return m.destinationScan(ctx, r.Action, r.Configuration)
	case "pool-action":
		return m.poolAction(ctx, r)
	case "memory-clear":
		if len(r.Selected) != 1 || !validScan(r.Selected[0].ID, r.Selected[0].Revision) {
			return nil, errCounters
		}
		return m.call(ctx, "memory-clear", "", r.Selected[0].ID, r.Selected[0].Revision)
	case "health-flows":
		return m.flowCounts(ctx, r.Health.Owner)
	case "health-mtu":
		return m.pathMTU(ctx, r.Health.Owner)
	case "optimize", "optimize-plan", "optimize-apply", "optimize-undo", "optimize-remove":
		return m.optimize(ctx, r)
	case "history", "history-review", "history-restore":
		return m.history(ctx, r)
	case "diagnose":
		return m.diagnose(ctx, r.Health.Owner)
	case "connection-path":
		return m.connectionPath(ctx, r.Health.Owner)
	case "connection-test":
		return m.connectionTest(ctx, r.Test)
	case "gre-quality":
		return m.greQuality(ctx, r.Health.Owner)
	case "node-probes":
		return m.nodeProbes(ctx), nil
	case "dns", "dns-test", "dns-resolve", "dns-apply", "dns-restore", "dns-policy", "dns-refresh":
		return m.dns(ctx, r)
	case "firewall", "firewall-apply", "firewall-confirm", "firewall-revert", "firewall-repair":
		return m.firewall(ctx, r)
	case "addresses", "address-replace", "address-extra-add", "address-extra-keep", "address-extra-delete":
		return m.addresses(ctx, r)
	case "ui-order", "ui-order-save":
		return m.order(r)
	case "change-pending", "change-confirm", "change-revert":
		return m.safeChange(ctx, r)
	case "notifications", "notifications-read", "notifications-clear", "notifications-node", "notifications-configure", "notifications-test":
		return m.notifications(ctx, r)
	case "engine-releases":
		return m.engineReleases(ctx), nil
	case "engine-rollback":
		if len(r.Components) != 1 || !digestValid(r.EngineRevision) {
			return nil, errors.New("invalid recovery request")
		}
		if _, ok := pinnedEngines[r.Components[0]]; !ok {
			return nil, errors.New("unsupported engine recovery")
		}
		out, err := m.call(ctx, "component-rollback", "", r.Components[0], r.EngineRevision)
		m.clearComponentCaches()
		return out, err
	case "engine-update":
		return m.updateEngine(ctx, r)
	case "configuration-import-review", "configuration-import-apply":
		return m.importConfiguration(ctx, r.Import, r.Action == "configuration-import-apply")
	case "backup-export", "backup-review", "backup-restore", "backup-snapshot":
		return m.backup(ctx, r.Action, r.Backup)
	case "backup-progress":
		return m.restore.view(), nil
	case "backup-activate":
		return m.ActivateRestore(ctx)
	case "snapshots", "snapshots-configure", "snapshots-run", "snapshots-delete":
		return m.snapshots(ctx, r)
	case "quick-setup":
		return m.quickSetup(ctx, r.Setup)
	case "prometheus", "prometheus-settings", "prometheus-configure":
		return m.prometheus(r)
	case "configuration":
		return m.Configuration(ctx, r.Configuration)
	case "configuration-review", "configuration-apply":
		next, view, e := m.ReviewConfiguration(ctx, r.Configuration)
		if e != nil {
			return nil, e
		}
		if r.Action == "configuration-review" {
			return view, nil
		}
		return m.Execute(ctx, Request{Action: "update", Connection: next, Selected: []Selection{{ID: r.Configuration.ID, Revision: r.Configuration.Revision}}})
	case "inventory":
		return m.Inventory(ctx)
	case "capabilities":
		return model.Capabilities(), nil
	case "resource-rename":
		v := r.ResourceName
		parts := strings.Split(v.Revision, ":")
		if len(parts) != 2 || !digestValid(parts[0]) || (parts[1] != "-" && !digestValid(parts[1])) {
			return nil, errors.New("invalid display-name revision; refresh inventory")
		}
		if !ServiceOK(v.ID) || (!greID.MatchString(v.ID) && !reverseID.MatchString(v.ID)) || (v.Name != "" && !resourceNameValid(v.Name)) {
			return nil, errors.New("name must be up to 40 ASCII letters, digits, spaces, dots, dashes or underscores")
		}
		name := v.Name
		if name == "" {
			name = "-"
		}
		return m.call(ctx, "resource-rename", name+"\n", v.ID, v.Revision)
	case "create":
		r.Connection = r.Connection.WithCreationDefaults()
		rows, e := r.Connection.Rows("F000000")
		if e != nil {
			return nil, e
		}
		return m.call(ctx, "create", strings.Join(rows, "\n")+"\n")
	case "update", "enable", "disable", "delete":
		_, raw, e := m.state(ctx)
		if e != nil {
			return nil, e
		}
		if len(r.Selected) < 1 || len(r.Selected) > 128 {
			return nil, errors.New("select 1–128 connections")
		}
		rows := []string{}
		seen := map[string]bool{}
		for _, selection := range r.Selected {
			row, ok := raw[selection.ID]
			if !ok || selection.Revision != model.Revision(row) || seen[selection.ID] {
				return nil, errors.New("selection changed; refresh the list")
			}
			seen[selection.ID] = true
			rows = append(rows, row)
		}
		if r.Action == "update" {
			if len(rows) != 1 {
				return nil, errors.New("edit one connection")
			}
			next, e := r.Connection.EditRows(r.Selected[0].ID)
			if e != nil {
				return nil, e
			}
			rows = append(rows, next...)
		}
		return m.call(ctx, r.Action, strings.Join(rows, "\n")+"\n")
	case "plan", "doctor":
		return m.call(ctx, r.Action, "")
	case "install":
		if len(r.Components) == 0 || len(r.Components) > 8 {
			return nil, errors.New("select components")
		}
		for _, component := range r.Components {
			if !oneOf(component, "iptables", "nftables", "conntrack", "haproxy", "realm", "frp", "rathole", "backhaul", "gost") {
				return nil, errors.New("unknown component")
			}
		}
		out, err := m.call(ctx, "install", "", r.Components...)
		m.clearComponentCaches()
		return out, err
	case "gre-create", "gre-update", "gre-create-many", "gre-history", "gre-restore", "gre-options":
		return m.gre(ctx, r)
	case "gre-delete":
		if !greID.MatchString(r.Service) || !ServiceOK(r.Service) {
			return nil, errors.New("invalid GRE ID")
		}
		return m.call(ctx, "gre-delete", "", strings.TrimPrefix(r.Service, "gre-tun-"))
	case "reverse-create", "reverse-delete", "reverse-settings", "reverse-peer", "reverse-update", "reverse-history", "reverse-restore":
		return m.reverse(ctx, r)
	case "service", "logs":
		if !ServiceOK(r.Service) {
			return nil, errors.New("unmanaged service")
		}
		if _, e := os.Stat(filepath.Join(m.UnitDir, r.Service+".service")); e != nil {
			return nil, e
		}
		if r.Action == "logs" {
			return m.Runner.Run(ctx, "journalctl", []string{"-u", r.Service, "-n", "100", "--no-pager", "--output=short-iso"}, "")
		}
		if oneOf(r.Verb, "enable", "disable") && (greID.MatchString(r.Service) || reverseID.MatchString(r.Service)) {
			// Turning a tunnel off also keeps it off after a reboot.
			return m.Runner.Run(ctx, "systemctl", []string{r.Verb, "--now", r.Service}, "")
		}
		if !oneOf(r.Verb, "start", "stop", "restart") {
			return nil, errors.New("invalid service action")
		}
		return m.Runner.Run(ctx, "systemctl", []string{r.Verb, r.Service}, "")
	case "metrics":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		return m.Metrics.Summary(), nil
	case "metrics-history":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		return m.Metrics.Archive(r.Traffic.ID)
	case "metrics-live":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		return m.Metrics.Live(ctx), nil
	case "metrics-usage":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		return m.Metrics.Usage(r.Usage)
	case "metrics-configure":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		inventory, e := m.Inventory(ctx)
		if e != nil {
			return nil, e
		}
		if r.MetricsRevision != nil {
			return trafficReceipt(m.Metrics.Configure(ctx, r.Metrics, inventory, *r.MetricsRevision))
		}
		return trafficReceipt(m.Metrics.Configure(ctx, r.Metrics, inventory))
	case "metrics-reset", "metrics-policy", "metrics-forget":
		if m.Metrics == nil {
			return nil, errors.New("metrics unavailable")
		}
		inventory, e := m.Inventory(ctx)
		if e != nil {
			return nil, e
		}
		return trafficReceipt(m.Metrics.Change(ctx, r.Action, r.Traffic, inventory))
	default:
		return nil, errors.New("unsupported operation")
	}
}
func (m *Manager) call(ctx context.Context, action, input string, args ...string) (string, error) {
	out, e := invoke(ctx, m.Runner, action, input, args...)
	if e != nil {
		return out, fmt.Errorf("%w: %s", e, out)
	}
	return out, nil
}
func oneOf(value string, values ...string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

var instanceName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
var sharedToken = regexp.MustCompile(`^[a-zA-Z0-9_-]{24,128}$`)
var safePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)
var noiseKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

func (r Reverse) Input() (string, error) {
	if !slices.Contains(model.ReverseEngines, r.Engine) || !instanceName.MatchString(r.Name) || !oneOf(r.Role, "entrance", "destination") || !oneOf(r.Protocol, "tcp", "udp", "both") || !sharedToken.MatchString(r.Token) {
		return "", errors.New("invalid reverse name, role, protocol or shared token")
	}
	for _, value := range []string{r.Host, r.LocalIP} {
		ip, e := netip.ParseAddr(value)
		if e != nil || ip.Zone() != "" {
			return "", errors.New("enter literal IP addresses")
		}
	}
	for _, port := range []int{r.Control, r.Public, r.LocalPort} {
		if port < 1 || port > 65535 {
			return "", errors.New("invalid reverse port")
		}
	}
	if r.Control == r.Public {
		return "", errors.New("control and public ports must differ")
	}
	if r.Engine == "frp" {
		if !oneOf(r.Transport, "tcp", "websocket", "wss", "quic", "kcp") || !instanceName.MatchString(r.Group) {
			return "", errors.New("invalid FRP transport, protocol or group")
		}
		if r.Transport == "wss" && (!safePath.MatchString(r.Certificate) || r.Internal < 1 || r.Internal > 65535) {
			return "", errors.New("WSS needs a local certificate/CA path and internal port")
		}
	}
	if r.Engine == "rathole" {
		// "plain" is unencrypted TCP and "websocket" plain WebSocket; "tls"
		// and "wss" carry a paired certificate. Anything else older clients
		// send is the Noise preset.
		if !slices.Contains(model.RatholeTransports, r.Transport) {
			r.Transport = "noise"
		}
		if r.Transport == "noise" && r.Role == "destination" && !noiseKey.MatchString(r.Key) {
			return "", errors.New("enter the entrance Noise public key")
		}
		if model.RatholeTLS(r.Transport) {
			if e := ratholeTLS(r); e != nil {
				return "", e
			}
		} else {
			r.Certificate = ""
			if r.Transport != "noise" {
				r.Key = ""
			}
		}
	}
	if r.Engine == "backhaul" {
		// The entrance holds the target the destination dials; 0.7.2 cannot
		// parse an IPv6 target. Keys, groups and certificates are not used: a
		// WSS entrance makes its own certificate.
		if !model.BackhaulProtocol(r.Transport, r.Protocol) {
			return "", errors.New("this Backhaul transport does not carry that protocol")
		}
		if ip, _ := netip.ParseAddr(r.LocalIP); r.Role == "entrance" && !ip.Is4() {
			return "", errors.New("Backhaul needs an IPv4 destination service address")
		}
		r.Mux, r.Group, r.Key, r.Certificate, r.Internal = false, "", "", "", 0
	}
	if r.Engine == "gost" {
		// Every relay transport carries TCP and UDP; there are no keys, groups or
		// certificate files (GOST serves a generated certificate).
		if !slices.Contains(model.GostTransports, r.Transport) {
			return "", errors.New("unsupported GOST transport")
		}
		r.Mux, r.Group, r.Key, r.Certificate, r.Internal = false, "", "", "", 0
	}
	if r.Wire != "" || r.MetricsPort != 0 {
		if r.Engine != "frp" || !oneOf(r.Wire, "", "v1", "v2") || (r.Wire != "" && r.Role != "destination") || r.MetricsPort < 0 || r.MetricsPort > 65535 ||
			(r.MetricsPort != 0 && (r.MetricsPort < 1024 || r.MetricsPort == r.Control || r.MetricsPort == r.Public || r.MetricsPort == r.LocalPort || r.MetricsPort == r.Internal)) {
			return "", errors.New("invalid FRP wire protocol or metrics port")
		}
		// The key slot is unused by FRP. Keep the legacy row for default settings.
		wire := r.Wire
		if wire == "" {
			wire = "auto"
		}
		r.Key = wire + ":" + strconv.Itoa(r.MetricsPort)
	} else if r.Engine == "frp" {
		r.Key = ""
	}
	fields := []string{r.Engine, r.Name, r.Role, r.Host, strconv.Itoa(r.Control), strconv.Itoa(r.Public), r.LocalIP, strconv.Itoa(r.LocalPort), r.Protocol, r.Transport, strconv.FormatBool(r.Mux), r.Token, r.Group, r.Key, r.Certificate, strconv.Itoa(r.Internal)}
	for i, value := range fields {
		if value == "" {
			fields[i] = "-"
		}
		if strings.ContainsAny(value, "\t\n\r") {
			return "", errors.New("invalid field")
		}
	}
	return strings.Join(fields, "\t") + "\n", nil
}
func hostInfo() Host {
	host, _ := os.Hostname()
	h := Host{Hostname: host, OS: "Linux", Addresses: []string{}}
	if c, e := config.Load(config.DefaultPath); e == nil {
		h.PublicIP = c.PublicIP
	}
	if data, e := os.ReadFile("/etc/os-release"); e == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				h.OS = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			}
		}
	}
	h.Addresses = localAddresses()
	if data, e := os.ReadFile("/proc/uptime"); e == nil {
		v := strings.Fields(string(data))
		if len(v) > 0 {
			seconds, _ := strconv.ParseFloat(v[0], 64)
			h.Uptime = (time.Duration(seconds) * time.Second).Round(time.Minute).String()
		}
	}
	if data, e := os.ReadFile("/proc/meminfo"); e == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 {
				n, _ := strconv.ParseUint(f[1], 10, 64)
				if f[0] == "MemTotal:" {
					h.MemoryTotal = n * 1024
				}
				if f[0] == "MemAvailable:" {
					h.MemoryAvailable = n * 1024
				}
			}
		}
	}
	if data, e := os.ReadFile("/proc/loadavg"); e == nil {
		f := strings.Fields(string(data))
		if len(f) > 2 {
			h.Load = strings.Join(f[:3], " ")
		}
	}
	return h
}
