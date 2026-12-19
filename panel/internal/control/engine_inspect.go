package control

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Distribution packages can carry backports. These upstream values are display
// only and never enter the package selection or download path.
var distributionSources = map[string]string{
	"nftables": "https://www.netfilter.org/projects/nftables/downloads.html",
	"iptables": "https://www.netfilter.org/projects/iptables/downloads.html",
	"haproxy":  "https://www.haproxy.org/",
}
var stableArchive = regexp.MustCompile(`href="(?:files/|/download/[0-9]+\.[0-9]+/src/)(nftables|iptables|haproxy)-([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.tar\.(?:xz|gz)"`)

func upstreamVersions(id, html string) (stable, lts string) {
	for _, row := range strings.Split(html, "</tr>") {
		for _, m := range stableArchive.FindAllStringSubmatch(row, 128) {
			if m[1] != id || strings.Contains(row, "(unmaintained)") {
				continue
			}
			if stable == "" || newerEngine(m[2], stable) {
				stable = m[2]
			}
			if id == "haproxy" && strings.Contains(row, "(LTS)") && (lts == "" || newerEngine(m[2], lts)) {
				lts = m[2]
			}
		}
	}
	return
}

func distributionUpstream(ctx context.Context, client *http.Client, id string) (string, string) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, distributionSources[id], nil)
	if e != nil {
		return "", ""
	}
	res, e := client.Do(req)
	if e != nil {
		return "", ""
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", ""
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 524289))
	if e != nil || len(data) > 524288 {
		return "", ""
	}
	return upstreamVersions(id, string(data))
}

type EngineHistory struct {
	Previous string `json:"previous"`
	Updated  int64  `json:"updated"`
	Revision string `json:"revision"`
}

func parseEngineHistory(out string) map[string]EngineHistory {
	h := map[string]EngineHistory{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || !digestValid(f[3]) {
			continue
		}
		_, ok := pinnedEngines[f[0]]
		stamp, err := strconv.ParseInt(f[2], 10, 64)
		v := engineVersion.FindString(f[1])
		if ok && v != "" && v == f[1] && err == nil && stamp > 0 {
			h[f[0]] = EngineHistory{v, stamp, f[3]}
		}
	}
	return h
}

// One bounded systemd snapshot on manual check. CPU is cumulative service
// time, not a percentage or an estimate of the kernel forwarding cost.
type EngineUnit struct {
	ID       string  `json:"id"`
	Memory   *uint64 `json:"memory,omitempty"`
	CPU      *uint64 `json:"cpu_ns,omitempty"`
	Restarts *uint64 `json:"restarts,omitempty"`
}

func unitCounter(s string) *uint64 {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == ^uint64(0) {
		return nil
	}
	return &v
}
func parseEngineUnits(raw string) []EngineUnit {
	var units []EngineUnit
	if len(raw) >= 262144 {
		return nil
	}
	for _, block := range strings.Split(raw, "\n\n") {
		u := EngineUnit{}
		for _, s := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(s, "=")
			switch k {
			case "Id":
				u.ID = strings.TrimSuffix(v, ".service")
			case "MemoryCurrent":
				u.Memory = unitCounter(v)
			case "CPUUsageNSec":
				u.CPU = unitCounter(v)
			case "NRestarts":
				u.Restarts = unitCounter(v)
			}
		}
		if ServiceOK(u.ID) && strings.HasPrefix(u.ID, "gtm-") && len(units) < 512 {
			units = append(units, u)
		}
	}
	return units
}
func (m *Manager) inspectEngines(ctx context.Context, rows []EngineRelease) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := m.call(ctx, "component-history", "")
	history := parseEngineHistory(raw)
	stats, e := m.Runner.Run(ctx, "systemctl", []string{"show", "--no-pager", "--property=Id,MemoryCurrent,CPUUsageNSec,NRestarts", "gtm-*.service"}, "")
	var units []EngineUnit
	if e == nil {
		units = parseEngineUnits(stats)
	}
	for i := range rows {
		r := &rows[i]
		if h, ok := history[r.ID]; err == nil && ok && r.Installed != "" {
			r.History = &h
		}
		r.Checked = time.Now().Unix()
		if r.ID == "nftables" || r.ID == "iptables" {
			continue
		}
		for _, u := range units {
			if strings.HasPrefix(u.ID, "gtm-"+r.ID+"-") || ((r.ID == "realm" || r.ID == "haproxy") && strings.HasPrefix(u.ID, "gtm-F")) {
				r.Units = append(r.Units, u)
			}
		}
	}
}

func (m *Manager) inspectBuild(ctx context.Context, r *EngineRelease) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	switch r.ID {
	case "realm":
		out, err := m.Runner.Run(ctx, "realm", []string{"--version"}, "")
		if err != nil || parseEngineVersion("realm", out) == "" {
			return
		}
		var flags []string
		for _, v := range []string{"brutal", "batched-udp", "proxy", "balance", "transport", "multi-thread"} {
			if strings.Contains(out, "["+v+"]") {
				flags = append(flags, v)
			}
		}
		r.Build = strings.Join(flags, ", ")
	case "nftables", "haproxy", "frp":
		r.Native = "unavailable"
		if _, e := m.call(ctx, "component-probe", "", r.ID); e == nil {
			r.Native = "verified"
		}
	}
}
