package control

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// A diagnostic reference for translated high ports, not an allocation guarantee.
const highPorts = 65536 - 1024

type portGroup struct {
	Protocol string `json:"protocol"`
	Endpoint string `json:"endpoint"`
	Source   string `json:"source"`
	Used     int    `json:"used"`
}
type portReport struct {
	Time      time.Time   `json:"time"`
	Status    string      `json:"status"`
	Groups    int         `json:"groups"`
	Reference int         `json:"reference"`
	Peaks     []portGroup `json:"peaks"`
}

type scanGuard struct {
	mu   sync.Mutex
	next time.Time
}

// Host-wide limit, shared by all users and forwards. Manual checks and the optional health watch share this guard.
func (m *Manager) portPressure(ctx context.Context, id string) (portReport, error) {
	if !model.IDPattern.MatchString(id) {
		return portReport{}, errors.New("invalid connection ID")
	}
	now := time.Now().UTC()
	v := portReport{Status: "busy", Time: now, Reference: highPorts, Peaks: []portGroup{}}
	if !m.scan.mu.TryLock() {
		return v, nil
	}
	defer m.scan.mu.Unlock()
	if now.Before(m.scan.next) {
		return v, nil
	}
	m.scan.next = now.Add(30 * time.Second)
	step, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := invoke(step, m.Runner, "snat-pressure", "", id)
	if err != nil {
		v.Status = "unavailable"
		return v, nil
	}
	return parsePorts(v, raw), nil
}

func parsePorts(v portReport, raw string) portReport {
	v.Status = "unavailable"
	if strings.TrimSpace(raw) == "missing" {
		v.Status = "missing"
		return v
	}
	rows := strings.Split(strings.TrimSpace(raw), "\n")
	last := strings.Fields(rows[len(rows)-1])
	if len(last) != 2 || last[0] != "groups" {
		return v
	}
	groups, err := strconv.Atoi(last[1])
	if err != nil || groups < 0 || groups > 8192 || len(rows)-1 != min(12, groups) {
		return v
	}
	peaks := []portGroup{}
	for _, line := range rows[:len(rows)-1] {
		f := strings.Fields(line)
		if len(f) != 5 || !oneOf(f[0], "tcp", "udp") {
			return v
		}
		target, e1 := netip.ParseAddr(f[1])
		source, e2 := netip.ParseAddr(f[3])
		port, e3 := strconv.ParseUint(f[2], 10, 16)
		used, e4 := strconv.Atoi(f[4])
		if e1 != nil || e2 != nil || source.BitLen() != target.BitLen() || source.Zone() != "" || target.Zone() != "" || e3 != nil || port == 0 || e4 != nil || used <= 0 || used > 2000000 {
			return v
		}
		peaks = append(peaks, portGroup{f[0], netip.AddrPortFrom(target, uint16(port)).String(), source.String(), used})
	}
	v.Groups, v.Peaks, v.Status = groups, peaks, "ok"
	return v
}

type eventReport struct {
	Time      time.Time `json:"time"`
	Available bool      `json:"available"`
	Drops     uint64    `json:"drops"`
	Early     uint64    `json:"early_drops"`
	Failed    uint64    `json:"insert_failed"`
}

// conntrack -S is a cheap aggregate fallback when procfs omits the counters.
// Keep this manual and separate from the monitor's deltas.
func (m *Manager) conntrackEvents(ctx context.Context) eventReport {
	step, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := invoke(step, m.Runner, "conntrack-events", "")
	if err != nil || len(raw) >= 262144 {
		return eventReport{}
	}
	return parseEvents(raw)
}

func parseEvents(raw string) eventReport {
	var v eventReport
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		values := map[string]uint64{}
		for _, pair := range strings.Fields(line) {
			k, s, ok := strings.Cut(pair, "=")
			n, err := strconv.ParseUint(s, 10, 64)
			if !ok || err != nil {
				return eventReport{}
			}
			values[k] = n
		}
		for _, key := range []string{"cpu", "drop", "early_drop", "insert_failed"} {
			if _, ok := values[key]; !ok {
				return eventReport{}
			}
		}
		v.Drops += values["drop"]
		v.Early += values["early_drop"]
		v.Failed += values["insert_failed"]
	}
	v.Time = time.Now().UTC()
	v.Available = true
	return v
}
