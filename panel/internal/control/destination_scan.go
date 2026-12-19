package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

type flowCache struct {
	mu   sync.Mutex
	at   time.Time
	last FlowCounts
}

type destinationReport struct {
	Tracked  map[string][2]int `json:"tracked,omitempty"`
	Time     time.Time         `json:"time"`
	Status   string            `json:"status"`
	Active   map[string]int    `json:"active,omitempty"`
	Used     int               `json:"used"`
	Capacity int               `json:"capacity,omitempty"`
}

var scanRevision = regexp.MustCompile("^[a-f0-9]{64}$")

func validScan(id, revision string) bool {
	return model.IDPattern.MatchString(id) && scanRevision.MatchString(revision)
}

// Active counts and SNAT diagnostics share one host-wide rate limit.
// A memory count reads only the one named map, on a separate cooldown.
func (m *Manager) destinationScan(ctx context.Context, action string, in ConfigInput) (destinationReport, error) {
	if !validScan(in.ID, in.Revision) {
		return destinationReport{}, errors.New("invalid connection revision")
	}
	op, gate := "forward-active", &m.scan
	if action == "health-memory" {
		op, gate = "memory-info", &m.memoryScan
	}
	now := time.Now().UTC()
	v := destinationReport{Time: now, Status: "busy"}
	if !gate.mu.TryLock() {
		return v, nil
	}
	defer gate.mu.Unlock()
	if now.Before(gate.next) {
		return v, nil
	}
	gate.next = now.Add(30 * time.Second)
	step, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := invoke(step, m.Runner, op, "", in.ID, in.Revision)
	v.Status = "unavailable"
	if err != nil {
		return v, nil
	}
	raw = strings.TrimSpace(raw)
	if op == "memory-info" {
		name, capacity, ok := mapDescriptor(in.ID, raw)
		if !ok {
			return v, nil
		}
		count, err := countMemory(step, name, capacity)
		if err == nil {
			v.Used, v.Capacity, v.Status = count, capacity, "ok"
		}
		return v, nil
	}
	return parseActive(v, raw), nil
}

var memoryName = regexp.MustCompile("^mem_F[0-9]{6}_[a-f0-9]{32}$")

func mapDescriptor(id, raw string) (string, int, bool) {
	f := strings.Fields(raw)
	if len(f) != 2 || !memoryName.MatchString(f[0]) || !strings.HasPrefix(f[0], "mem_"+id+"_") || !oneOf(f[1], "8192", "32768", "65536", "131072", "262144") {
		return "", 0, false
	}
	capacity, _ := strconv.Atoi(f[1])
	return f[0], capacity, true
}

func parseActive(v destinationReport, raw string) destinationReport {
	if raw == "missing" {
		v.Status = "missing"
		return v
	}
	rows := strings.Split(raw, "\n")
	if len(rows) > 32 {
		return v
	}
	active := map[string]int{}
	tracked := map[string][2]int{}
	total := 0
	sum := 0
	for _, row := range rows {
		f := strings.Fields(row)
		if (len(f) != 7 && len(f) != 5) || f[0] != "active" {
			return v
		}
		ip, e := netip.ParseAddr(f[1])
		first, e1 := strconv.ParseUint(f[2], 10, 16)
		last, e2 := strconv.ParseUint(f[3], 10, 16)
		n, e3 := strconv.Atoi(f[4])
		if e != nil || ip.Zone() != "" || e1 != nil || e2 != nil || e3 != nil || first == 0 || first > last || n < 0 || n > 2000000-sum {
			return v
		}
		endpoint := netip.AddrPortFrom(ip, uint16(first)).String()
		if last != first {
			endpoint += "-" + strconv.Itoa(int(last))
		}
		if _, dup := active[endpoint]; dup {
			return v
		}
		if len(f) == 7 {
			tcp, e1 := strconv.ParseUint(f[5], 10, 32)
			udp, e2 := strconv.ParseUint(f[6], 10, 32)
			if e1 != nil || e2 != nil || tcp+udp > uint64(2000000-total) || tcp+udp < uint64(n) || udp > uint64(n) {
				return v
			}
			total += int(tcp + udp)
			tracked[endpoint] = [2]int{int(tcp), int(udp)}
		}
		active[endpoint] = n
		sum += n
	}
	if len(tracked) == len(active) {
		v.Tracked = tracked
	}
	v.Status, v.Active = "ok", active
	return v
}

func (d *Demo) destinationScan(r Request) (json.RawMessage, error) {
	id, rev := r.Configuration.ID, r.Configuration.Revision
	if r.Action == "memory-clear" {
		if len(r.Selected) != 1 {
			return nil, errCounters
		}
		id, rev = r.Selected[0].ID, r.Selected[0].Revision
	}
	for _, c := range d.inventory.Connections {
		if c.ID != id || c.Revision != rev || !c.Enabled || c.Engine != "nftables" {
			continue
		}
		v := destinationReport{Time: time.Now().UTC(), Status: "ok"}
		if r.Action == "health-active" {
			v.Active = map[string]int{}
			v.Tracked = map[string][2]int{}
			for i, t := range c.Targets {
				n := 1200 / (i + 1)
				v.Active[t.Endpoint()] = n
				udp := 0
				if c.Protocol == "udp" {
					udp = n
				} else if c.Protocol == "both" {
					udp = n / 4
				}
				v.Tracked[t.Endpoint()] = [2]int{n - udp, udp}
			}
		} else if c.StickySeconds == 0 {
			break
		} else if r.Action == "memory-clear" {
			if d.cleared == nil {
				d.cleared = map[string]bool{}
			}
			d.cleared[id] = true
			return json.Marshal("ok")
		} else {
			v.Capacity = c.StickyCapacity
			if v.Capacity == 0 {
				v.Capacity = 131072
			}
			if !d.cleared[id] {
				v.Used = v.Capacity * 84 / 100
			}
		}
		return json.Marshal(v)
	}
	return nil, errCounters
}
