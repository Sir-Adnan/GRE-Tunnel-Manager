package health

import (
	"strconv"
	"strings"
)

// NetworkPressure is a host-wide interval, not attribution to one listener.
// Nil readings mean there was no comparable baseline.
type NetworkPressure struct {
	Core     *int     `json:"core,omitempty"`
	Peak     *float64 `json:"peak_softirq,omitempty"`
	Dropped  *uint64  `json:"dropped,omitempty"`
	Squeezed *uint64  `json:"squeezed,omitempty"`
}

type queues struct{ drop, squeeze uint64 }

func readQueues(data string) []queues {
	var out []queues
	for line := range strings.Lines(data) {
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil
		}
		d, e := strconv.ParseUint(f[1], 16, 32)
		s, err := strconv.ParseUint(f[2], 16, 32)
		if e != nil || err != nil {
			return nil
		}
		out = append(out, queues{d, s})
	}
	return out
}

func (h *HostSampler) network(data string) *NetworkPressure {
	n := new(NetworkPressure)
	next := make(map[int]cpuTimes, len(h.cores))
	for line := range strings.Lines(data) {
		name, rest, ok := strings.Cut(line, " ")
		if !ok || !strings.HasPrefix(name, "cpu") {
			break
		}
		if name == "cpu" {
			continue
		}
		id, err := strconv.Atoi(name[3:])
		if err != nil || id < 0 {
			continue
		}
		v := parseCPU("cpu " + rest)
		old := h.cores[id]
		next[id] = v
		if !old.valid || !v.valid || v.total <= old.total || v.softirq < old.softirq || v.softirq-old.softirq > v.total-old.total {
			continue
		}
		share := round1(100 * float64(v.softirq-old.softirq) / float64(v.total-old.total))
		if n.Peak == nil || share > *n.Peak {
			n.Core, n.Peak = &id, &share
		}
	}
	h.cores = next
	var q []queues
	if raw, err := h.read("/proc/net/softnet_stat"); err == nil {
		q = readQueues(string(raw))
	}
	previous := h.queues
	h.queues = q
	if len(q) == 0 || len(q) != len(previous) {
		return n
	}
	var drop, squeeze uint64
	for i, v := range q {
		if v.drop < previous[i].drop || v.squeeze < previous[i].squeeze {
			return n
		}
		drop += v.drop - previous[i].drop
		squeeze += v.squeeze - previous[i].squeeze
	}
	n.Dropped, n.Squeezed = &drop, &squeeze
	return n
}
