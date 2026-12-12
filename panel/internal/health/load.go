package health

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The server's own load. A short peak is normal on a busy relay, so only the
// average of a whole window counts, and the state ends only once the average
// is clearly below the limit again.
const (
	LoadCPU    = "cpu"
	LoadMemory = "memory"
	LoadDisk   = "disk"
	// loadSlack keeps an average that hovers around the limit from flapping.
	loadSlack = 5
)

// loadResources is the order warnings are listed in.
var loadResources = []string{LoadCPU, LoadMemory, LoadDisk}

// LoadLimits are the averages, in percent, that count as high; 0 turns a
// resource off. Minutes is the window.
type LoadLimits struct {
	CPU     int `json:"cpu"`
	Memory  int `json:"memory"`
	Disk    int `json:"disk"`
	Minutes int `json:"minutes"`
}

func defaultLoadLimits() LoadLimits {
	return LoadLimits{CPU: 90, Memory: 90, Disk: 90, Minutes: 5}
}

func (l LoadLimits) of(resource string) int {
	switch resource {
	case LoadCPU:
		return l.CPU
	case LoadMemory:
		return l.Memory
	}
	return l.Disk
}

func (l LoadLimits) validate() error {
	for _, r := range loadResources {
		if v := l.of(r); v != 0 && (v < 50 || v > 99) {
			return errors.New("server load limits must be 0 (off) or 50–99 percent")
		}
	}
	if l.Minutes < 2 || l.Minutes > 60 {
		return errors.New("server load must stay high for 2–60 minutes")
	}
	return nil
}

// HighLoad is a resource whose average has been at or above its limit since
// the start of the window that showed it.
type HighLoad struct {
	Resource string    `json:"resource"`
	Percent  float64   `json:"percent"`
	Since    time.Time `json:"since"`
}

type loadSample struct {
	at    time.Time
	share map[string]float64
}

// loadWatch keeps the samples of one window in memory; nothing is stored.
type loadWatch struct {
	samples []loadSample
	high    map[string]HighLoad
}

func (w *loadWatch) observe(now time.Time, limits LoadLimits, step time.Duration, h *HostSnapshot) {
	// After a pause (suspend, a long stall) the old samples say nothing.
	if n := len(w.samples); n > 0 && now.Sub(w.samples[n-1].at) > 3*step {
		w.samples = nil
	}
	s := loadSample{at: now, share: map[string]float64{}}
	for r, v := range map[string]*float64{LoadCPU: h.CPU, LoadMemory: h.Memory, LoadDisk: h.Disk} {
		if v != nil {
			s.share[r] = *v
		}
	}
	w.samples = append(w.samples, s)
	start := now.Add(-time.Duration(limits.Minutes) * time.Minute)
	// One sample at or before the start proves the window is covered.
	first := 0
	for first+1 < len(w.samples) && !w.samples[first+1].at.After(start) {
		first++
	}
	w.samples = slices.Delete(w.samples, 0, first)
	covered := !w.samples[0].at.After(start)
	for _, r := range loadResources {
		w.judge(r, limits.of(r), start, covered)
	}
}

func (w *loadWatch) judge(resource string, limit int, start time.Time, covered bool) {
	if limit == 0 {
		delete(w.high, resource)
		return
	}
	sum, n := 0.0, 0
	for _, s := range w.samples {
		if v, ok := s.share[resource]; ok && s.at.After(start) {
			sum += v
			n++
		}
	}
	if !covered || n == 0 {
		return
	}
	mean := round1(sum / float64(n))
	state, known := w.high[resource]
	switch {
	case known && mean < float64(limit-loadSlack):
		delete(w.high, resource)
	case known:
		state.Percent = mean
		w.high[resource] = state
	case mean >= float64(limit):
		if w.high == nil {
			w.high = map[string]HighLoad{}
		}
		w.high[resource] = HighLoad{Resource: resource, Percent: mean, Since: start}
	}
}

func (w *loadWatch) list() []HighLoad {
	out := []HighLoad{}
	for _, r := range loadResources {
		if s, ok := w.high[r]; ok {
			out = append(out, s)
		}
	}
	return out
}

// HighLoads lists what is under sustained load now.
func (m *Monitor) HighLoads() []HighLoad {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load.list()
}

// memoryShare is the part of memory programs cannot have, from /proc/meminfo.
func memoryShare(text string) *float64 {
	var total, available float64
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, e := strconv.ParseFloat(f[1], 64)
		if e != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			available = v
		}
	}
	if total <= 0 || available > total {
		return nil
	}
	p := round1(100 * (total - available) / total)
	return &p
}

// usedShare is what df shows: the used part of what is not reserved for root.
func usedShare(blocks, free, available uint64) *float64 {
	if free > blocks {
		return nil
	}
	used := blocks - free
	if used+available == 0 {
		return nil
	}
	p := math.Min(100, round1(100*float64(used)/float64(used+available)))
	return &p
}
