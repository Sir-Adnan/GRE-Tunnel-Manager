package control

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
)

// One read of the forward chain per full round, only for opted-in listeners.
// A combined listener aggregates both protocols. No per-client data is read.
type pathActivity struct{ previous map[string]bytePair }
type bytePair struct{ out, back uint64 }

func (w *pathActivity) sample(ctx context.Context, m *Manager, ts []health.Target) {
	type endpoint struct {
		id, ip string
		port   int
	}
	keys := map[endpoint]string{}
	for _, t := range ts {
		if t.Kind == health.KindPassive || t.Method == health.Hybrid {
			keys[endpoint{t.Owner, t.Address, t.Port}] = t.Key
		}
	}
	if len(keys) == 0 {
		w.previous = nil
		return
	}
	next := make(map[string]bytePair, len(keys))
	limit, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	out, e := invoke(limit, m.Runner, "health-activity", "")
	if e == nil && len(out) < 262144 {
		for line := range strings.SplitSeq(out, "\n") {
			if !strings.Contains(line, " accept comment \"gtm-F") {
				continue
			}
			fields := strings.Fields(line)
			id := strings.TrimSuffix(strings.TrimPrefix(fields[len(fields)-1], "\"gtm-"), "\"")
			for i, token := range fields {
				if (token != "saddr" && token != "daddr") || i+4 >= len(fields) || (fields[i+3] != "sport" && fields[i+3] != "dport") {
					continue
				}
				a, err := netip.ParseAddr(fields[i+1])
				if err != nil {
					continue
				}
				start, _, _ := strings.Cut(fields[i+4], "-")
				port, err := strconv.Atoi(start)
				if err != nil {
					continue
				}
				key := keys[endpoint{id, a.String(), port}]
				if key == "" {
					key = keys[endpoint{id, a.String(), 0}]
				}
				if key == "" {
					break
				}
				for j := i + 5; j+1 < len(fields); j++ {
					if fields[j] != "bytes" {
						continue
					}
					b, err := strconv.ParseUint(fields[j+1], 10, 64)
					if err != nil {
						break
					}
					v := next[key]
					if token == "daddr" {
						v.out += b
					} else {
						v.back += b
					}
					next[key] = v
					break
				}
				break
			}
		}
	}
	for i, t := range ts {
		if t.Kind != health.KindPassive && t.Method != health.Hybrid {
			continue
		}
		v, found := next[t.Key]
		old, known := w.previous[t.Key]
		state := "unknown"
		if found && known && old.out <= v.out && old.back <= v.back {
			switch {
			case old.out < v.out && old.back < v.back:
				state = "both"
			case old != v:
				state = "one"
			default:
				state = "idle"
			}
		}
		ts[i].Activity = state
	}
	w.previous = next
}
