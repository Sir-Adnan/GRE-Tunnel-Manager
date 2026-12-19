package control

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// Index is one-based and only meaningful together with the exact revision.
// Zero for a reset explicitly selects the whole listener.
type PoolAction struct {
	Kind      string `json:"kind"`
	Index     int    `json:"index"`
	All       bool   `json:"all,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Minutes   int    `json:"minutes,omitempty"`
	Swap      int    `json:"swap,omitempty"`
	Immediate bool   `json:"immediate,omitempty"`
}

var errPool = errors.New("invalid destination action or stale selection")

func poolChange(all []model.Connection, r Request, now time.Time) (model.Connection, string, error) {
	var empty model.Connection
	if len(r.Selected) != 1 {
		return empty, "", errPool
	}
	sel, p := r.Selected[0], r.Pool
	for _, c := range all {
		if c.ID != sel.ID || c.Revision != sel.Revision || !c.Enabled || !oneOf(c.Engine, "nftables", "iptables") {
			continue
		}
		if p.All != (p.Kind == "reset" && p.Index == 0) || p.Index < 0 || p.Index > len(c.Targets) || (p.Kind != "reset" && (c.Engine != "nftables" || len(c.Targets) < 2 || p.Protocol != "")) ||
			(p.Kind != "drain" && p.Minutes != 0) || (p.Kind != "swap" && p.Swap != 0) ||
			(p.Immediate && !oneOf(p.Kind, "rehash", "rotate", "swap")) ||
			((p.Immediate || p.Kind == "reset") && strings.ContainsAny(c.Ports, ",-")) {
			return empty, "", errPool
		}
		for _, t := range c.Targets {
			if t.IsHost() {
				return empty, "", errPool
			}
		}
		c.Targets = slices.Clone(c.Targets)
		switch p.Kind {
		case "reset":
			if !oneOf(p.Protocol, "tcp", "udp", "both") || (c.Protocol != "both" && c.Protocol != p.Protocol) {
				return empty, "", errPool
			}
			return c, "", nil
		case "rehash", "swap", "rotate":
			if p.Index != 0 || !oneOf(c.Strategy, "source", "stable", "stable64") {
				return empty, "", errPool
			}
			switch p.Kind {
			case "rehash":
				// Dispersion only. No security property depends on this seed.
				seed := rand.Uint32()
				for seed == 0 || seed == c.HashSeed {
					seed = rand.Uint32()
				}
				c.HashSeed = seed
				c.HashSwap = 0
			case "swap":
				if c.Strategy == "source" || c.HashSwap == p.Swap {
					return empty, "", errPool
				}
				c.HashSwap = p.Swap
			case "rotate":
				if c.Group != "" || c.Strategy != "source" {
					return empty, "", errPool
				}
				seen := map[string]bool{}
				for _, t := range c.Targets {
					if t.Maintenance != "" || t.Backup || t.Weight != c.Targets[0].Weight || seen[t.IP] {
						return empty, "", errPool
					}
					seen[t.IP] = true
				}
				first := c.Targets[0]
				copy(c.Targets, c.Targets[1:])
				c.Targets[len(c.Targets)-1] = first
			}
		case "drain", "off", "resume":
			if c.Group != "" || p.Index == 0 {
				return empty, "", errPool
			}
			t := &c.Targets[p.Index-1]
			if p.Kind == "resume" {
				if t.Maintenance == "" {
					return empty, "", errPool
				}
				t.Maintenance = ""
			} else {
				if t.Maintenance == p.Kind {
					return empty, "", errPool
				}
				t.Maintenance = p.Kind
			}
			t.ReturnAt = 0
			if p.Minutes != 0 {
				if p.Minutes < 1 || p.Minutes > 10080 {
					return empty, "", errPool
				}
				t.ReturnAt = now.Unix() + int64(p.Minutes)*60
			}
		default:
			return empty, "", errPool
		}
		rows, e := c.EditRows(c.ID)
		if e != nil {
			return empty, "", e
		}
		if len(rows) != 1 {
			return empty, "", errPool
		}
		c.Revision = model.Revision(rows[0])
		return c, rows[0], nil
	}
	return empty, "", errPool
}

func (m *Manager) poolAction(ctx context.Context, r Request) (string, error) {
	if m.Ops != nil && m.Ops.pendingSafe() != nil {
		return "", errors.New("confirm or revert the pending change first")
	}
	all, raw, e := m.state(ctx)
	if e != nil {
		return "", e
	}
	next, row, e := poolChange(all, r, time.Now())
	if e != nil {
		return "", e
	}
	p := r.Pool
	if row != "" {
		result, e := m.call(ctx, "update", raw[next.ID]+"\n"+row+"\n")
		if e != nil || !p.Immediate {
			return result, e
		}
		// Re-check the committed revision under the shell lock, including
		// any intervening CLI edit. A reset cannot be rolled back.
		p.Protocol = next.Protocol
	}
	result, e := m.call(ctx, "pool-reset", "", next.ID, next.Revision, strconv.Itoa(p.Index), p.Protocol)
	if e != nil && p.Immediate {
		return result, fmt.Errorf("distribution saved but flow reset incomplete: %w", e)
	}
	return result, e
}
