package control

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
)

// writePrivate replaces path with data (mode 600) through a temporary file.
func writePrivate(path string, data []byte) error {
	temp := path + ".tmp"
	if e := os.WriteFile(temp, data, 0600); e != nil {
		return e
	}
	if e := os.Rename(temp, path); e != nil {
		_ = os.Remove(temp)
		return e
	}
	return nil
}

// Protection is what a connection or GRE form chose for health checks:
// monitor the owner, fail over between its destinations (kernel forwards
// with two or more), send its outages externally, and turn health checks
// on when they are off.
type Protection struct {
	Check        *health.Check `json:"check,omitempty"`
	Monitor      bool          `json:"monitor"`
	Failover     bool          `json:"failover"`
	Notify       bool          `json:"notify"`
	EnableHealth bool          `json:"enable_health"`
}

func setMember(list []string, id string, member bool) []string {
	out := slices.DeleteFunc(slices.Clone(list), func(v string) bool { return v == id })
	if member {
		out = append(out, id)
	}
	return out
}

// applyProtection updates health settings for owners in one revision-checked
// save. Failover is kept only for eligible forwards.
func (m *Manager) applyProtection(ctx context.Context, owners []string, p Protection) error {
	o := m.Ops
	if o == nil || o.Health == nil || len(owners) == 0 {
		return nil
	}
	inventory, e := m.Inventory(ctx)
	if e != nil {
		return e
	}
	eligible := map[string]bool{}
	for _, c := range inventory.Connections {
		eligible[c.ID] = failoverEligible(c.Engine, c.Enabled, len(effectiveTargets(c)))
	}
	now := time.Now().UTC()
	view := o.Health.View(now, time.UTC)
	s := view.Settings
	if p.EnableHealth {
		s.Enabled = true
	}
	for _, id := range owners {
		s.Ignore = setMember(s.Ignore, id, !p.Monitor)
		s.Quiet = setMember(s.Quiet, id, !p.Notify)
		if len(id) == 7 && id[0] == 'F' {
			if p.Check != nil {
				s = s.WithCheck(id, *p.Check)
			}
			s.Failover = setMember(s.Failover, id, p.Failover && p.Monitor && eligible[id] && s.Checks[id].Method != health.KindPassive)
		}
	}
	if len(s.Failover) > health.MaxFailover {
		return errors.New("failover is limited to 32 forwards")
	}
	if e := o.Health.Configure(now, s, view.Revision); e != nil {
		return e
	}
	o.Notify.SetQuiet(s.Quiet)
	o.invalidate()
	return nil
}

func greOwner(id int) string { return "gre-tun-" + strconv.Itoa(id) }

func validateCheck(r Request) error {
	if r.Protect == nil || r.Protect.Check == nil {
		return nil
	}
	c := *r.Protect.Check
	if e := c.Validate(); e != nil {
		return e
	}
	if c.Method == health.KindPassive && r.Protect.Failover {
		return errors.New("passive observation cannot trigger failover")
	}
	if (c.Method == health.KindPassive || c.Method == health.Hybrid) && r.Connection.Engine != "nftables" {
		return errors.New("traffic observation requires nftables")
	}
	if r.Action != "create" && r.Action != "update" {
		return errors.New("choose a health check in the connection editor")
	}
	return nil
}

// executeGuarded runs a forwarding change with its form's protection choices
// and optional confirm-or-revert window.
func (m *Manager) executeGuarded(ctx context.Context, r Request) (any, error) {
	if e := validateCheck(r); e != nil {
		return nil, e
	}
	protect, minutes := r.Protect, r.SafeMinutes
	if minutes != 0 && (!safeActions[r.Action] || minutes < 2 || minutes > 30) {
		return nil, errors.New("safe apply needs a forwarding change and 2–30 minutes")
	}
	if (protect != nil || minutes != 0) && m.Ops == nil {
		return nil, errors.New("health and safe apply are unavailable on this broker")
	}
	before := map[string]bool{}
	if protect != nil && oneOf(r.Action, "create", "update") {
		current, _, e := m.state(ctx)
		if e != nil {
			return nil, e
		}
		for _, c := range current {
			before[c.ID] = true
		}
	}
	inner := r
	inner.Protect, inner.SafeMinutes = nil, 0
	result, e := m.Execute(ctx, inner)
	if e != nil {
		return result, e
	}
	// Arm recovery before optional health writes: a failed health save must not
	// leave an already-applied forwarding change without its requested safeguard.
	text, ok := result.(string)
	if minutes != 0 && !(oneOf(r.Action, "update", "group-apply") && strings.TrimSpace(text) == "unchanged") {
		if !ok {
			return result, errors.New("saved, but the exact automatic-revert receipt is unavailable")
		}
		if e := m.armSafe(ctx, r, time.Now().UTC(), text); e != nil {
			return result, errors.New("saved, but automatic revert could not be armed: " + e.Error())
		}
	}
	if protect != nil {
		owners := []string{}
		switch r.Action {
		case "create", "update":
			// An edit may also add connections (one per port on a relay).
			for _, s := range r.Selected {
				owners = append(owners, s.ID)
			}
			current, _, e := m.state(ctx)
			if e != nil {
				return result, e
			}
			for _, c := range current {
				if !before[c.ID] {
					owners = append(owners, c.ID)
				}
			}
		case "gre-create":
			if r.GRE.ID > 0 {
				owners = append(owners, greOwner(r.GRE.ID))
			}
		case "gre-create-many":
			for _, g := range r.GREs {
				owners = append(owners, greOwner(g.ID))
			}
		default:
			for _, s := range r.Selected {
				owners = append(owners, s.ID)
			}
		}
		if e := m.applyProtection(ctx, owners, *protect); e != nil {
			return result, errors.New("saved, but the health choices were not applied: " + e.Error())
		}
	}
	return result, nil
}
