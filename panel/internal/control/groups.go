package control

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// Selected pins the full union of previous and requested members. Members
// is the desired set. Empty names on both sides mean a one-time template.
type GroupChange struct {
	Previous string             `json:"previous,omitempty"`
	Name     string             `json:"name,omitempty"`
	Members  []string           `json:"members,omitempty"`
	Targets  []model.Target     `json:"targets,omitempty"`
	Window   *model.DrainWindow `json:"window,omitempty"`
}

var errChangedGroup = errors.New("destination group changed, reload before applying")
var errGroupInput = errors.New("invalid destination group or drain window")

func planGroup(all []model.Connection, r Request, now time.Time) ([]model.Connection, error) {
	g := r.Group
	if len(r.Selected) == 0 || len(r.Selected) > 128 || len(g.Members) > 128 || (g.Previous != "" && !model.GroupName.MatchString(g.Previous)) || (g.Name != "" && !model.GroupName.MatchString(g.Name)) {
		return nil, errGroupInput
	}
	dissolve := g.Previous != "" && g.Name == ""
	if dissolve {
		if len(g.Members) != 0 || len(g.Targets) != 0 || g.Window != nil {
			return nil, errGroupInput
		}
	} else if len(g.Members) == 0 || len(g.Targets) < 2 || len(g.Targets) > 32 {
		return nil, errGroupInput
	}
	if w := g.Window; w != nil {
		if g.Name == "" || w.Start <= now.Unix() || w.Start > now.Add(365*24*time.Hour).Unix() || w.Index < 0 || w.Index >= len(g.Targets) || g.Targets[w.Index].Maintenance != "" {
			return nil, errGroupInput
		}
	}
	selected := map[string]string{}
	members := map[string]bool{}
	for _, s := range r.Selected {
		if !model.IDPattern.MatchString(s.ID) || s.Revision == "" || selected[s.ID] != "" {
			return nil, errChangedGroup
		}
		selected[s.ID] = s.Revision
	}
	for _, id := range g.Members {
		if members[id] || selected[id] == "" {
			return nil, errChangedGroup
		}
		members[id] = true
	}
	found := false
	var out []model.Connection
	for _, c := range all {
		was := g.Previous != "" && c.Group == g.Previous
		if g.Name != "" && c.Group == g.Name && !was {
			return nil, errChangedGroup
		}
		if !was && !members[c.ID] {
			continue
		}
		found = found || was
		if c.Engine != "nftables" || (!was && c.Group != "") || selected[c.ID] != c.Revision {
			return nil, errChangedGroup
		}
		for _, t := range c.Targets {
			if t.ReturnAt != 0 {
				return nil, errors.New("cancel the timed return before joining a group")
			}
		}
		if c.Window != nil {
			// Require an explicit cancellation before editing scheduled destinations.
			if !dissolve && (g.Window != nil || g.Name != c.Group || !members[c.ID] || !slices.Equal(g.Targets, c.Targets)) {
				return nil, errGroupInput
			}
			c.Targets = slices.Clone(c.Targets)
			c.Targets[c.Window.Index].Maintenance = ""
			c.Window = nil
		} else if members[c.ID] {
			c.Targets = slices.Clone(g.Targets)
			for _, target := range c.Targets {
				if target.IsHost() || target.ReturnAt != 0 || target.PortLast != 0 {
					return nil, errGroupInput
				}
			}
			c.Window = g.Window
			if c.Strategy == "single" {
				c.Strategy = "stable"
			}
		}
		c.Group = ""
		if members[c.ID] {
			c.Group = g.Name
		}
		out = append(out, c)
	}
	if (g.Previous != "" && !found) || len(out) != len(selected) {
		return nil, errChangedGroup
	}
	return validateGroup(out)
}

// Render the entire change before contacting the engine or touching the demo.
func validateGroup(out []model.Connection) ([]model.Connection, error) {
	for i, c := range out {
		rows, e := c.Rows(c.ID)
		if e != nil {
			return nil, e
		}
		if len(rows) != 1 {
			return nil, errGroupInput
		}
		out[i].Revision = model.Revision(rows[0])
	}
	return out, nil
}

func (m *Manager) commitGroup(ctx context.Context, raw map[string]string, changes []model.Connection) (string, error) {
	var input strings.Builder
	for _, c := range changes {
		rows, e := c.Rows(c.ID)
		if e != nil || len(rows) != 1 || raw[c.ID] == "" {
			return "", errGroupInput
		}
		input.WriteString(raw[c.ID] + "\n" + rows[0] + "\n")
	}
	return m.call(ctx, "group-apply", input.String())
}

func (m *Manager) changeGroup(ctx context.Context, r Request, now time.Time) (string, error) {
	if m.Ops != nil && m.Ops.pendingSafe() != nil {
		return "", errors.New("confirm or revert the pending change first")
	}
	all, raw, e := m.state(ctx)
	if e != nil {
		return "", e
	}
	changes, e := planGroup(all, r, now)
	if e != nil {
		return "", e
	}
	return m.commitGroup(ctx, raw, changes)
}

func (d *Demo) replaceGroup(changes []model.Connection) {
	for _, c := range changes {
		for i, old := range d.inventory.Connections {
			if old.ID == c.ID {
				d.inventory.Connections[i] = c
				break
			}
		}
	}
}
func (d *Demo) applyGroup(r Request, now time.Time) error {
	if d.extra != nil && d.extra.safe != nil {
		return errors.New("confirm or revert the pending change first")
	}
	changes, e := planGroup(d.inventory.Connections, r, now)
	if e == nil {
		d.replaceGroup(changes)
	}
	return e
}
