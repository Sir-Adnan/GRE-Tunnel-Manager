package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// QuickSetup turns the optional background features on with their
// recommended settings in one step. Each stays off until someone asks for it.
type QuickSetup struct {
	Health    bool `json:"health,omitempty"`
	Traffic   bool `json:"traffic,omitempty"`
	Snapshots bool `json:"snapshots,omitempty"`
}

// QuickSetupItem is the outcome of one feature: on, already (it was on; its
// settings were left alone) or failed with a reason.
type QuickSetupItem struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

type QuickSetupResult struct {
	Items []QuickSetupItem `json:"items"`
}

// Failed lists the features that did not turn on.
func (r QuickSetupResult) Failed() []QuickSetupItem {
	out := []QuickSetupItem{}
	for _, item := range r.Items {
		if item.State == "failed" {
			out = append(out, item)
		}
	}
	return out
}

// quickSteps runs the chosen features in order. A failure (nftables missing
// for traffic counters, say) never stops the others.
func quickSteps(in QuickSetup, health, traffic, snapshots func() (already bool, e error)) (QuickSetupResult, error) {
	out := QuickSetupResult{Items: []QuickSetupItem{}}
	for _, step := range []struct {
		wanted bool
		id     string
		run    func() (bool, error)
	}{{in.Health, "health", health}, {in.Traffic, "traffic", traffic}, {in.Snapshots, "snapshots", snapshots}} {
		if !step.wanted {
			continue
		}
		item := QuickSetupItem{ID: step.id, State: "on"}
		already, e := step.run()
		switch {
		case e != nil:
			item.State, item.Error = "failed", truncate(e.Error(), 300)
		case already:
			item.State = "already"
		}
		out.Items = append(out.Items, item)
	}
	if len(out.Items) == 0 {
		return out, errors.New("choose at least one feature")
	}
	return out, nil
}

func (m *Manager) quickSetup(ctx context.Context, in QuickSetup) (QuickSetupResult, error) {
	if m.Ops == nil || m.Metrics == nil || m.Ops.Snapshots == nil {
		return QuickSetupResult{}, errors.New("quick setup is unavailable on this broker")
	}
	now := time.Now().UTC()
	return quickSteps(in, func() (bool, error) {
		view := m.Ops.Health.View(now, time.UTC)
		if view.Settings.Enabled {
			return true, nil
		}
		s := view.Settings
		s.Enabled = true
		return false, m.Ops.Health.Configure(now, s, view.Revision)
	}, func() (bool, error) {
		view := m.Metrics.View()
		if view.Settings.Enabled {
			return true, nil
		}
		inventory, e := m.Inventory(ctx)
		if e != nil {
			return false, e
		}
		s := view.Settings
		s.Enabled = true
		// Charts and forecasts need a record; a chosen length is kept.
		if s.RetentionHours == 0 {
			s.RetentionHours = defaultRetention
		}
		_, e = m.Metrics.Configure(ctx, s, inventory, view.Revision)
		return false, e
	}, func() (bool, error) {
		view := m.Ops.Snapshots.View(time.UTC)
		if view.Settings.Enabled {
			return true, nil
		}
		s := view.Settings
		s.Enabled = true
		return false, m.Ops.Snapshots.Configure(now, s, view.Revision)
	})
}

// quickSetupDemo runs the same steps on the demo's in-memory state.
func (d *Demo) quickSetupDemo(in QuickSetup) (json.RawMessage, error) {
	now := time.Now().UTC()
	if d.ops == nil {
		d.ops = newDemoOps(demoResources(d.inventory))
	}
	if d.snaps == nil {
		d.snaps = newDemoSnapshots(now)
	}
	return marshal(quickSteps(in, func() (bool, error) {
		h := d.ops.ops.Health
		view := h.View(now, time.UTC)
		if view.Settings.Enabled {
			return true, nil
		}
		s := view.Settings
		s.Enabled = true
		return false, h.Configure(now, s, view.Revision)
	}, func() (bool, error) {
		if d.metrics.Settings.Enabled {
			return true, nil
		}
		d.metrics.Settings.Enabled = true
		d.metrics.Revision++
		return false, nil
	}, func() (bool, error) {
		if d.snaps.settings.Enabled {
			return true, nil
		}
		d.snaps.settings.Enabled, d.snaps.anchor = true, now
		d.snaps.revision++
		return false, nil
	}))
}

// QuickSetupSummary is one line per feature for the command line.
func QuickSetupSummary(item QuickSetupItem) string {
	name := map[string]string{"health": "Health checks", "traffic": "Traffic usage", "snapshots": "Daily backups"}[item.ID]
	switch item.State {
	case "on":
		return name + " on"
	case "already":
		return name + " already on"
	}
	return fmt.Sprintf("%s not turned on: %s", name, item.Error)
}
