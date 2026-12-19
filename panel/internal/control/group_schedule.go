package control

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// The maintenance loop owns the clock. One stat detects an atomic TSV
// replacement. No shell or packet work between state changes and deadlines.
type windowClock struct {
	returns  map[string]returnState
	file     os.FileInfo
	next     int64
	retry    int64
	deferred map[string]int64
}

// One due group per tick. A delayed broker skips expired starts and only
// releases a drain owned by that window. Manual drains are left alone.
func dueGroup(all []model.Connection, now int64) ([]model.Connection, int64) {
	return scheduledGroup(all, now, nil)
}

func scheduledGroup(all []model.Connection, now int64, deferred map[string]int64) ([]model.Connection, int64) {
	var changes []model.Connection
	var next int64
	for _, c := range all {
		w := c.Window
		if w == nil {
			continue
		}
		due := w.Start
		if c.Targets[w.Index].Maintenance == "drain" {
			due = w.End
		}
		if retry := deferred[c.Group]; retry > due {
			due = retry
		}
		if due > now {
			if next == 0 || due < next {
				next = due
			}
			continue
		}
		if len(changes) > 0 && changes[0].Group != c.Group {
			continue
		}
		c.Targets = slices.Clone(c.Targets)
		if now >= w.End {
			c.Targets[w.Index].Maintenance = ""
			c.Window = nil
		} else {
			c.Targets[w.Index].Maintenance = "drain"
		}
		changes = append(changes, c)
	}
	return changes, next
}

func (b *Broker) runDrainWindow(ctx context.Context, now time.Time) {
	clock := &b.windows
	m := b.Manager
	if b.ReadOnly || now.Unix() < clock.retry {
		return
	}
	file, e := os.Stat(filepath.Join(m.ConfigDir, "connections.tsv"))
	if e != nil {
		return
	}
	if clock.file != nil && os.SameFile(file, clock.file) && file.ModTime() == clock.file.ModTime() && file.Size() == clock.file.Size() && (clock.next == 0 || clock.next > now.Unix()) {
		return
	}
	if !b.mu.TryLock() {
		return
	}
	defer b.mu.Unlock()
	if m.Ops.pendingSafe() != nil {
		return
	}
	step, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	all, raw, e := m.state(step)
	if e == nil {
		for name, until := range clock.deferred {
			if until <= now.Unix() {
				delete(clock.deferred, name)
			}
		}
		changes, next := scheduledGroup(all, now.Unix(), clock.deferred)
		if len(changes) == 0 {
			task, due := clock.dueReturn(all, now.Unix())
			if task != nil {
				clock.file = nil
				b.tryReturn(step, *task, now)
				return
			}
			if due > 0 && (next == 0 || due < next) {
				next = due
			}
			clock.file = file
			clock.next = next
			return
		}
		clock.file = nil
		_, e = m.commitGroup(step, raw, changes)
		m.Ops.invalidate()
		r := Request{Action: "group-drain-window"}
		for _, c := range changes {
			r.Selected = append(r.Selected, Selection{ID: c.ID, Revision: c.Revision})
		}
		if e != nil {
			// Do not let one failed group starve a different group's return.
			if clock.deferred == nil {
				clock.deferred = make(map[string]int64)
			}
			clock.deferred[changes[0].Group] = now.Unix() + 60
			log.Printf("drain group %s deferred: %v", changes[0].Group, e)
		}
		if err := audit(r, e); err != nil {
			log.Printf("drain audit: %v", err)
		}
		return
	}
	if e != nil {
		clock.retry = now.Unix() + 60
		log.Printf("destination window deferred: %v", e)
	}
}

func (d *Demo) advanceWindows(now time.Time) {
	if d.extra != nil && d.extra.safe != nil {
		return
	}
	clock := windowClock{}
	if task, _ := clock.dueReturn(d.inventory.Connections, now.Unix()); task != nil {
		if next, _, err := poolChange(d.inventory.Connections, task.request(), now); err == nil {
			d.replaceGroup([]model.Connection{next})
		}
	}
	rows, _ := dueGroup(d.inventory.Connections, now.Unix())
	if len(rows) == 0 {
		return
	}
	if changes, e := validateGroup(rows); e == nil {
		d.replaceGroup(changes)
	}
}
