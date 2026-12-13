package control

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/maintenance"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

// recoverySettings are the panel's own choices in a version 2 backup:
// monitoring, notification channels (with their secrets; the file is
// encrypted), maintenance plans, the backup schedule, list order and the dashboard layout. Sign-in,
// certificates, Node identities and host tuning never travel.
type recoverySettings struct {
	Health      *health.Settings     `json:"health,omitempty"`
	Notify      *notify.Settings     `json:"notify,omitempty"`
	Maintenance *recoveryMaintenance `json:"maintenance,omitempty"`
	Snapshots   *SnapshotSettings    `json:"snapshots,omitempty"`
	Order       map[string][]string  `json:"order,omitempty"`
}

type recoveryMaintenance struct {
	Settings maintenance.Settings `json:"settings"`
	Plans    []maintenance.Plan   `json:"plans"`
}

// recoverySettings reads the current choices; Agents and tests have none.
func (m *Manager) recoverySettings() *recoverySettings {
	o := m.Ops
	if o == nil {
		return nil
	}
	s := &recoverySettings{}
	if o.Health != nil {
		v := o.Health.Settings()
		s.Health = &v
	}
	if o.Notify != nil {
		v := o.Notify.Backup()
		s.Notify = &v
	}
	if o.Maintenance != nil {
		settings, plans := o.Maintenance.Backup()
		s.Maintenance = &recoveryMaintenance{Settings: settings, Plans: plans}
	}
	if o.Snapshots != nil {
		v := o.Snapshots.settings()
		s.Snapshots = &v
	}
	if o.orderPath != "" {
		o.orderMu.Lock()
		s.Order = o.readOrder()
		o.orderMu.Unlock()
	}
	return s
}

func (s *recoverySettings) validate() error {
	if s.Health != nil {
		if e := s.Health.Validate(); e != nil {
			return e
		}
	}
	if s.Notify != nil {
		if e := s.Notify.Validate(); e != nil {
			return e
		}
	}
	if s.Maintenance != nil {
		if e := maintenance.ValidateBackup(s.Maintenance.Settings, s.Maintenance.Plans); e != nil {
			return e
		}
	}
	if s.Snapshots != nil {
		if e := s.Snapshots.Validate(); e != nil {
			return e
		}
	}
	for list, ids := range s.Order {
		if !orderLists[list] || !validOrder(ids) {
			return errors.New("invalid list order in backup")
		}
	}
	return nil
}

// restoreSettings replaces this panel's choices. While the restored setup is
// still off, monitoring and plans are saved turned off too: they would report
// every paused tunnel as an outage.
func (m *Manager) restoreSettings(s *recoverySettings, on bool, now time.Time) error {
	o := m.Ops
	if o == nil {
		return errors.New("health and maintenance are unavailable on this broker")
	}
	var problems []error
	if s.Notify != nil && o.Notify != nil {
		problems = append(problems, o.Notify.Restore(*s.Notify))
	}
	if s.Health != nil && o.Health != nil {
		v := *s.Health
		v.Enabled = v.Enabled && on
		problems = append(problems, o.Health.Restore(now, v))
		if o.Notify != nil {
			o.Notify.SetQuiet(v.Quiet)
		}
	}
	if s.Maintenance != nil && o.Maintenance != nil {
		plans := slices.Clone(s.Maintenance.Plans)
		for i := range plans {
			plans[i].Enabled = plans[i].Enabled && on
		}
		problems = append(problems, o.Maintenance.Restore(s.Maintenance.Settings, plans))
	}
	if s.Snapshots != nil && o.Snapshots != nil {
		problems = append(problems, o.Snapshots.restore(now, *s.Snapshots))
	}
	if len(s.Order) > 0 && o.orderPath != "" {
		data, e := json.Marshal(s.Order)
		if e == nil {
			o.orderMu.Lock()
			e = writePrivate(o.orderPath, data)
			o.orderMu.Unlock()
		}
		problems = append(problems, e)
	}
	return errors.Join(problems...)
}
