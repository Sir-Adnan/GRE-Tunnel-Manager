// Package health turns periodic, bounded reachability probes into status,
// uptime, outage history and weekly reports. It owns no goroutines and runs no
// commands: the broker decides when to probe and passes the results in.
package health

import (
	"errors"
	"regexp"
)

// MaxFailover bounds the forwards with health failover (fast probes).
const MaxFailover = 32

var forwardID = regexp.MustCompile(`^F[0-9]{6}$`)

// MaxOwners bounds the Ignore and Quiet lists.
const MaxOwners = 512

// ownerID matches connection, GRE and reverse owner IDs.
var ownerID = regexp.MustCompile(`^(F[0-9]{6}|gre-tun-[0-9]{1,3}|gtm-[a-z]{3,8}-[a-z]{4,12}-[a-zA-Z0-9_-]{1,40})$`)

// Settings are operator choices. The zero value is not valid; use Defaults.
type Settings struct {
	Checks  map[string]Check `json:"checks,omitempty"`
	Enabled bool             `json:"enabled"`
	// Interval is the number of seconds between probe rounds.
	Interval int `json:"interval"`
	// FailThreshold consecutive failures mark a target down.
	FailThreshold int `json:"fail_threshold"`
	// RecoverThreshold consecutive successes bring a down target back up.
	RecoverThreshold int `json:"recover_threshold"`
	// LatencyWarn marks an answering target degraded above this RTT; 0 disables it.
	LatencyWarn int `json:"latency_warn_ms"`
	// RetentionDays bounds hourly rollups and closed outages.
	RetentionDays int `json:"retention_days"`
	// Failover lists kernel forwards (nftables/iptables) whose dead
	// destinations stop receiving new flows until they recover. Their
	// destinations are probed every FailoverInterval seconds.
	Failover         []string `json:"failover"`
	FailoverInterval int      `json:"failover_interval"`
	// Extra continuous uptime after the recovery threshold. Zero preserves legacy behavior.
	FailbackDelay int  `json:"failback_delay"`
	FlapGuard     bool `json:"flap_guard"`
	// Ignore lists owners (connections or resources) that are not probed.
	Ignore []string `json:"ignore"`
	// Quiet lists owners whose outages are recorded but not sent externally.
	Quiet []string `json:"quiet"`
	// Load are the limits of the server's own processor, memory and disk.
	SNATWatch string     `json:"snat_watch,omitempty"`
	Load      LoadLimits `json:"load"`
}

// Defaults are the documented first-run values; monitoring starts disabled.
func Defaults() Settings {
	return Settings{Interval: 30, FailThreshold: 3, RecoverThreshold: 2, LatencyWarn: 300, RetentionDays: 30, Failover: []string{}, FailoverInterval: 5, Ignore: []string{}, Quiet: []string{}, Load: defaultLoadLimits()}
}

// normalized fills fields that files written by older versions lack.
func (s Settings) normalized() Settings {
	if s.FailoverInterval == 0 {
		s.FailoverInterval = 5
	}
	if s.Failover == nil {
		s.Failover = []string{}
	}
	if s.Ignore == nil {
		s.Ignore = []string{}
	}
	if s.Quiet == nil {
		s.Quiet = []string{}
	}
	if s.Load.Minutes == 0 {
		s.Load = defaultLoadLimits()
	}
	return s
}

// IgnoreSet reports the owners that are not probed.
func (s Settings) IgnoreSet() map[string]bool {
	set := make(map[string]bool, len(s.Ignore))
	for _, id := range s.Ignore {
		set[id] = true
	}
	return set
}

// FailoverSet reports the forwards with health failover.
func (s Settings) FailoverSet() map[string]bool {
	set := make(map[string]bool, len(s.Failover))
	for _, id := range s.Failover {
		set[id] = true
	}
	return set
}

func (s Settings) Validate() error {
	switch {
	case s.Interval < 10 || s.Interval > 300:
		return errors.New("probe interval must be 10–300 seconds")
	case s.FailThreshold < 1 || s.FailThreshold > 10 || s.RecoverThreshold < 1 || s.RecoverThreshold > 10:
		return errors.New("failure and recovery thresholds must be 1–10 checks")
	case s.LatencyWarn != 0 && (s.LatencyWarn < 20 || s.LatencyWarn > 5000):
		return errors.New("latency warning must be 0 (off) or 20–5000 ms")
	case s.RetentionDays < 1 || s.RetentionDays > 90:
		return errors.New("history retention must be 1–90 days")
	case s.FailoverInterval < 2 || s.FailoverInterval > 30:
		return errors.New("failover check interval must be 2–30 seconds")
	case s.FailbackDelay < 0 || s.FailbackDelay > 900 || (s.FlapGuard && s.FailbackDelay == 0):
		return errors.New("failback delay must be 0–900 seconds and positive with flap protection")
	case s.SNATWatch != "" && !forwardID.MatchString(s.SNATWatch):
		return errors.New("invalid SNAT watch forward")
	case len(s.Failover) > MaxFailover:
		return errors.New("failover is limited to 32 forwards")
	}
	if e := s.validateChecks(); e != nil {
		return e
	}
	if e := s.Load.validate(); e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, id := range s.Failover {
		if !forwardID.MatchString(id) || seen[id] {
			return errors.New("invalid failover forward list")
		}
		seen[id] = true
	}
	for _, list := range [][]string{s.Ignore, s.Quiet} {
		if len(list) > MaxOwners {
			return errors.New("too many monitored-owner exceptions")
		}
		seen = map[string]bool{}
		for _, id := range list {
			if !ownerID.MatchString(id) || seen[id] {
				return errors.New("invalid monitoring exception list")
			}
			seen[id] = true
		}
	}
	return nil
}
