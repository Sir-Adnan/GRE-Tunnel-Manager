package control

import (
	"fmt"
	"strconv"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

// quotaLevels are the shares of a quota that notify once per cycle.
var quotaLevels = []int{80, 95, 100}

func counted(direction string, received, sent uint64) uint64 {
	switch direction {
	case "received":
		return received
	case "sent":
		return sent
	}
	return addTraffic(received, sent)
}

// cycleUsed is what counts toward a quota in the current cycle.
func cycleUsed(c Traffic, p TrafficPolicy) uint64 {
	return counted(p.Direction, c.Received-c.BaselineReceived, c.Sent-c.BaselineSent)
}

// quotaLevel is the highest level a quota has reached, 0 below the first.
func quotaLevel(c Traffic, p TrafficPolicy) int {
	if p.Limit == 0 {
		return 0
	}
	if quotaReached(c, p) {
		return 100
	}
	share, level := float64(cycleUsed(c, p))/float64(p.Limit)*100, 0
	for _, l := range quotaLevels {
		if l < 100 && share >= float64(l) {
			level = l
		}
	}
	return level
}

// quotaAlerts compares every quota with the level it last reported. A new
// cycle or a raised quota lowers the level silently, so the next crossing
// notifies again. Two levels passed in one sample make one notification.
func (m *Metrics) quotaAlerts(inventory Inventory) {
	names := map[string]string{}
	for _, c := range inventory.Connections {
		names[c.ID] = c.Name
	}
	for _, r := range inventory.Resources {
		names[r.ID] = r.Name
	}
	next := map[string]int{}
	for id, p := range m.view.Policies {
		name, exists := names[id]
		if !exists {
			continue
		}
		c := m.view.Counters[id]
		level := quotaLevel(c, p)
		if level > 0 {
			next[id] = level
		}
		if level <= m.view.Alerted[id] {
			continue
		}
		used, kind := cycleUsed(c, p), notify.KindQuotaNear
		if level == 100 {
			kind = notify.KindQuotaReached
		}
		args := map[string]string{"percent": strconv.Itoa(level), "used": strconv.FormatUint(used, 10), "limit": strconv.FormatUint(p.Limit, 10)}
		if level == 100 && m.view.Blocked[id] {
			args["paused"] = "1"
		}
		m.alerts = append(m.alerts, notify.Event{Kind: kind, Owner: id, Name: name, Detail: fmt.Sprintf("%d%% of the quota", level), Args: args})
	}
	m.view.Alerted = next
}

// TakeAlerts returns the quota notifications since the last call.
func (m *Metrics) TakeAlerts() []notify.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.alerts
	m.alerts = nil
	return out
}
