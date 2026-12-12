package control

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

// demoNotices seeds a short, realistic history. The demo never sends
// anything: the center has no delivery worker and Test only records.
func demoNotices(now time.Time) *notify.Center {
	c := notify.New()
	c.Host = "edge-01"
	for _, e := range []notify.Event{
		{Time: now.Add(-6 * time.Hour), Kind: notify.KindBackup, Detail: "gtm-20260105T033000.json · 4 connections", Args: map[string]string{"name": "gtm-20260105T033000.json", "connections": "4"}},
		{Time: now.Add(-4 * time.Hour), Kind: notify.KindNodeOffline, Name: "Exit Amsterdam", Detail: "no report for 3m", Args: map[string]string{"seconds": "190", "node": "0123456789abcdef0123456789abcdef"}},
		{Time: now.Add(-221 * time.Minute), Kind: notify.KindNodeOnline, Name: "Exit Amsterdam", Detail: "offline for 22m", Args: map[string]string{"seconds": "1320", "node": "0123456789abcdef0123456789abcdef"}},
		{Time: now.Add(-3 * time.Hour), Kind: notify.KindMaintenance, Name: "Nightly relay restart", Args: map[string]string{"action": "restart", "count": "2"}},
		{Time: now.Add(-140 * time.Minute), Kind: notify.KindServerBusy, Name: "cpu", Detail: "average 93% over 5 minutes", Args: map[string]string{"resource": "cpu", "percent": "93", "minutes": "5"}},
		{Time: now.Add(-121 * time.Minute), Kind: notify.KindServerCalm, Name: "cpu", Detail: "high for 19m", Args: map[string]string{"resource": "cpu", "seconds": "1140"}},
		{Time: now.Add(-62 * time.Minute), Kind: notify.KindDown, Owner: "F000002", Name: "WireGuard Stockholm", Detail: "198.51.100.30 · timeout", Args: map[string]string{"endpoint": "198.51.100.30", "reason": "timeout"}},
		{Time: now.Add(-55 * time.Minute), Kind: notify.KindUp, Owner: "F000002", Name: "WireGuard Stockholm", Detail: "down for 7m", Args: map[string]string{"seconds": "420"}},
		{Time: now.Add(-20 * time.Minute), Kind: notify.KindFailover, Owner: "F000004", Name: "Reality pool", Detail: "no new flows to destination 2", Args: map[string]string{"excluded": "2"}},
	} {
		c.Emit(e)
	}
	_ = c.MarkRead([]uint64{1, 2, 3, 4, 5, 6}, false)
	return c
}

func (d *Demo) notificationsDemo(r Request) (json.RawMessage, error) {
	if d.notices == nil {
		d.notices = demoNotices(time.Now().UTC())
	}
	if r.Action == "notifications-test" {
		d.notices.Emit(notify.Event{Kind: notify.KindTest, Detail: "Demo: no message was sent."})
		return json.Marshal(d.notices.View())
	}
	result, e := notificationAction(context.Background(), d.notices, r, notify.Sender{})
	if e != nil {
		return nil, e
	}
	return json.Marshal(result)
}
