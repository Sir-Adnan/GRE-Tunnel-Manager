package control

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
)

// NotifyInput carries one notification change.
type NotifyInput struct {
	Settings *notify.Settings `json:"settings,omitempty"`
	Revision uint64           `json:"revision"`
	IDs      []uint64         `json:"ids,omitempty"`
	All      bool             `json:"all,omitempty"`
	// Node is a presence change reported by the panel's Controller.
	Node *NodeChange `json:"node,omitempty"`
}

// NodeChange is a Node that stopped reporting or came back. Seconds is the
// silence so far (offline) or the outage length (back online).
type NodeChange struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Online  bool   `json:"online"`
	Seconds int64  `json:"seconds"`
}

var nodeIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// event validates a change from the unprivileged panel before it becomes a
// notification: a Node identity, a short printable name and a bounded time.
func (n NodeChange) event(now time.Time) (notify.Event, error) {
	name := strings.TrimSpace(n.Name)
	if !nodeIDPattern.MatchString(n.ID) || name == "" || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 || n.Seconds < 0 || n.Seconds > 10*365*86400 {
		return notify.Event{}, errors.New("invalid node change")
	}
	seconds := strconv.FormatInt(n.Seconds, 10)
	if n.Online {
		return notify.Event{Time: now, Kind: notify.KindNodeOnline, Name: name, Detail: "offline for " + shortDuration(time.Duration(n.Seconds)*time.Second), Args: map[string]string{"seconds": seconds, "node": n.ID}}, nil
	}
	return notify.Event{Time: now, Kind: notify.KindNodeOffline, Name: name, Detail: "no report for " + shortDuration(time.Duration(n.Seconds)*time.Second), Args: map[string]string{"seconds": seconds, "node": n.ID}}, nil
}

// notifications serves the notification actions of the real broker.
func (m *Manager) notifications(ctx context.Context, r Request) (any, error) {
	if m.Ops == nil || m.Ops.Notify == nil {
		return nil, errors.New("notifications are unavailable on this broker")
	}
	return notificationAction(ctx, m.Ops.Notify, r, notify.Sender{})
}

func notificationAction(ctx context.Context, c *notify.Center, r Request, sender notify.Sender) (any, error) {
	in := r.Notify
	switch r.Action {
	case "notifications":
	case "notifications-read":
		if e := c.MarkRead(in.IDs, in.All); e != nil {
			return nil, e
		}
	case "notifications-clear":
		if e := c.Clear(); e != nil {
			return nil, e
		}
	case "notifications-node":
		if in.Node == nil {
			return nil, errors.New("node change required")
		}
		event, e := in.Node.event(time.Now())
		if e != nil {
			return nil, e
		}
		c.Emit(event)
		return struct{}{}, nil
	case "notifications-configure":
		if in.Settings == nil {
			return nil, errors.New("settings required")
		}
		if e := c.Configure(*in.Settings, in.Revision); e != nil {
			return nil, e
		}
	case "notifications-test":
		test, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		if e := c.Test(test, sender); e != nil {
			return nil, e
		}
	default:
		return nil, errors.New("unsupported operation")
	}
	return c.View(), nil
}

// healthEvents reports owners that went down or came back between two
// status snapshots. Owners new to the monitor report only when down.
func healthEvents(c *notify.Center, now time.Time, before, after map[string]health.OwnerState) {
	for owner, s := range after {
		previous, known := before[owner]
		switch {
		case s.Status == health.StatusDown && (!known || previous.Status != health.StatusDown):
			detail := s.Endpoint
			if s.Error != "" {
				detail = strings.TrimSpace(detail + " · " + s.Error)
			}
			c.Emit(notify.Event{Time: now, Kind: notify.KindDown, Owner: owner, Name: s.Name, Detail: detail, Args: map[string]string{"endpoint": s.Endpoint, "reason": s.Error}})
		case known && previous.Status == health.StatusDown && (s.Status == health.StatusUp || s.Status == health.StatusDegraded):
			down := now.Sub(previous.Since)
			c.Emit(notify.Event{Time: now, Kind: notify.KindUp, Owner: owner, Name: s.Name, Detail: "down for " + shortDuration(down), Args: map[string]string{"seconds": strconv.FormatInt(int64(down.Seconds()), 10)}})
		}
	}
}

// loadEvents reports what came under sustained load, or left it, in one round.
func loadEvents(c *notify.Center, now time.Time, minutes int, before, after []health.HighLoad) {
	missing := func(list []health.HighLoad, resource string) bool {
		return !slices.ContainsFunc(list, func(l health.HighLoad) bool { return l.Resource == resource })
	}
	for _, l := range after {
		if missing(before, l.Resource) {
			percent := strconv.Itoa(int(math.Round(l.Percent)))
			c.Emit(notify.Event{Time: now, Kind: notify.KindServerBusy, Name: l.Resource, Detail: fmt.Sprintf("average %s%% over %d minutes", percent, minutes), Args: map[string]string{"resource": l.Resource, "percent": percent, "minutes": strconv.Itoa(minutes)}})
		}
	}
	for _, l := range before {
		if missing(after, l.Resource) {
			high := now.Sub(l.Since)
			c.Emit(notify.Event{Time: now, Kind: notify.KindServerCalm, Name: l.Resource, Detail: "high for " + shortDuration(high), Args: map[string]string{"resource": l.Resource, "seconds": strconv.FormatInt(int64(high.Seconds()), 10)}})
		}
	}
}

func shortDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// failoverDetail describes an exclusion list for a notification.
func failoverDetail(list string) string {
	if list == "-" || list == "" {
		return "every destination receives new flows again"
	}
	return "no new flows to destination " + strings.ReplaceAll(list, ",", ", ")
}
