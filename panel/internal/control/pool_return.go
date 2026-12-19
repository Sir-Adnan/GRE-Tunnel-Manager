package control

import (
	"context"
	"log"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// Timed returns reuse the file/deadline cache of the existing broker clock.
// Keep only one probe in flight. After a restart the success streak starts over.
type returnState struct {
	revision  string
	after     int64
	successes int
}

type returnTask struct {
	id     string
	index  int
	target model.Target
	state  returnState
}

func (task returnTask) request() Request {
	return Request{Action: "pool-action", Selected: []Selection{{ID: task.id, Revision: task.state.revision}}, Pool: PoolAction{Kind: "resume", Index: task.index}}
}

func (clock *windowClock) dueReturn(all []model.Connection, now int64) (*returnTask, int64) {
	var task *returnTask
	var next int64
	var pending map[string]returnState
	for _, c := range all {
		if !c.Enabled || c.Group != "" || c.Engine != "nftables" || c.Protocol == "udp" {
			continue
		}
		for i, t := range c.Targets {
			if t.ReturnAt == 0 || t.Maintenance != "drain" {
				continue
			}
			s := clock.returns[c.ID]
			if s.revision != c.Revision {
				s = returnState{revision: c.Revision, after: t.ReturnAt}
			}
			if pending == nil {
				pending = make(map[string]returnState)
			}
			pending[c.ID] = s
			if next == 0 || s.after < next {
				next = s.after
			}
			if s.after <= now && (task == nil || s.after < task.state.after) {
				task = &returnTask{c.ID, i + 1, t, s}
			}
		}
	}
	clock.returns = pending
	return task, next
}

func (s *returnState) observe(now int64, ok bool) bool {
	if !ok {
		s.successes = 0
		s.after = now + 60
		return false
	}
	if now > s.after+30 {
		s.successes = 0
	}
	s.successes++
	s.after = now + 15
	return s.successes >= 3
}

// Called by the single maintenance worker holding the broker lock. Don't
// stall unrelated writes during a TCP timeout. The resume validates the
// original row again under both broker and shell locks.
func (b *Broker) tryReturn(ctx context.Context, task returnTask, now time.Time) {
	b.mu.Unlock()
	result := (health.NetProber{Timeout: 2 * time.Second}).Probe(ctx, health.Target{Kind: health.KindTCP, Address: task.target.IP, Port: task.target.Port})
	b.mu.Lock()
	ready := task.state.observe(now.Unix(), result.OK)
	b.windows.returns[task.id] = task.state
	if !ready || ctx.Err() != nil {
		return
	}
	r := task.request()
	_, err := b.Manager.poolAction(ctx, r)
	if err != nil {
		task.state.observe(now.Unix(), false)
		b.windows.returns[task.id] = task.state
		log.Printf("delayed destination return %s: %v", task.id, err)
	}
	b.Manager.Ops.invalidate()
	r.Action = "pool-auto-return"
	if e := audit(r, err); e != nil {
		log.Printf("destination return audit: %v", e)
	}
}
