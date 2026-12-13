package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

func (h *Hub) choice(c NodeChoice) error {
	if c.ID == "local" {
		if c.Revision != "" {
			return problem("revision_conflict", "Local Node identity has no enrollment revision")
		}
		return nil
	}
	if !idPattern.MatchString(c.ID) || !idPattern.MatchString(c.Revision) {
		return problem("revision_conflict", "Refresh nodes before selecting an identity")
	}
	for _, n := range h.state.Nodes {
		if n.ID == c.ID && !n.Revoked && n.Revision == c.Revision {
			o, ok := h.cache[n.ID]
			if !ok || h.now().Sub(o.seen) > offlineAfter || o.report.Failure != nil || !hasOperations(o.report.Capabilities) {
				return problem("node_unavailable", "Refresh nodes; paired operations require an online Agent installed with --operations")
			}
			return nil
		}
	}
	return problem("revision_conflict", "Node identity changed; refresh nodes")
}

// replay returns the existing job for a retried request ID, or the input hash
// a new job records. It also checks that both servers are distinct and ready.
// The caller holds h.mu.
func (h *Hub) replay(id string, in any, a, b NodeChoice) (*PairView, string, error) {
	if h.closed {
		return nil, "", errors.New("Controller is stopping")
	}
	if !idPattern.MatchString(id) {
		return nil, "", problem("invalid_id", "A unique request ID is required")
	}
	raw, _ := json.Marshal(in)
	inputHash := digest(raw)
	for _, p := range h.pairs {
		if p.ID == id {
			if p.InputHash != inputHash {
				return nil, "", problem("idempotency_conflict", "Request ID already belongs to different settings")
			}
			v := p.view()
			return &v, inputHash, nil
		}
	}
	if a.ID == b.ID {
		return nil, "", problem("invalid_nodes", "Choose two different servers")
	}
	if e := h.choice(a); e != nil {
		return nil, "", e
	}
	if e := h.choice(b); e != nil {
		return nil, "", e
	}
	return nil, inputHash, nil
}

// queue validates a new job's steps and stores it, dropping old finished
// jobs; a server takes part in at most one unfinished job. The caller holds h.mu.
func (h *Hub) queue(p pair) (PairView, error) {
	for _, s := range p.Steps {
		if e := s.Spec.Validate(); e != nil {
			return PairView{}, e
		}
	}
	views, e := h.queueAll([]pair{p})
	if e != nil {
		return PairView{}, e
	}
	return views[0], nil
}

// queueAll stores new jobs together. A job starting now needs its servers
// free; a queued one waits its turn. Finished jobs are dropped after 48 hours,
// or oldest first when the journal is full. The caller holds h.mu.
func (h *Hub) queueAll(jobs []pair) ([]PairView, error) {
	next := []pair{}
	for _, old := range h.pairs {
		if one(old.State, "succeeded", "rolled_back") && (h.now().Sub(old.Expires) > 48*time.Hour || (old.Lab != "" && old.State == "rolled_back" && h.now().Sub(old.Expires) > time.Hour)) {
			continue
		}
		if !terminal(old) && old.State != "queued" {
			for _, p := range jobs {
				if p.State == "queued" {
					continue
				}
				for _, a := range old.Steps {
					for _, b := range p.Steps {
						if a.Node == b.Node {
							return nil, problem("node_busy", "Finish the active connection on these servers first")
						}
					}
				}
			}
		}
		next = append(next, old)
	}
	for len(next)+len(jobs) > 32 {
		// Finished lab trials make room first, then the oldest finished jobs.
		oldest := -1
		for i, old := range next {
			if old.Lab != "" && old.State == "rolled_back" {
				oldest = i
				break
			}
		}
		for i, old := range next {
			if oldest < 0 && one(old.State, "succeeded", "rolled_back") {
				oldest = i
				break
			}
		}
		if oldest < 0 {
			return nil, problem("capacity", "At most 32 retained pair jobs are supported")
		}
		next = append(next[:oldest], next[oldest+1:]...)
	}
	next = append(next, jobs...)
	if e := h.savePairs(next); e != nil {
		return nil, e
	}
	views := []PairView{}
	for _, p := range jobs {
		views = append(views, p.view())
	}
	return views, nil
}

func (h *Hub) CreatePair(in PairRequest) (PairView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	existing, inputHash, e := h.replay(in.ID, in, in.Entrance, in.Destination)
	if e != nil || existing != nil {
		return deref(existing), e
	}
	shown := displayName(in.Name)
	if in.Name == "" {
		in.Name = in.Kind + "-" + in.ID[:8]
	}
	if !validName(in.Name) {
		return PairView{}, problem("invalid_name", "Use a name with 1–64 visible characters")
	}
	p := pair{Schema: 1, ID: in.ID, Name: in.Name, Kind: in.Kind, InputHash: inputHash, Revision: randomID(), State: "preparing", Created: h.now()}
	p.Expires = p.Created.Add(10 * time.Minute)
	p.Steps[0] = pairStep{Node: in.Entrance.ID, NodeRevision: in.Entrance.Revision, Stage: "prepare"}
	p.Steps[1] = pairStep{Node: in.Destination.ID, NodeRevision: in.Destination.Revision, Stage: "prepare"}
	if in.Kind == "gre" {
		if in.ControlPort != 0 || in.PublicPort != 0 || in.LocalIP != "" || in.LocalPort != 0 || in.Protocol != "" || in.Transport != "" {
			return PairView{}, problem("invalid_request", "GRE does not accept reverse settings")
		}
		p.Steps[0].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: in.GREID, Role: "iran", Bind: in.Entrance.Address, Remote: in.Destination.Address, MTU: in.MTU}}
		p.Steps[1].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: in.GREID, Role: "kharej", Bind: in.Destination.Address, Remote: in.Entrance.Address, MTU: in.MTU}}
	} else if control.PairedReverse(in.Kind) {
		if in.GREID != 0 || in.MTU != 0 {
			return PairView{}, problem("invalid_request", "Reverse tunnels do not accept GRE settings")
		}
		if e := h.reverseAgents(in.Kind, in.Entrance, in.Destination); e != nil {
			return PairView{}, e
		}
		entrance, destination, e := reverseEnds(in, tunnelName(in.Name, in.ID), h.now())
		if e != nil {
			return PairView{}, e
		}
		p.Steps[0].Spec = control.NodeSpec{Kind: in.Kind, Reverse: entrance}
		p.Steps[1].Spec = control.NodeSpec{Kind: in.Kind, Reverse: destination}
	} else {
		return PairView{}, problem("unsupported_kind", "Choose GRE, Backhaul, GOST, rathole or FRP")
	}
	p.Steps[0].Spec.Name, p.Steps[1].Spec.Name = shown, shown
	return h.queue(p)
}

func deref(v *PairView) PairView {
	if v == nil {
		return PairView{}
	}
	return *v
}
func (h *Hub) Pairs() []PairView {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []PairView{}
	for _, p := range h.pairs {
		if p.Lab == "" {
			out = append(out, p.view())
		}
	}
	return out
}
func setStage(p *pair, i int, stage string) { p.Steps[i].Stage = stage; p.Steps[i].Result = nil }

// blame records the first result that stopped the job, before the steps turn
// to undoing it; a job that only ran out of time has no such result.
func (p *pair) blame() {
	if p.Reason != "" {
		return
	}
	p.Reason = "expired"
	for _, s := range p.Steps {
		if s.Result != nil && one(s.Result.State, "failed", "unknown", "rolled_back") && s.Result.Code != "" {
			p.Reason, p.ReasonNode = s.Result.Code, s.Node
			return
		}
	}
}
func (h *Hub) advance(p *pair) {
	if terminal(*p) {
		return
	}
	now := h.now()
	if p.State != "rolling_back" {
		fail := !p.Expires.After(now)
		for _, s := range p.Steps {
			if s.Result != nil && one(s.Result.State, "failed", "unknown", "rolled_back") {
				fail = true
			}
			if s.Applied && s.Deadline != nil && !s.Deadline.After(now) && (s.Result == nil || s.Result.State != "committed") {
				fail = true
			}
		}
		if fail {
			p.blame()
			p.State = "rolling_back"
			p.RecoveryUntil = now.Add(2 * time.Minute)
			for i, s := range p.Steps {
				if s.Stage == "apply" || s.Applied || s.Prepared {
					setStage(p, i, "rollback")
				}
			}
		}
	}
	a, b := p.Steps[0], p.Steps[1]
	switch p.State {
	case "preparing":
		if a.Prepared && b.Prepared {
			p.State = "applying"
			setStage(p, 0, "apply")
		}
	case "applying":
		if a.Applied && b.Stage == "prepare" {
			setStage(p, 1, "apply")
		}
		if a.Applied && b.Applied {
			p.State = "awaiting_confirmation"
			if p.AutoConfirm {
				p.State = "confirming"
				setStage(p, 0, "confirm")
				setStage(p, 1, "confirm")
			}
		}
	case "confirming":
		if a.Result != nil && b.Result != nil && a.Result.State == "committed" && b.Result.State == "committed" {
			p.State = "succeeded"
		}
	case "rolling_back":
		if !p.RecoveryUntil.After(now) {
			for i, s := range p.Steps {
				if s.Stage == "rollback" && s.Result == nil {
					p.Steps[i].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: "unknown", Code: "recovery_timeout"}
				}
			}
		}
		finished, attention := true, false
		for _, s := range p.Steps {
			if s.Stage == "rollback" && s.Result == nil {
				finished = false
			}
			if s.Result != nil && (s.Result.State == "unknown" || (s.Stage == "rollback" && s.Result.State != "rolled_back")) {
				attention = true
			}
		}
		if finished {
			p.State = "rolled_back"
			if attention {
				p.State = "needs_attention"
			}
		}
	}
}
func (h *Hub) PairDecision(id, revision, decision string) (PairView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return PairView{}, errors.New("Controller is stopping")
	}
	next := append([]pair{}, h.pairs...)
	for i := range next {
		p := &next[i]
		if p.ID != id {
			continue
		}
		if p.Revision != revision {
			return PairView{}, problem("revision_conflict", "Refresh this connection before continuing")
		}
		if decision == "confirm" && p.State == "awaiting_confirmation" {
			h.advance(p)
			if p.State != "awaiting_confirmation" {
				return PairView{}, problem("confirmation_expired", "Confirmation expired; recovery is required")
			}
			p.State = "confirming"
			setStage(p, 0, "confirm")
			setStage(p, 1, "confirm")
		} else if decision == "rollback" && p.State != "succeeded" && p.State != "rolled_back" {
			p.State = "rolling_back"
			p.RecoveryUntil = h.now().Add(2 * time.Minute)
			for j, s := range p.Steps {
				setStage(p, j, "rollback")
				if s.Stage == "prepare" && !s.Prepared {
					p.Steps[j].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: "rolled_back"}
				}
			}
			h.advance(p)
		} else {
			return PairView{}, problem("invalid_decision", "This action is unavailable in the current state")
		}
		p.Revision = randomID()
		if e := h.savePairs(next); e != nil {
			return PairView{}, e
		}
		return p.view(), nil
	}
	return PairView{}, problem("not_found", "Connection job not found")
}

type workRequest struct {
	Result *control.NodeResult `json:"result,omitempty"`
	// Lab is the Agent's Tunnel Lab responder state (v1.8.0+).
	Lab *LabResponderState `json:"lab,omitempty"`
	// Measured is the result of a lab measurement on this entrance (v1.8.1+),
	// sent only after the Controller asked for one.
	Measured *LabMeasurement `json:"measured,omitempty"`
}
type workReply struct {
	Task *control.NodeTask `json:"task,omitempty"`
	// Lab asks the Agent to start a responder; NextSeconds asks it to poll
	// again sooner while a job or a trial is under way. Older Agents ignore both.
	Lab *LabOffer `json:"lab,omitempty"`
	// Measure asks an entrance's Agent to measure a lab trial.
	Measure     *LabMeasure `json:"measure,omitempty"`
	NextSeconds int         `json:"next_seconds,omitempty"`
}

// Work is called only after mTLS authorization (or by the local worker). Each
// result is persisted before acknowledgment; retries cannot advance twice.
func (h *Hub) work(node string, result *control.NodeResult) (workReply, error) {
	next := append([]pair{}, h.pairs...)
	changed := h.activate(next)
	for i := range next {
		p := &next[i]
		if terminal(*p) || p.State == "queued" {
			continue
		}
		before, _ := json.Marshal(p)
		for j, s := range p.Steps {
			if s.Node == "local" {
				continue
			}
			active := false
			for _, n := range h.state.Nodes {
				if n.ID == s.Node && !n.Revoked && n.Revision == s.NodeRevision {
					active = true
				}
			}
			if !active {
				state := "rolled_back"
				if s.Applied || one(s.Stage, "apply", "confirm") {
					state = "unknown"
				}
				p.Steps[j].Stage = "rollback"
				p.Steps[j].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: state, Code: "identity_revoked"}
			}
		}
		for j := range p.Steps {
			s := &p.Steps[j]
			if s.Node == node && result != nil && result.ID == p.ID && result.Stage == s.Stage && s.Result == nil {
				if !one(result.State, "prepared", "applied", "committed", "rolled_back", "failed", "unknown") || len(result.Code) > 64 || (result.Revision != "" && !hashPattern.MatchString(result.Revision)) {
					return workReply{}, problem("invalid_result", "Invalid task result")
				}
				valid := one(result.State, "failed", "unknown", "rolled_back") || (s.Stage == "prepare" && result.State == "prepared" && hashPattern.MatchString(result.Revision)) || (s.Stage == "apply" && one(result.State, "applied", "committed") && result.Deadline != nil) || (s.Stage == "confirm" && result.State == "committed")
				if !valid || (result.Deadline != nil && result.Deadline.After(h.now().Add(6*time.Minute))) {
					return workReply{}, problem("invalid_result", "Task result does not match its stage")
				}
				// Only bounded state metadata is retained, never native command output.
				r := *result
				s.Result = &r
				if r.State == "prepared" {
					s.Prepared = true
					s.PreflightRevision = r.Revision
				}
				if one(r.State, "applied", "committed") {
					s.Applied = true
				}
				if r.Deadline != nil {
					s.Deadline = r.Deadline
				}
			}
		}
		h.advance(p)
		after, _ := json.Marshal(p)
		if string(before) != string(after) {
			p.Revision = randomID()
			changed = true
		}
	}
	if changed {
		if e := h.savePairs(next); e != nil {
			return workReply{}, e
		}
	}
	for _, p := range h.pairs {
		if terminal(p) || p.State == "queued" {
			continue
		}
		for _, s := range p.Steps {
			if s.Node != node || s.Result != nil || (p.State == "awaiting_confirmation") || (s.Stage == "prepare" && p.State != "preparing") {
				continue
			}
			// Revocation or identity replacement also cancels previously queued work.
			authorized := node == "local"
			for _, n := range h.state.Nodes {
				if n.ID == node && !n.Revoked && n.Revision == s.NodeRevision {
					authorized = true
				}
			}
			if !authorized || h.closed {
				return workReply{}, nil
			}
			expires := p.Expires
			if s.Stage == "rollback" {
				expires = h.now().Add(2 * time.Minute)
			}
			rev := "" // Preparation revision survives changing stages.
			if s.Prepared {
				rev = s.PreflightRevision
			}
			return workReply{Task: &control.NodeTask{ID: p.ID, Stage: s.Stage, Expires: expires, Revision: rev, Spec: s.Spec}}, nil
		}
	}
	return workReply{}, nil
}

// RunOperations handles this Controller's local Node through its existing Unix
// broker. Remote Agents pull independently; no network request holds h.mu.
func (h *Hub) RunOperations(ctx context.Context, client control.Client) {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		h.mu.Lock()
		work, e := h.work("local", nil)
		h.mu.Unlock()
		if e != nil || work.Task == nil {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 11*time.Minute)
		raw, e := client.Do(c, control.Request{Action: "node-task", NodeTask: work.Task})
		cancel()
		if e != nil {
			continue
		}
		var result control.NodeResult
		if json.Unmarshal(raw, &result) != nil {
			continue
		}
		result.ID = work.Task.ID
		result.Stage = work.Task.Stage
		h.mu.Lock()
		_, _ = h.work("local", &result)
		h.mu.Unlock()
	}
}
