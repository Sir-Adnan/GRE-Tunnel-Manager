package nodes

import (
	"context"
	"fmt"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// runTrial sets up, measures and removes one candidate.
func (h *Hub) runTrial(ctx context.Context, l *Lab, i int) {
	now := h.now()
	r := l.Results[i]
	h.updateResult(l, i, func(r *LabResult) { r.State, r.Started = "setup", &now })
	finish := func(state, verdict, code string, m *LabMetrics) {
		h.updateResult(l, i, func(r *LabResult) {
			done := h.now()
			r.State, r.Verdict, r.Code, r.Finished = state, verdict, code, &done
			if m != nil {
				r.Metrics = *m
			}
		})
	}
	h.mu.Lock()
	d := l.destination[r.Node]
	h.mu.Unlock()
	sink := labPort()
	token := randomID() + randomID()
	ends := [2]control.NodeSpec{}
	jobID := ""
	if r.Kind != "direct" {
		p, e := h.labPair(l, r, d, sink)
		if e != nil {
			finish("failed", "failed", labCode(e), nil)
			return
		}
		jobID = p.ID
		state, code := h.waitPair(ctx, jobID, labTrialSetup, "awaiting_confirmation")
		if state != "awaiting_confirmation" {
			h.labRollback(jobID)
			cleanup, _ := h.waitPair(context.Background(), jobID, labRollbackWait, "")
			if code == "" {
				code = "setup_failed"
			}
			h.updateResult(l, i, func(r *LabResult) { r.Cleanup = cleanupState(cleanup) })
			finish("failed", "failed", code, nil)
			return
		}
		ends = [2]control.NodeSpec{p.Steps[0].Spec, p.Steps[1].Spec}
	}
	target, offer := trialPath(r, l.dialed, d, ends, sink, token)
	h.updateResult(l, i, func(r *LabResult) { r.State = "measuring" })
	m, e := h.labMeasure(ctx, r, l.Entrance, d.ID, offer, target)
	verdict, code := "ok", ""
	if ctx.Err() != nil {
		verdict, code = "failed", "cancelled"
	} else if e != nil {
		verdict, code = "unreachable", e.Error()
		if one(code, "upload_failed") {
			verdict = "stalled"
		}
	} else if m.UploadStalled || m.DownloadStall {
		verdict = "stalled"
	}
	if jobID != "" {
		h.updateResult(l, i, func(r *LabResult) { r.State = "cleanup" })
		h.labRollback(jobID)
		cleanup, _ := h.waitPair(context.Background(), jobID, labRollbackWait, "")
		h.updateResult(l, i, func(r *LabResult) { r.Cleanup = cleanupState(cleanup) })
	}
	state := "done"
	if code == "cancelled" {
		state = "failed"
	}
	finish(state, verdict, code, &m)
}

// trialPath says where the entrance connects to measure a trial and where the
// exit's responder listens. Reverse tunnels are entered at their public port
// on the entrance and end at the responder's port on the exit; GRE and the
// direct baseline go straight to the responder.
func trialPath(r LabResult, entrance, exit NodeChoice, ends [2]control.NodeSpec, sink int, token string) (labTarget, LabOffer) {
	udp := r.Protocol == "both"
	target := labTarget{Address: exit.Address, Port: sink, Token: token, UDP: udp}
	offer := LabOffer{ID: randomID(), Address: "0.0.0.0", Port: sink, Token: token, UDP: udp}
	switch r.Kind {
	case "direct":
	case "gre":
		inner := fmt.Sprintf("10.0.%d.1", ends[0].GRE.ID)
		target.Address, offer.Address, target.Wait = inner, inner, labLinkWait
	default:
		target.Address, target.Port, target.Wait = entrance.Address, ends[0].Reverse.Public, labLinkWait
		target.LocalService = ends[0].Service()
		offer.Address, offer.Service = "127.0.0.1", ends[1].Service()
	}
	return target, offer
}

func cleanupState(state string) string {
	if state == "rolled_back" {
		return "removed"
	}
	return "needs_attention"
}

func labCode(e error) string {
	if p, ok := e.(*Problem); ok {
		return p.Code
	}
	return "setup_failed"
}

// labPair queues the trial's paired job. The caller does not hold h.mu.
func (h *Hub) labPair(l *Lab, r LabResult, d NodeChoice, sink int) (pair, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := randomID()
	p := pair{Schema: 1, ID: id, Name: "lab " + r.Candidate, Kind: r.Kind, InputHash: digest([]byte(l.ID + r.Node + r.Candidate)), Revision: randomID(), State: "queued", Created: h.now(), Lab: l.ID}
	p.Expires = p.Created.Add(10 * time.Minute)
	p.Steps[0] = pairStep{Node: l.dialed.ID, NodeRevision: l.dialed.Revision, Stage: "prepare"}
	p.Steps[1] = pairStep{Node: d.ID, NodeRevision: d.Revision, Stage: "prepare"}
	if r.Kind == "gre" {
		p.Steps[0].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: l.GREID, Role: "iran", Bind: l.dialed.Address, Remote: d.Address, MTU: 1430}}
		p.Steps[1].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: l.GREID, Role: "kharej", Bind: d.Address, Remote: l.dialed.Address, MTU: 1430}}
	} else {
		public := labPort()
		for public == sink || public == l.ControlPort {
			public = labPort()
		}
		in := PairRequest{ID: id, Kind: r.Kind, Entrance: l.dialed, Destination: d, ControlPort: l.ControlPort, PublicPort: public, LocalIP: "127.0.0.1", LocalPort: sink, Protocol: r.Protocol, Transport: r.Transport}
		entrance, destination, e := reverseEnds(in, "lab-"+id[:12], h.now())
		if e != nil {
			return pair{}, e
		}
		p.Steps[0].Spec = control.NodeSpec{Kind: r.Kind, Reverse: entrance}
		p.Steps[1].Spec = control.NodeSpec{Kind: r.Kind, Reverse: destination}
	}
	for _, s := range p.Steps {
		if e := s.Spec.Validate(); e != nil {
			return pair{}, problem("invalid_request", "This method cannot be set up between these servers")
		}
	}
	if _, e := h.queueAll([]pair{p}); e != nil {
		return pair{}, e
	}
	return p, nil
}

// waitPair waits until a job reaches want (or any finished state when want
// is empty) and returns its state with the first step's failure code.
func (h *Hub) waitPair(ctx context.Context, id string, limit time.Duration, want string) (string, string) {
	deadline := time.Now().Add(limit)
	for {
		state, code := "", ""
		h.mu.Lock()
		next := append([]pair{}, h.pairs...)
		if h.activate(next) {
			_ = h.savePairs(next)
		}
		for _, p := range h.pairs {
			if p.ID != id {
				continue
			}
			state = p.State
			for _, s := range p.Steps {
				if code == "" && s.Result != nil && s.Result.Code != "" {
					code = s.Result.Code
				}
			}
		}
		h.mu.Unlock()
		if state == "" || one(state, "succeeded", "rolled_back", "needs_attention") {
			return state, code
		}
		if want != "" && ctx.Err() != nil {
			return state, "cancelled"
		}
		if want != "" && state == want {
			return state, code
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			if code == "" {
				code = "setup_timeout"
				if ctx.Err() != nil {
					code = "cancelled"
				}
			}
			return state, code
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// labRollback rolls a trial back without the browser's revision check.
func (h *Hub) labRollback(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := append([]pair{}, h.pairs...)
	for i := range next {
		p := &next[i]
		if p.ID != id || terminal(*p) || p.State == "rolling_back" {
			continue
		}
		if p.State == "queued" {
			p.State = "rolled_back"
			for j := range p.Steps {
				p.Steps[j].Stage = "rollback"
				p.Steps[j].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: "rolled_back", Code: "cancelled"}
			}
		} else {
			p.State = "rolling_back"
			p.RecoveryUntil = h.now().Add(2 * time.Minute)
			for j, s := range p.Steps {
				setStage(p, j, "rollback")
				if s.Stage == "prepare" && !s.Prepared {
					p.Steps[j].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: "rolled_back"}
				}
			}
			h.advance(p)
		}
		p.Revision = randomID()
		_ = h.savePairs(next)
	}
}
