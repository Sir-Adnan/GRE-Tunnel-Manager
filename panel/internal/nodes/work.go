package nodes

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

func (h *Hub) serveWork(w http.ResponseWriter, r *http.Request) {
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		nodeError(w, 403, problem("identity_required", "A trusted node certificate is required"))
		return
	}
	crt := r.TLS.PeerCertificates[0]
	h.mu.Lock()
	_, e := h.identify(crt)
	h.mu.Unlock()
	if e != nil {
		nodeError(w, 403, e)
		return
	}
	var in workRequest
	if !nodeDecode(w, r, 16384, &in) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	i, e := h.identify(crt)
	if e != nil {
		nodeError(w, 403, e)
		return
	}
	id := h.state.Nodes[i].ID
	if !hasOperations(h.cache[id].report.Capabilities) {
		nodeError(w, 403, problem("operations_disabled", "Agent has not advertised paired operations"))
		return
	}
	if in.Lab.validate() != nil || in.Measured.validate() != nil {
		nodeError(w, 400, problem("invalid_result", "Invalid lab state"))
		return
	}
	out, e := h.work(id, in.Result)
	if e != nil {
		nodeError(w, 409, e)
		return
	}
	if out.Task != nil || h.busyLocked(id) {
		out.NextSeconds = 1
	}
	h.labAckLocked(id, in, &out)
	nodeReply(w, 200, out)
}

// busyLocked reports whether a Node has a job in progress, so its Agent polls
// sooner. The caller holds h.mu.
func (h *Hub) busyLocked(node string) bool {
	for _, p := range h.pairs {
		if terminal(p) || p.State == "queued" {
			continue
		}
		for _, s := range p.Steps {
			if s.Node == node {
				return true
			}
		}
	}
	return false
}

// Pull work without opening inbound Agent ports. Lost acknowledgments are safe:
// the same task is redelivered to the root broker's durable receipt. It returns
// the Controller's requested next poll, if any.
func (a Agent) pollWork(ctx context.Context, c *http.Client, address string, pending **control.NodeResult, lab *labAgent) (time.Duration, error) {
	var out workReply
	measured := lab.meter.get()
	if e := post(ctx, c, address+"/v1/work", workRequest{Result: *pending, Lab: lab.responder.get(), Measured: measured}, &out); e != nil {
		return 0, e
	}
	lab.meter.sent(measured)
	*pending = nil
	next := time.Duration(0)
	if out.NextSeconds >= 1 && out.NextSeconds <= 5 {
		next = time.Duration(out.NextSeconds) * time.Second
	}
	if o := out.Lab; o != nil {
		if o.validate() != nil {
			lab.responder.set(LabResponderState{ID: o.ID, State: "failed", Error: "invalid lab request"})
		} else {
			lab.responder.start(ctx, *o)
		}
	}
	if o := out.Measure; o != nil {
		lab.meter.start(ctx, *o)
	}
	if out.Task == nil {
		return next, nil
	}
	if out.Task.Spec.Validate() != nil {
		return 0, problem("invalid_task", "Controller sent unsupported work")
	}
	call, cancel := context.WithTimeout(ctx, 11*time.Minute)
	defer cancel()
	raw, e := a.Client.Do(call, control.Request{Action: "node-task", NodeTask: out.Task})
	if e != nil {
		return 0, problem("broker_unavailable", "Local operation broker could not be reached")
	}
	var result control.NodeResult
	if json.Unmarshal(raw, &result) != nil {
		return 0, problem("invalid_result", "Local broker returned an invalid result")
	}
	result.ID = out.Task.ID
	result.Stage = out.Task.Stage
	*pending = &result
	// Deliver the result right away.
	return 200 * time.Millisecond, nil
}
