package nodes

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// The Tunnel Lab tries candidate methods between this server (the entrance)
// and one to four exit servers and measures each one. A trial is a paired job
// that is never confirmed: once both ends exist the Controller measures through
// them and rolls the job back. If the panel stops meanwhile, each server's
// lease removes its unconfirmed end on its own. Trials run one after another,
// because a server takes part in one unfinished job at a time.
const (
	LabVersion        = control.ReversePairVersion
	maxLabNodes       = 4
	labKeep           = 4
	labTrialSetup     = 4 * time.Minute
	labResponderStart = 40 * time.Second
	labRollbackWait   = 3 * time.Minute
)

// labCandidate is one method in the catalog. UDP marks paths that also carry
// UDP, so the trial measures loss with protocol "both".
type labCandidate struct {
	Kind      string
	Transport string
	UDP       bool
}

var labCatalog = func() map[string]labCandidate {
	c := map[string]labCandidate{
		"direct": {Kind: "direct"},
		"gre":    {Kind: "gre", UDP: true},
	}
	for _, t := range []string{"tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux"} {
		c["backhaul:"+t] = labCandidate{Kind: "backhaul", Transport: t, UDP: t == "tcp"}
	}
	for _, t := range []string{"tcp", "tls", "mtls", "ws", "mws", "wss", "mwss", "grpc", "h2", "kcp", "quic"} {
		c["gost:"+t] = labCandidate{Kind: "gost", Transport: t, UDP: true}
	}
	for _, t := range []string{"noise", "plain", "websocket", "tls", "wss"} {
		c["rathole:"+t] = labCandidate{Kind: "rathole", Transport: t, UDP: true}
	}
	for _, t := range []string{"tcp", "websocket", "quic", "kcp"} {
		c["frp:"+t] = labCandidate{Kind: "frp", Transport: t, UDP: true}
	}
	return c
}()

// LabRequest starts a lab. The entrance is always this server. GREID must be
// free on every server when "gre" is a candidate; ControlPort is the port the
// exits dial on this server for reverse candidates.
type LabRequest struct {
	ID           string       `json:"id"`
	Entrance     NodeChoice   `json:"entrance"`
	Destinations []NodeChoice `json:"destinations"`
	Candidates   []string     `json:"candidates"`
	GREID        int          `json:"gre_id"`
	ControlPort  int          `json:"control_port"`
}

// LabResult is one candidate on one exit.
type LabResult struct {
	Node      string     `json:"node"`
	Candidate string     `json:"candidate"`
	Kind      string     `json:"kind"`
	Transport string     `json:"transport,omitempty"`
	Protocol  string     `json:"protocol"`
	State     string     `json:"state"`
	Verdict   string     `json:"verdict,omitempty"`
	Code      string     `json:"code,omitempty"`
	Cleanup   string     `json:"cleanup,omitempty"`
	Started   *time.Time `json:"started,omitempty"`
	Finished  *time.Time `json:"finished,omitempty"`
	Metrics   LabMetrics `json:"metrics"`
}

// Lab is the Controller's view of one run.
type Lab struct {
	ID          string      `json:"id"`
	State       string      `json:"state"`
	Created     time.Time   `json:"created"`
	Updated     time.Time   `json:"updated"`
	ControlPort int         `json:"control_port"`
	GREID       int         `json:"gre_id,omitempty"`
	Nodes       []string    `json:"nodes"`
	Results     []LabResult `json:"results"`

	inputHash   string
	entrance    NodeChoice
	destination map[string]NodeChoice
	cancel      context.CancelFunc
}

// labOffer is a responder request waiting for its Agent.
type labOffer struct {
	offer     LabOffer
	delivered bool
	state     *LabResponderState
}

func labPort() int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return 20000 + int(binary.BigEndian.Uint16(b[:]))%40000
}

func (h *Hub) labRunningLocked() *Lab {
	for _, l := range h.labs {
		if l.State == "running" {
			return l
		}
	}
	return nil
}

// StartLab validates a request and starts its trials in the background.
func (h *Hub) StartLab(in LabRequest) (Lab, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return Lab{}, problem("stopping", "Controller is stopping")
	}
	if !idPattern.MatchString(in.ID) {
		return Lab{}, problem("invalid_id", "A unique request ID is required")
	}
	raw, _ := json.Marshal(in)
	inputHash := digest(raw)
	for _, l := range h.labs {
		if l.ID == in.ID {
			if l.inputHash != inputHash {
				return Lab{}, problem("idempotency_conflict", "Request ID already belongs to different settings")
			}
			return l.view(), nil
		}
	}
	if h.labRunningLocked() != nil {
		return Lab{}, problem("busy", "Another lab is running")
	}
	if in.Entrance.ID != "local" {
		return Lab{}, problem("invalid_request", "The lab runs from this server")
	}
	if len(in.Destinations) < 1 || len(in.Destinations) > maxLabNodes || len(in.Candidates) < 1 || len(in.Candidates) > len(labCatalog) {
		return Lab{}, problem("invalid_request", "Choose 1–4 servers and at least one method")
	}
	if in.ControlPort < 1 || in.ControlPort > 65535 {
		return Lab{}, problem("invalid_request", "Choose the port the exits dial on this server")
	}
	seen := map[string]bool{}
	gre := false
	for _, c := range in.Candidates {
		if _, ok := labCatalog[c]; !ok || seen[c] {
			return Lab{}, problem("invalid_request", "Unknown or repeated method")
		}
		seen[c] = true
		gre = gre || c == "gre"
	}
	if gre != (in.GREID != 0) || (gre && (in.GREID < 1 || in.GREID > 250)) {
		return Lab{}, problem("invalid_request", "Choose a GRE ID (1–250) free on every server")
	}
	l := &Lab{ID: in.ID, State: "running", Created: h.now(), Updated: h.now(), ControlPort: in.ControlPort, GREID: in.GREID, inputHash: inputHash, entrance: in.Entrance, destination: map[string]NodeChoice{}}
	for _, d := range in.Destinations {
		if l.destination[d.ID] != (NodeChoice{}) {
			return Lab{}, problem("invalid_request", "Each server can appear once")
		}
		if _, _, e := h.replay(in.ID, in, in.Entrance, d); e != nil {
			return Lab{}, e
		}
		if !atLeast(h.cache[d.ID].report.Version, LabVersion) {
			return Lab{}, problem("agent_outdated", "Update the Agent on every server to "+LabVersion+" or later for the lab")
		}
		l.destination[d.ID] = d
		l.Nodes = append(l.Nodes, d.ID)
		for _, c := range in.Candidates {
			cand := labCatalog[c]
			protocol := "tcp"
			if cand.UDP {
				protocol = "both"
			}
			l.Results = append(l.Results, LabResult{Node: d.ID, Candidate: c, Kind: cand.Kind, Transport: cand.Transport, Protocol: protocol, State: "pending"})
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	h.labs = append(h.labs, l)
	if len(h.labs) > labKeep {
		h.labs = h.labs[len(h.labs)-labKeep:]
	}
	go h.runLab(ctx, l)
	return l.view(), nil
}

func (l *Lab) view() Lab {
	v := *l
	v.Results = append([]LabResult{}, l.Results...)
	v.Nodes = append([]string{}, l.Nodes...)
	v.cancel, v.destination = nil, nil
	return v
}

// LabView returns one lab, or the newest when id is empty.
func (h *Hub) LabView(id string) (Lab, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.labs) - 1; i >= 0; i-- {
		if id == "" || h.labs[i].ID == id {
			return h.labs[i].view(), nil
		}
	}
	return Lab{}, problem("not_found", "Lab not found")
}

// CancelLab stops a running lab; the current trial is rolled back.
func (h *Hub) CancelLab(id string) (Lab, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.labs {
		if l.ID == id {
			if l.State != "running" {
				return Lab{}, problem("invalid_decision", "This lab has finished")
			}
			l.cancel()
			return l.view(), nil
		}
	}
	return Lab{}, problem("not_found", "Lab not found")
}

func (h *Hub) updateResult(l *Lab, i int, f func(*LabResult)) {
	h.mu.Lock()
	f(&l.Results[i])
	l.Updated = h.now()
	h.mu.Unlock()
}

func (h *Hub) runLab(ctx context.Context, l *Lab) {
	defer l.cancel()
	for i := range l.Results {
		if ctx.Err() != nil {
			h.updateResult(l, i, func(r *LabResult) { r.State = "skipped" })
			continue
		}
		h.runTrial(ctx, l, i)
	}
	h.mu.Lock()
	l.State = "done"
	if ctx.Err() != nil {
		l.State = "cancelled"
	}
	l.Updated = h.now()
	h.mu.Unlock()
}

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
	target := labTarget{Port: sink, Token: randomID() + randomID(), UDP: r.Protocol == "both"}
	offer := LabOffer{ID: randomID(), Port: sink, Token: target.Token, UDP: target.UDP}
	jobID := ""
	switch r.Kind {
	case "direct":
		target.Address, offer.Address = d.Address, "0.0.0.0"
	default:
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
		h.mu.Lock()
		for _, p := range h.pairs {
			if p.ID == jobID {
				target.LocalService, offer.Service = p.Steps[0].Spec.Service(), p.Steps[1].Spec.Service()
			}
		}
		h.mu.Unlock()
		if r.Kind == "gre" {
			inner := fmt.Sprintf("10.0.%d.1", l.GREID)
			target.Address, offer.Address, target.LocalService = inner, inner, ""
			offer.Service = ""
		} else {
			target.Address, offer.Address = l.entrance.Address, "127.0.0.1"
		}
	}
	h.updateResult(l, i, func(r *LabResult) { r.State = "measuring" })
	m, e := h.labMeasure(ctx, r, d.ID, offer, target)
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

// labMeasure starts the Agent's responder and measures through the path.
// A demo Hub simulates the numbers instead.
func (h *Hub) labMeasure(ctx context.Context, r LabResult, node string, offer LabOffer, target labTarget) (LabMetrics, error) {
	if h.labSimulate != nil {
		return h.labSimulate(r)
	}
	h.mu.Lock()
	h.labOffers[node] = &labOffer{offer: offer}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.labOffers, node)
		h.mu.Unlock()
	}()
	wait, stop := context.WithTimeout(ctx, labResponderStart)
	defer stop()
	for {
		h.mu.Lock()
		o := h.labOffers[node]
		state := ""
		message := ""
		if o != nil && o.state != nil {
			state, message = o.state.State, o.state.Error
		}
		h.mu.Unlock()
		if state == "listening" {
			break
		}
		if state == "failed" || state == "done" {
			_ = message
			return LabMetrics{}, fmt.Errorf("responder_failed")
		}
		select {
		case <-wait.Done():
			return LabMetrics{}, fmt.Errorf("responder_timeout")
		case <-time.After(200 * time.Millisecond):
		}
	}
	measure, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return measureLab(measure, target)
}

// labAckLocked attaches a pending responder offer to a work reply and
// records the Agent's responder state. The caller holds h.mu.
func (h *Hub) labAckLocked(node string, state *LabResponderState, out *workReply) {
	o := h.labOffers[node]
	if o == nil {
		return
	}
	if state != nil && state.ID == o.offer.ID {
		s := *state
		o.state = &s
	}
	if !o.delivered {
		offer := o.offer
		out.Lab = &offer
		o.delivered = true
	}
	out.NextSeconds = 1
}

// labPair queues the trial's paired job. The caller does not hold h.mu.
func (h *Hub) labPair(l *Lab, r LabResult, d NodeChoice, sink int) (pair, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := randomID()
	p := pair{Schema: 1, ID: id, Name: "lab " + r.Candidate, Kind: r.Kind, InputHash: digest([]byte(l.ID + r.Node + r.Candidate)), Revision: randomID(), State: "queued", Created: h.now(), Lab: l.ID}
	p.Expires = p.Created.Add(10 * time.Minute)
	p.Steps[0] = pairStep{Node: l.entrance.ID, NodeRevision: l.entrance.Revision, Stage: "prepare"}
	p.Steps[1] = pairStep{Node: d.ID, NodeRevision: d.Revision, Stage: "prepare"}
	if r.Kind == "gre" {
		p.Steps[0].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: l.GREID, Role: "iran", Bind: l.entrance.Address, Remote: d.Address, MTU: 1430}}
		p.Steps[1].Spec = control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: l.GREID, Role: "kharej", Bind: d.Address, Remote: l.entrance.Address, MTU: 1430}}
	} else {
		public := labPort()
		for public == sink || public == l.ControlPort {
			public = labPort()
		}
		in := PairRequest{ID: id, Kind: r.Kind, Entrance: l.entrance, Destination: d, ControlPort: l.ControlPort, PublicPort: public, LocalIP: "127.0.0.1", LocalPort: sink, Protocol: r.Protocol, Transport: r.Transport}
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

// labSimulated gives the demo plausible, repeatable numbers per method.
func labSimulated(r LabResult) (LabMetrics, error) {
	time.Sleep(1500 * time.Millisecond)
	seed := digest([]byte(r.Node + r.Candidate))
	n := func(i int) float64 { return float64(seed[i]%16) / 15 }
	if r.Kind == "direct" {
		up := 0.4 + n(0)
		m := LabMetrics{SetupMS: round(70+20*n(1), 1), RTTMS: round(68+10*n(2), 1), JitterMS: round(2+3*n(3), 1), UploadMbps: round(up, 2), DownloadMbps: round(180+60*n(4), 2), UploadStalled: true}
		m.UploadSeries = []float64{up * 4, up, 0, 0, 0, 0, 0, 0}
		return m, nil
	}
	if strings.HasSuffix(r.Candidate, ":quic") {
		return LabMetrics{}, fmt.Errorf("unreachable")
	}
	base := map[string]float64{"gre": 300, "backhaul": 230, "gost": 220, "rathole": 150, "frp": 140}[r.Kind]
	up, down := base*(0.7+0.4*n(5)), base*(0.8+0.4*n(6))
	m := LabMetrics{SetupMS: round(80+60*n(7), 1), RTTMS: round(70+12*n(8), 1), RTTMinMS: round(66, 1), RTTMaxMS: round(90+20*n(9), 1), JitterMS: round(1+6*n(10), 1), UploadMbps: round(up, 2), DownloadMbps: round(down, 2), Stability: round(0.75+0.2*n(11), 2)}
	for i := 0; i < 20; i++ {
		f := 0.85 + 0.3*float64((int(seed[i%32])+i)%10)/10
		m.UploadSeries = append(m.UploadSeries, *round(up*f, 2))
		m.DownloadSeries = append(m.DownloadSeries, *round(down*f, 2))
	}
	if r.Protocol == "both" {
		m.LossPercent, m.UDPRTTMS = round(float64(int(seed[12])%4), 1), round(72+10*n(13), 1)
	}
	if r.Kind != "gre" {
		m.CPUEntrance, m.CPUDestination = round(8+30*n(14), 1), round(6+25*n(15), 1)
	}
	return m, nil
}
