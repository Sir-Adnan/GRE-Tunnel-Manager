package nodes

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"time"
)

// The Tunnel Lab tries candidate methods between an entrance server
// and one to four exits and measures each one from the entrance. A trial is a paired job
// that is never confirmed: once both ends exist the trial is measured and
// the job rolled back. If the panel stops meanwhile, each server's
// lease removes its unconfirmed end on its own. Trials run one after another,
// because a server takes part in one unfinished job at a time.
const (
	// LabVersion is the first release whose Agents take part in the lab: a
	// v1.8.0 responder could not tell the end of an upload through most engines.
	LabVersion        = "1.8.1"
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

// LabRequest starts a lab. The entrance is the server users connect to, this
// one or a joined one; every destination dials back to it. GREID must be
// free on every server when "gre" is a candidate; ControlPort is the port the
// exits dial on the entrance for reverse candidates.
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
	Entrance    string      `json:"entrance"`
	ControlPort int         `json:"control_port"`
	GREID       int         `json:"gre_id,omitempty"`
	Nodes       []string    `json:"nodes"`
	Results     []LabResult `json:"results"`

	inputHash   string
	dialed      NodeChoice // the entrance, with the address the exits dial
	destination map[string]NodeChoice
	cancel      context.CancelFunc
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
	if in.Entrance.ID != "local" && idPattern.MatchString(in.Entrance.ID) && !atLeast(h.cache[in.Entrance.ID].report.Version, LabVersion) {
		return Lab{}, problem("agent_outdated", "Update the Agent on every server to "+LabVersion+" or later for the lab")
	}
	if len(in.Destinations) < 1 || len(in.Destinations) > maxLabNodes || len(in.Candidates) < 1 || len(in.Candidates) > len(labCatalog) {
		return Lab{}, problem("invalid_request", "Choose 1–4 servers and at least one method")
	}
	if in.ControlPort < 1 || in.ControlPort > 65535 {
		return Lab{}, problem("invalid_request", "Choose the port the exits dial on the entrance server")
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
	l := &Lab{ID: in.ID, State: "running", Created: h.now(), Updated: h.now(), ControlPort: in.ControlPort, GREID: in.GREID, inputHash: inputHash, Entrance: in.Entrance.ID, dialed: in.Entrance, destination: map[string]NodeChoice{}}
	for _, d := range in.Destinations {
		if l.destination[d.ID] != (NodeChoice{}) {
			return Lab{}, problem("invalid_request", "Each server can appear once")
		}
		if _, _, e := h.replay(in.ID, in, in.Entrance, d); e != nil {
			return Lab{}, e
		}
		if d.ID != "local" && !atLeast(h.cache[d.ID].report.Version, LabVersion) {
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
