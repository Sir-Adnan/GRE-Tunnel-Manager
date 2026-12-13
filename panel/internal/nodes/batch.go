package nodes

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// MaxBatchExits bounds one hub request: one paired tunnel per exit server.
const MaxBatchExits = 16

// queueLimit is how long a queued job may wait for its servers.
const queueLimit = 2 * time.Hour

// BatchExit is one server to connect to the entrance: its GRE tunnel ID, or
// for a reverse tunnel the control and public ports it uses on the entrance.
type BatchExit struct {
	Node        NodeChoice `json:"node"`
	GREID       int        `json:"gre_id"`
	Name        string     `json:"name"`
	ControlPort int        `json:"control_port,omitempty"`
	PublicPort  int        `json:"public_port,omitempty"`
}

// BatchRequest connects one entrance to several exit servers with paired GRE
// tunnels or, with Kind set to a reverse engine, paired reverse tunnels that
// share a transport, protocol and service address. The jobs run one after
// another, because a server takes part in one unfinished job at a time, and
// confirm themselves once both ends exist.
type BatchRequest struct {
	ID        string      `json:"id"`
	Entrance  NodeChoice  `json:"entrance"`
	MTU       int         `json:"mtu"`
	Exits     []BatchExit `json:"exits"`
	Kind      string      `json:"kind,omitempty"`
	Transport string      `json:"transport,omitempty"`
	Protocol  string      `json:"protocol,omitempty"`
	LocalIP   string      `json:"local_ip,omitempty"`
	LocalPort int         `json:"local_port,omitempty"`
}

// batchJobID derives the job ID of exit i, so a retried request finds its jobs.
func batchJobID(batch string, i int) string {
	return digest([]byte(batch + "/" + strconv.Itoa(i)))[:32]
}

// CreateBatch queues one paired GRE job per exit. Every exit is checked first;
// nothing is queued when one of them is invalid.
func (h *Hub) CreateBatch(in BatchRequest) ([]PairView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(in.Exits) < 1 || len(in.Exits) > MaxBatchExits {
		return nil, problem("invalid_request", "Choose 1–16 servers")
	}
	raw, _ := json.Marshal(in)
	inputHash := digest(raw)
	if idPattern.MatchString(in.ID) {
		views := []PairView{}
		for _, p := range h.pairs {
			if p.Batch == in.ID {
				if p.InputHash != inputHash {
					return nil, problem("idempotency_conflict", "Request ID already belongs to different settings")
				}
				views = append(views, p.view())
			}
		}
		if len(views) > 0 {
			return views, nil
		}
	}
	kind := in.Kind
	if kind == "" {
		kind = "gre"
	}
	reverse := control.PairedReverse(kind)
	if kind != "gre" && !reverse {
		return nil, problem("unsupported_kind", "Choose GRE, Backhaul, GOST, rathole or FRP")
	}
	if reverse && in.MTU != 0 {
		return nil, problem("invalid_request", "Reverse tunnels do not accept GRE settings")
	}
	jobs := []pair{}
	nodes, ids, ports := map[string]bool{}, map[int]bool{}, map[int]bool{}
	for i, exit := range in.Exits {
		jobID := batchJobID(in.ID, i)
		if _, _, e := h.replay(in.ID, in, in.Entrance, exit.Node); e != nil {
			return nil, e
		}
		if nodes[exit.Node.ID] || (!reverse && ids[exit.GREID]) || (reverse && (exit.GREID != 0 || exit.ControlPort == exit.PublicPort || ports[exit.ControlPort] || ports[exit.PublicPort])) {
			return nil, problem("invalid_request", "Each server, tunnel ID and entrance port can appear once")
		}
		nodes[exit.Node.ID], ids[exit.GREID] = true, true
		ports[exit.ControlPort], ports[exit.PublicPort] = true, true
		name := exit.Name
		if name == "" {
			name = "GRE " + strconv.Itoa(exit.GREID)
			if reverse {
				name = kind + " " + strconv.Itoa(exit.PublicPort)
			}
		}
		if !validName(name) {
			return nil, problem("invalid_name", "Use a name with 1–64 visible characters")
		}
		p := pair{Schema: 1, ID: jobID, Name: name, Kind: kind, InputHash: inputHash, Revision: randomID(), State: "queued", Created: h.now(), Batch: in.ID, AutoConfirm: true}
		p.Expires = p.Created.Add(10 * time.Minute)
		p.Steps[0] = pairStep{Node: in.Entrance.ID, NodeRevision: in.Entrance.Revision, Stage: "prepare", Spec: control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: exit.GREID, Role: "iran", Bind: in.Entrance.Address, Remote: exit.Node.Address, MTU: in.MTU}}}
		p.Steps[1] = pairStep{Node: exit.Node.ID, NodeRevision: exit.Node.Revision, Stage: "prepare", Spec: control.NodeSpec{Kind: "gre", GRE: control.GRE{ID: exit.GREID, Role: "kharej", Bind: exit.Node.Address, Remote: in.Entrance.Address, MTU: in.MTU}}}
		if reverse {
			if e := h.reverseAgents(kind, in.Entrance, exit.Node); e != nil {
				return nil, e
			}
			r := PairRequest{ID: jobID, Kind: kind, Entrance: in.Entrance, Destination: exit.Node, ControlPort: exit.ControlPort, PublicPort: exit.PublicPort, LocalIP: in.LocalIP, LocalPort: in.LocalPort, Protocol: in.Protocol, Transport: in.Transport}
			entrance, destination, e := reverseEnds(r, tunnelName(name, jobID), h.now())
			if e != nil {
				return nil, e
			}
			p.Steps[0].Spec = control.NodeSpec{Kind: kind, Reverse: entrance}
			p.Steps[1].Spec = control.NodeSpec{Kind: kind, Reverse: destination}
		}
		// Both servers show the tunnel under this name.
		p.Steps[0].Spec.Name, p.Steps[1].Spec.Name = displayName(exit.Name), displayName(exit.Name)
		for _, s := range p.Steps {
			if s.Spec.Validate() != nil {
				return nil, problem("invalid_request", "Check the addresses, tunnel IDs (1–250) and MTU")
			}
		}
		jobs = append(jobs, p)
	}
	return h.queueAll(jobs)
}

// activate starts queued jobs, oldest first, whose servers are free and
// still available, and cancels those that waited too long. It reports whether
// next changed. The caller holds h.mu.
func (h *Hub) activate(next []pair) bool {
	changed := false
	busy := map[string]bool{}
	for _, p := range next {
		if !terminal(p) && p.State != "queued" {
			busy[p.Steps[0].Node], busy[p.Steps[1].Node] = true, true
		}
	}
	for i := range next {
		p := &next[i]
		if p.State != "queued" {
			continue
		}
		code := ""
		if h.now().After(p.Expires.Add(queueLimit)) {
			code = "queue_expired"
		} else if busy[p.Steps[0].Node] || busy[p.Steps[1].Node] {
			continue
		} else {
			for _, s := range p.Steps {
				if h.choice(NodeChoice{ID: s.Node, Revision: s.NodeRevision}) != nil {
					code = "node_unavailable"
				}
			}
		}
		if code != "" {
			p.State, p.Reason = "rolled_back", code
			for j := range p.Steps {
				p.Steps[j].Stage = "rollback"
				p.Steps[j].Result = &control.NodeResult{ID: p.ID, Stage: "rollback", State: "rolled_back", Code: code}
			}
		} else {
			p.State = "preparing"
			p.Created = h.now()
			p.Expires = p.Created.Add(10 * time.Minute)
			busy[p.Steps[0].Node], busy[p.Steps[1].Node] = true, true
		}
		p.Revision = randomID()
		changed = true
	}
	return changed
}
