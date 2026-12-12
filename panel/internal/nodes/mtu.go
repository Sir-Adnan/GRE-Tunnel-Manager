package nodes

import (
	"strconv"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// MTURequest sets a new MTU on both ends of paired tunnel GREID. Each Old is
// the MTU that end has now, as its inventory reports it; the change is refused
// on an end whose tunnel no longer matches.
type MTURequest struct {
	ID          string     `json:"id"`
	Entrance    NodeChoice `json:"entrance"`
	Exit        NodeChoice `json:"exit"`
	GREID       int        `json:"gre_id"`
	MTU         int        `json:"mtu"`
	EntranceOld int        `json:"entrance_old"`
	ExitOld     int        `json:"exit_old"`
}

// mtuReady checks that a remote Node's Agent runs paired MTU changes.
func (h *Hub) mtuReady(c NodeChoice) error {
	if c.ID != "local" && !atLeast(h.cache[c.ID].report.Version, control.MTUVersion) {
		return problem("agent_outdated", "Update the Agent on this server to "+control.MTUVersion+" or later to change the MTU from here")
	}
	return nil
}

// CreateMTU queues a paired job that changes the MTU on both ends and
// confirms itself once both ends report the change.
func (h *Hub) CreateMTU(in MTURequest) (PairView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	existing, inputHash, e := h.replay(in.ID, in, in.Entrance, in.Exit)
	if e != nil || existing != nil {
		return deref(existing), e
	}
	for _, c := range []NodeChoice{in.Entrance, in.Exit} {
		if e := h.mtuReady(c); e != nil {
			return PairView{}, e
		}
	}
	if in.EntranceOld == in.MTU && in.ExitOld == in.MTU {
		return PairView{}, problem("unchanged", "Both ends already use this MTU")
	}
	p := pair{Schema: 1, ID: in.ID, Name: "MTU " + strconv.Itoa(in.MTU) + " · GRE " + strconv.Itoa(in.GREID), Kind: "gre-mtu", InputHash: inputHash, Revision: randomID(), State: "preparing", Created: h.now(), AutoConfirm: true}
	p.Expires = p.Created.Add(10 * time.Minute)
	p.Steps[0] = pairStep{Node: in.Entrance.ID, NodeRevision: in.Entrance.Revision, Stage: "prepare", Spec: control.NodeSpec{Kind: "gre-mtu", MTU: control.GREMTU{ID: in.GREID, New: in.MTU, Old: in.EntranceOld}}}
	p.Steps[1] = pairStep{Node: in.Exit.ID, NodeRevision: in.Exit.Revision, Stage: "prepare", Spec: control.NodeSpec{Kind: "gre-mtu", MTU: control.GREMTU{ID: in.GREID, New: in.MTU, Old: in.ExitOld}}}
	for _, s := range p.Steps {
		if s.Spec.Validate() != nil {
			return PairView{}, problem("invalid_request", "Use a tunnel ID of 1–250 and MTU values of 1280–1472")
		}
	}
	return h.queue(p)
}
