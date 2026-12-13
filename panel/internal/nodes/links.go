package nodes

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// LinkEnd is one server of a tunnel and the tunnel's instance on it. Missing
// marks a server whose end does not exist: an update creates it, a delete
// leaves it alone.
type LinkEnd struct {
	Node    NodeChoice `json:"node"`
	Service string     `json:"service"`
	Missing bool       `json:"missing,omitempty"`
}

// LinkRequest changes a tunnel between two servers on both of them at once:
// new settings ("update"), "on", "off" or "delete". For an update, Kind says
// which settings follow: "gre" with the two addresses and the MTU, a reverse
// engine with its ports, service, protocol and transport, or empty to change
// only the name. A reverse update makes a new token and new keys for both
// ends, so it also repairs a pair whose secrets no longer match.
type LinkRequest struct {
	ID       string  `json:"id"`
	Action   string  `json:"action"`
	Name     string  `json:"name"`
	Entrance LinkEnd `json:"entrance"`
	Exit     LinkEnd `json:"exit"`

	Kind        string `json:"kind,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
	ControlPort int    `json:"control_port,omitempty"`
	PublicPort  int    `json:"public_port,omitempty"`
	LocalIP     string `json:"local_ip,omitempty"`
	LocalPort   int    `json:"local_port,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Transport   string `json:"transport,omitempty"`
}

var (
	linkGRE     = regexp.MustCompile(`^gre-tun-([1-9][0-9]{0,2})$`)
	linkReverse = regexp.MustCompile(`^gtm-(frp|backhaul|gost|rathole)-(entrance|destination)-([a-zA-Z0-9_-]{1,32})$`)
)

// linkNames checks that both instances are the two ends of one tunnel. It
// returns the GRE tunnel ID, or the reverse tunnel's name.
func linkNames(entrance, exit string) (int, string, bool) {
	if m := linkGRE.FindStringSubmatch(entrance); m != nil {
		id, _ := strconv.Atoi(m[1])
		return id, "", entrance == exit && id <= 250
	}
	a, b := linkReverse.FindStringSubmatch(entrance), linkReverse.FindStringSubmatch(exit)
	if a == nil || b == nil || a[2] != "entrance" || b[2] != "destination" || a[1] != b[1] || a[3] != b[3] {
		return 0, "", false
	}
	return 0, a[3], true
}

// displayName keeps what a server accepts as a tunnel's display name: Latin
// letters, digits, dot, dash, underscore and spaces, up to 40 characters.
func displayName(name string) string {
	var b strings.Builder
	for _, r := range name {
		ok := r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_. -", r))
		switch {
		case ok && (b.Len() > 0 || !strings.ContainsRune("_. -", r)):
			b.WriteRune(r)
		case !ok && b.Len() > 0 && !strings.HasSuffix(b.String(), " "):
			b.WriteByte(' ')
		}
		if b.Len() == 40 {
			break
		}
	}
	// What is left of a Persian name may be a digit or two; that names nothing.
	short := strings.TrimRight(b.String(), "_. -")
	if short != name && !strings.ContainsFunc(short, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) {
		return ""
	}
	return short
}

// linkReady checks that a remote Node's Agent can change an existing tunnel.
func (h *Hub) linkReady(c NodeChoice) error {
	if c.ID != "local" && !atLeast(h.cache[c.ID].report.Version, control.LinkVersion) {
		return problem("agent_outdated", "Update the Agent on this server to "+control.LinkVersion+" or later to change its tunnels from here")
	}
	return nil
}

// linkSettings fills both specs with an update's new settings.
func linkSettings(in LinkRequest, greID int, name string, now time.Time) ([2]control.NodeSpec, error) {
	var specs [2]control.NodeSpec
	if in.Kind == "gre" && greID > 0 {
		a, b := in.Entrance.Node.Address, in.Exit.Node.Address
		specs[0].GRE = control.GRE{ID: greID, Role: "iran", Bind: a, Remote: b, MTU: in.MTU}
		specs[1].GRE = control.GRE{ID: greID, Role: "kharej", Bind: b, Remote: a, MTU: in.MTU}
		return specs, nil
	}
	if !control.PairedReverse(in.Kind) || name == "" {
		return specs, problem("unsupported_kind", "A GRE tunnel stays GRE; a reverse tunnel can change to another reverse engine")
	}
	entrance, exit, e := reverseEnds(PairRequest{ID: in.ID, Kind: in.Kind, Entrance: in.Entrance.Node, Destination: in.Exit.Node, ControlPort: in.ControlPort, PublicPort: in.PublicPort, LocalIP: in.LocalIP, LocalPort: in.LocalPort, Protocol: in.Protocol, Transport: in.Transport}, name, now)
	specs[0].Reverse, specs[1].Reverse = entrance, exit
	return specs, e
}

// ChangeLink queues one job that changes both ends and confirms itself once
// both report it. When one end refuses, the other goes back to what it was.
func (h *Hub) ChangeLink(in LinkRequest) (PairView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	existing, inputHash, e := h.replay(in.ID, in, in.Entrance.Node, in.Exit.Node)
	if e != nil || existing != nil {
		return deref(existing), e
	}
	greID, name, ok := linkNames(in.Entrance.Service, in.Exit.Service)
	if !one(in.Action, "update", "delete", "on", "off") || !ok || (in.Entrance.Missing && in.Exit.Missing) {
		return PairView{}, problem("invalid_request", "Choose one tunnel and what to change")
	}
	if one(in.Action, "on", "off") && (in.Entrance.Missing || in.Exit.Missing) {
		return PairView{}, problem("invalid_request", "One end of this tunnel is missing; edit it to make both ends again")
	}
	if !validName(in.Name) {
		return PairView{}, problem("invalid_name", "Use a name with 1–64 visible characters")
	}
	for _, c := range []NodeChoice{in.Entrance.Node, in.Exit.Node} {
		if e := h.linkReady(c); e != nil {
			return PairView{}, e
		}
	}
	var specs [2]control.NodeSpec
	switch {
	case in.Action == "update" && in.Kind != "":
		if specs, e = linkSettings(in, greID, name, h.now()); e != nil {
			return PairView{}, e
		}
	case in.Action == "update" && (in.Entrance.Missing || in.Exit.Missing):
		return PairView{}, problem("invalid_request", "The missing end needs the tunnel's settings")
	}
	p := pair{Schema: 1, ID: in.ID, Name: in.Name, Kind: "link-" + in.Action, InputHash: inputHash, Revision: randomID(), State: "queued", Created: h.now(), AutoConfirm: true}
	p.Expires = p.Created.Add(10 * time.Minute)
	for i, end := range []LinkEnd{in.Entrance, in.Exit} {
		spec := specs[i]
		if in.Action == "update" {
			spec.Name = displayName(in.Name)
		}
		if in.Action == "update" && end.Missing {
			spec.Kind = in.Kind
		} else {
			spec.Kind, spec.Link = "link", control.LinkChange{Service: end.Service, Action: in.Action}
		}
		if spec.Validate() != nil {
			return PairView{}, problem("invalid_request", "Check the addresses, ports, MTU, protocol and transport")
		}
		p.Steps[i] = pairStep{Node: end.Node.ID, NodeRevision: end.Node.Revision, Stage: "prepare", Spec: spec}
	}
	return h.queue(p)
}

// Rename gives a Node another name. Its identity and revision stay, so jobs
// and open pages keep working.
func (h *Hub) Rename(id, revision, name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	name = strings.TrimSpace(name)
	if !validName(name) {
		return problem("invalid_name", "Use a name with 1–64 visible characters")
	}
	for i, n := range h.state.Nodes {
		if n.ID != id {
			continue
		}
		if n.Revision != revision || n.Revoked {
			return problem("revision_conflict", "Node identity changed; refresh nodes")
		}
		for j, other := range h.state.Nodes {
			if i != j && !other.Revoked && strings.EqualFold(other.Name, name) {
				return problem("name_taken", "Another server already has this name")
			}
		}
		next := h.state
		next.Nodes = append([]Node{}, h.state.Nodes...)
		next.Nodes[i].Name, next.Nodes[i].AutoName = name, false
		if e := writeJSON(h.path, next, false); e != nil {
			return e
		}
		h.state = next
		return nil
	}
	return problem("not_found", "Node not found")
}
