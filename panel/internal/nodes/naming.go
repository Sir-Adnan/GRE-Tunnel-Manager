package nodes

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// sharedName numbers a Node enrolled by a shared invitation, keeping the
// result a valid name.
func sharedName(prefix string, n int) string {
	suffix := " " + strconv.Itoa(n)
	for utf8.RuneCountInString(prefix)+len(suffix) > 64 {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return strings.TrimSpace(prefix) + suffix
}

// adoptHostname names an auto-named Node after the hostname its first report
// carries, unless another Node already uses that name. A failed write keeps
// the numbered name for the next report. The caller holds h.mu.
func (h *Hub) adoptHostname(index int, inventory json.RawMessage) {
	var inv control.Inventory
	if json.Unmarshal(inventory, &inv) != nil {
		return
	}
	name := strings.TrimSpace(inv.Host.Hostname)
	if !validName(name) {
		name = h.state.Nodes[index].Name
	}
	for i, n := range h.state.Nodes {
		if i != index && !n.Revoked && strings.EqualFold(n.Name, name) {
			name = h.state.Nodes[index].Name
		}
	}
	next := h.state
	next.Nodes = append([]Node{}, h.state.Nodes...)
	next.Nodes[index].Name = name
	next.Nodes[index].AutoName = false
	if writeJSON(h.path, next, false) == nil {
		h.state = next
	}
}
