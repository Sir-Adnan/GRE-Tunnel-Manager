package nodes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// The demo hub runs the real job flow: a batch connects two exits, the local
// end lands in the demo engine and an MTU change reaches both ends.
func TestDemoHubConnectsExitsAndChangesMTU(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local := control.NewDemo()
	h, e := Demo(ctx, local)
	if e != nil {
		t.Fatal(e)
	}
	views := h.Views().Nodes
	if len(views) != 4 {
		t.Fatal(views)
	}
	wait := func(done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("demo jobs did not finish", h.Pairs())
			}
		}
	}
	// The first poll marks the exits online with their inventories.
	wait(func() bool { return h.Views().Nodes[0].Status == "online" })
	views = h.Views().Nodes
	in := BatchRequest{ID: strings.Repeat("a", 32), Entrance: NodeChoice{ID: "local", Address: "203.0.113.10"}, MTU: 1400}
	for i, v := range views[:2] {
		in.Exits = append(in.Exits, BatchExit{Node: NodeChoice{ID: v.ID, Revision: v.Revision, Address: "198.51.100." + string(rune('1'+i)) + "1"}, GREID: 20 + i})
	}
	in.Exits[0].Node.Address, in.Exits[1].Node.Address = "198.51.100.21", "198.51.100.22"
	if _, e = h.CreateBatch(in); e != nil {
		t.Fatal(e)
	}
	done := func() bool {
		for _, p := range h.Pairs() {
			if p.State != "succeeded" {
				return false
			}
		}
		return true
	}
	wait(done)
	raw, _ := local.Do(ctx, control.Request{Action: "inventory"})
	var inv control.Inventory
	_ = json.Unmarshal(raw, &inv)
	found := 0
	for _, r := range inv.Resources {
		if r.ID == "gre-tun-20" || r.ID == "gre-tun-21" {
			found++
		}
	}
	if found != 2 {
		t.Fatal("local ends missing", inv.Resources)
	}
	views = h.Views().Nodes
	req := MTURequest{ID: strings.Repeat("b", 32), Entrance: NodeChoice{ID: "local"}, Exit: NodeChoice{ID: views[0].ID, Revision: views[0].Revision, Address: "198.51.100.21"}, GREID: 20, MTU: 1380, EntranceOld: 1400, ExitOld: 1400}
	if _, e = h.CreateMTU(req); e != nil {
		t.Fatal(e)
	}
	wait(done)
	wait(func() bool { return strings.Contains(string(h.Views().Nodes[0].Inventory), `"mtu":1380`) })
}
