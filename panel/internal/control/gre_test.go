package control

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// greRunner answers engine calls with fixed output and records them.
type greRunner struct {
	calls []string
	out   string
	fail  bool
}

func (g *greRunner) Run(_ context.Context, name string, args []string, input string) (string, error) {
	g.calls = append(g.calls, strings.Join(args[2:], " ")+"|"+input)
	if g.fail {
		return g.out, errors.New("exit status 1")
	}
	return g.out, nil
}

func TestGREInnerNetworkValidation(t *testing.T) {
	for _, ok := range []string{"", "10.0.7.0", "172.16.5.4", "192.168.40.252", "100.64.0.0"} {
		if !greInnerValid(ok) {
			t.Fatal("refused", ok)
		}
	}
	for _, bad := range []string{"10.0.7.1", "8.8.8.0", "172.32.0.0", "fd00::", "10.0.7.0/30", "010.0.7.0", "1.2.3"} {
		if greInnerValid(bad) {
			t.Fatal("accepted", bad)
		}
	}
	g := GRE{ID: 7, Role: "iran", Remote: "203.0.113.20", Bind: "192.0.2.10", MTU: 1400}
	if got := strings.Join(g.createArgs(), " "); got != "7 iran 203.0.113.20 192.0.2.10 1400" {
		t.Fatal(got)
	}
	g.Inner = "10.0.7.0" // the default is not sent, so older engines accept it
	if len(g.createArgs()) != 5 {
		t.Fatal(g.createArgs())
	}
	g.Inner = "172.16.5.0"
	if got := g.createArgs(); len(got) != 6 || got[5] != "172.16.5.0" {
		t.Fatal(got)
	}
	if greInner("ExecStart=/sbin/ip addr add 172.16.5.2/30 dev gre-out-7\n") != "172.16.5.0" {
		t.Fatal("inner network not read")
	}
}

func TestGREOperationsUseClosedEngineCalls(t *testing.T) {
	r := &greRunner{}
	m := &Manager{Runner: r}
	ctx := context.Background()
	if _, e := m.Execute(ctx, Request{Action: "gre-update", GRE: GRE{ID: 7, Remote: "203.0.113.30", Bind: "192.0.2.10", MTU: 1380}}); e != nil {
		t.Fatal(e)
	}
	if r.calls[0] != "gre-update 7 203.0.113.30 192.0.2.10 1380|" {
		t.Fatal(r.calls)
	}
	for _, bad := range []GRE{
		{ID: 0, Remote: "203.0.113.30", Bind: "192.0.2.10", MTU: 1380},
		{ID: 7, Remote: "2001:db8::1", Bind: "192.0.2.10", MTU: 1380},
		{ID: 7, Remote: "203.0.113.30", Bind: "203.0.113.30", MTU: 1380},
		{ID: 7, Remote: "127.0.0.1", Bind: "192.0.2.10", MTU: 1380},
		{ID: 7, Remote: "203.0.113.30", Bind: "192.0.2.10", MTU: 1500},
		{ID: 7, Remote: "203.0.113.30;id", Bind: "192.0.2.10", MTU: 1380},
	} {
		if _, e := m.Execute(ctx, Request{Action: "gre-update", GRE: bad}); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, e := m.Execute(ctx, Request{Action: "gre-create", GRE: GRE{ID: 7, Role: "iran", Remote: "203.0.113.20", Bind: "192.0.2.10", MTU: 1400, Inner: "8.8.8.0"}}); e == nil {
		t.Fatal("public inner network accepted")
	}
	for _, point := range []string{"../x", "20260101T000000-1-gre-tun-7-update.service", "20260101T000000-0000000000000000001-gre-tun-7-update.service;id"} {
		if _, e := m.Execute(ctx, Request{Action: "gre-restore", GREPoint: point}); e == nil {
			t.Fatal("accepted", point)
		}
	}
	r.calls = nil
	point := "20261209T101500-1781000000000000001-gre-tun-7-delete.service"
	if _, e := m.Execute(ctx, Request{Action: "gre-restore", GREPoint: point}); e != nil || r.calls[0] != "gre-restore "+point+"|" {
		t.Fatal(e, r.calls)
	}
}

func TestGREBulkCreateChecksEveryTunnelAndReportsPartialFailure(t *testing.T) {
	r := &greRunner{}
	m := &Manager{Runner: r}
	ctx := context.Background()
	one := GRE{ID: 1, Role: "iran", Remote: "203.0.113.1", Bind: "192.0.2.10", MTU: 1400}
	two := GRE{ID: 2, Role: "iran", Remote: "203.0.113.2", Bind: "192.0.2.10", MTU: 1400, Inner: "172.16.9.0"}
	if _, e := m.Execute(ctx, Request{Action: "gre-create-many", GREs: []GRE{one, one}}); e == nil || len(r.calls) != 0 {
		t.Fatal("duplicate IDs reached the engine", e)
	}
	many := make([]GRE, GREBatchMax+1)
	if _, e := m.Execute(ctx, Request{Action: "gre-create-many", GREs: many}); e == nil {
		t.Fatal("too many tunnels accepted")
	}
	r.out, r.fail = "result\tgre-tun-1\tdone\nresult\tgre-tun-2\tfailed\n", true
	v, e := m.Execute(ctx, Request{Action: "gre-create-many", GREs: []GRE{one, two}})
	if e == nil || !strings.Contains(e.Error(), "1 of 2 tunnels created; not created: gre-tun-2") {
		t.Fatal(e)
	}
	if results, _ := v.([]GREResult); len(results) != 2 {
		t.Fatal(v)
	}
	if r.calls[0] != "gre-create-many|1\tiran\t203.0.113.1\t192.0.2.10\t1400\n2\tiran\t203.0.113.2\t192.0.2.10\t1400\t172.16.9.0\n" {
		t.Fatalf("%q", r.calls[0])
	}
}

func TestGREHistoryParsingDropsMalformedRows(t *testing.T) {
	out := "point\t20261209T101500-1781000000000000001-gre-tun-7-delete.service\t7\tdelete\tiran\t203.0.113.20\t192.0.2.10\t1400\t172.16.5.0\tabsent\tIstanbul 2\n" +
		"point\t20261209T101400-1781000000000000000-gre-tun-7-update.service\t8\tupdate\tiran\t203.0.113.20\t192.0.2.10\t1400\t10.0.7.0\tsame\t-\n" +
		"point\tbad\t7\tdelete\tiran\t203.0.113.20\t192.0.2.10\t1400\t10.0.7.0\tsame\t-\n" +
		"point\t20261209T101300-1781000000000000000-gre-tun-7-update.service\t7\tupdate\tiran\t203.0.113.20\t192.0.2.10\t-\t10.0.7.0\tchanged\t-\n"
	view := parseGREHistory(out)
	if len(view.Points) != 2 {
		t.Fatal(view)
	}
	p := view.Points[0]
	if p.ID != 7 || p.Action != "delete" || p.Name != "Istanbul 2" || p.Inner != "172.16.5.0" || p.Current != "absent" || p.MTU != 1400 || p.Time.Format("20060102T150405") != "20261209T101500" {
		t.Fatal(p)
	}
	if view.Points[1].MTU != 0 || view.Points[1].Name != "" {
		t.Fatal(view.Points[1])
	}
}

func TestPairedGREKeepsTheDefaultInnerNetwork(t *testing.T) {
	s := NodeSpec{Kind: "gre", GRE: GRE{ID: 7, Role: "iran", Remote: "203.0.113.20", Bind: "198.51.100.10", MTU: 1400}}
	if e := s.Validate(); e != nil {
		t.Fatal(e)
	}
	s.GRE.Inner = "172.16.5.0"
	if s.Validate() == nil {
		t.Fatal("paired GRE with a custom inner network accepted")
	}
}

func TestRecoveryKeepsACustomInnerNetwork(t *testing.T) {
	unit := "[Unit]\nDescription=GRE Tunnel gre-out-7\nWants=network-online.target\nAfter=network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
		"ExecStart=/sbin/ip tunnel add gre-out-7 mode gre remote 203.0.113.20 local 192.0.2.10 ttl 255 key 7\n" +
		"ExecStart=/sbin/ip link set dev gre-out-7 mtu 1400\nExecStart=/sbin/ip link set dev gre-out-7 up\n" +
		"ExecStart=/sbin/ip addr add 172.16.5.2/30 dev gre-out-7\nExecStart=/sbin/ip -6 addr add fd00:7::2/64 dev gre-out-7\n" +
		"ExecStop=/sbin/ip link del dev gre-out-7\nExecStopPost=-/sbin/ip link del dev gre-out-7\n[Install]\nWantedBy=multi-user.target\n"
	g, e := recoveryGRE("gre-tun-7", unit)
	if e != nil || g.Inner != "172.16.5.0" || g.MTU != 1400 || g.Role != "iran" {
		t.Fatal(g, e)
	}
	g, e = recoveryGRE("gre-tun-7", strings.Replace(unit, "172.16.5.2/30", "10.0.7.2/30", 1))
	if e != nil || g.Inner != "" {
		t.Fatal(g, e)
	}
	if _, e = recoveryGRE("gre-tun-7", strings.Replace(unit, "172.16.5.2/30", "8.8.8.2/30", 1)); e == nil {
		t.Fatal("public inner network recovered")
	}
}

func TestDemoGREEditHistoryAndRestore(t *testing.T) {
	d := NewDemo()
	ctx := context.Background()
	do := func(r Request) {
		t.Helper()
		if _, e := d.Do(ctx, r); e != nil {
			t.Fatal(r.Action, e)
		}
	}
	do(Request{Action: "gre-create-many", GREs: []GRE{{ID: 1, Role: "iran", Remote: "203.0.113.1", Bind: "203.0.113.10", MTU: 1400}, {ID: 2, Role: "iran", Remote: "203.0.113.2", Bind: "203.0.113.10", MTU: 1400, Inner: "172.16.9.0"}}})
	do(Request{Action: "gre-update", GRE: GRE{ID: 1, Remote: "203.0.113.1", Bind: "203.0.113.10", MTU: 1380}})
	do(Request{Action: "gre-delete", Service: "gre-tun-2"})
	raw, e := d.Do(ctx, Request{Action: "gre-history"})
	if e != nil || !strings.Contains(string(raw), `"action":"delete"`) || !strings.Contains(string(raw), `"current":"absent"`) {
		t.Fatal(string(raw), e)
	}
	var point string
	for _, p := range d.grePoints.points {
		if p.ID == 2 {
			point = p.Point
		}
	}
	do(Request{Action: "gre-restore", GREPoint: point})
	if i := d.greIndex(2); i < 0 || d.inventory.Resources[i].Inner != "172.16.9.0" {
		t.Fatal("tunnel 2 not restored with its inner network")
	}
	if _, e := d.Do(ctx, Request{Action: "gre-create", GRE: GRE{ID: 3, Role: "iran", Remote: "203.0.113.3", Bind: "203.0.113.10", MTU: 1400, Inner: "172.16.9.0"}}); e == nil {
		t.Fatal("inner network used twice")
	}
	do(Request{Action: "service", Service: "gre-tun-1", Verb: "disable"})
	if r := d.inventory.Resources[d.greIndex(1)]; r.Boot != "disabled" || r.Status != "inactive" || r.MTU != 1380 {
		t.Fatal(r)
	}
}

// The simulated tunnel of a fresh demo can be edited like one that was made there.
func TestDemoEditsItsSimulatedGRE(t *testing.T) {
	d := NewDemo()
	for _, r := range []Request{
		{Action: "gre-update", GRE: GRE{ID: 7, Remote: "198.51.100.71", Bind: "203.0.113.10", MTU: 1400}},
		{Action: "gre-options", GREOptions: GREOptions{ID: 7, FOUPort: 5507}},
	} {
		if _, e := d.Do(context.Background(), r); e != nil {
			t.Fatal(r.Action, e)
		}
	}
	for _, r := range d.withTunnelEnds().Resources {
		if r.ID == "gre-tun-7" {
			if r.Remote != "198.51.100.71" || r.Bind != "203.0.113.10" || r.MTU != 1400 || r.FOUPort != 5507 {
				t.Fatal(r)
			}
			return
		}
	}
	t.Fatal("GRE 7 is gone")
}

// mtuRunner keeps one tunnel's MTU and answers pair-check-mtu and
// pair-apply-mtu like src/pair_api.sh: the digest covers the MTU it expects.
type mtuRunner struct {
	mtu    int
	tamper bool
}

func mtuDigest(mtu int) string { return strings.Repeat(strconv.Itoa(mtu%10), 64) }

func (r *mtuRunner) Run(_ context.Context, _ string, args []string, _ string) (string, error) {
	switch args[2] {
	case "pair-check-mtu":
		if strconv.Itoa(r.mtu) != args[5] {
			return "", errors.New("the tunnel has another MTU")
		}
		if r.tamper {
			return strings.Repeat("f", 64) + "\n", nil
		}
		next, _ := strconv.Atoi(args[4])
		return mtuDigest(next) + "\n", nil
	case "pair-apply-mtu":
		next, _ := strconv.Atoi(args[5])
		if strconv.Itoa(r.mtu) != args[6] || mtuDigest(next) != args[3] {
			return "", preflightChangedError{}
		}
		old := r.mtu
		r.mtu = next
		return mtuDigest(old) + "\n", nil
	}
	return "", errors.New("unexpected command " + args[2])
}

func TestNodeTaskMTUConfirmRollbackAndTamper(t *testing.T) {
	now := time.Now()
	for _, decision := range []string{"confirm", "rollback", "tampered"} {
		runner := &mtuRunner{mtu: 1430}
		x := &NodeExecutor{Manager: &Manager{Runner: runner}, Directory: t.TempDir(), Now: func() time.Time { return now }}
		task := NodeTask{ID: strings.Repeat("a", 32), Stage: "prepare", Expires: now.Add(10 * time.Minute), Spec: NodeSpec{Kind: "gre-mtu", MTU: GREMTU{ID: 3, New: 1380, Old: 1430}}}
		res, e := x.Execute(context.Background(), task)
		if e != nil || res.State != "prepared" {
			t.Fatal(res, e)
		}
		task.Stage, task.Revision = "apply", res.Revision
		if res, e = x.Execute(context.Background(), task); e != nil || res.State != "applied" || runner.mtu != 1380 {
			t.Fatal(res, e, runner.mtu)
		}
		switch decision {
		case "confirm":
			task.Stage = "confirm"
			if res, _ = x.Execute(context.Background(), task); res.State != "committed" {
				t.Fatal(res)
			}
		case "rollback":
			task.Stage = "rollback"
			if res, _ = x.Execute(context.Background(), task); res.State != "rolled_back" || runner.mtu != 1430 {
				t.Fatal("rollback did not restore the old MTU", res, runner.mtu)
			}
		case "tampered":
			runner.tamper = true
			task.Stage = "confirm"
			if res, _ = x.Execute(context.Background(), task); res.Code != "resource_changed" {
				t.Fatal(res)
			}
		}
	}
	if (NodeSpec{Kind: "gre-mtu", MTU: GREMTU{ID: 3, New: 1380, Old: 1430}}).Service() != "gre-tun-3 mtu 1430 -> 1380" {
		t.Fatal("MTU task service label")
	}
	for _, bad := range []NodeSpec{
		{Kind: "gre-mtu", MTU: GREMTU{ID: 0, New: 1380, Old: 1430}},
		{Kind: "gre-mtu", MTU: GREMTU{ID: 3, New: 1500, Old: 1430}},
		{Kind: "gre-mtu", MTU: GREMTU{ID: 3, New: 1380, Old: 1430}, GRE: GRE{ID: 3}},
		{Kind: "gre", GRE: GRE{ID: 1, Role: "iran", Remote: "198.51.100.2", Bind: "192.0.2.1", MTU: 1430}, MTU: GREMTU{ID: 1}},
	} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// Older Agents compute the same digest for specs without an MTU change.
	raw, _ := json.Marshal(nodeTestTask(now).Spec)
	if strings.Contains(string(raw), `"mtu":{`) {
		t.Fatal("GRE task gained an MTU block", string(raw))
	}
}
