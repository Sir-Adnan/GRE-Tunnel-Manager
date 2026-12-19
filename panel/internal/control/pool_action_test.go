package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

const poolFixture = "F000123\tDE\tnftables\tboth\t0.0.0.0\t4902\tsource\t1\tmasquerade\tany\t192.0.2.1:443@1,192.0.2.2:443@1\t1"

func TestPoolActions(t *testing.T) {
	now := time.Unix(1800000000, 0)
	all, _, e := model.ParseState(poolFixture)
	if e != nil {
		t.Fatal(e)
	}
	c := all[0]
	request := Request{Action: "pool-action", Selected: []Selection{{c.ID, c.Revision}}}
	for _, p := range []PoolAction{{Kind: "reset", Protocol: "both"}, {Kind: "reset", Protocol: "both", Index: 2, All: true}, {Kind: "reset", Protocol: "both", Index: -1}, {Kind: "off", Index: 3}, {Kind: "reset", Protocol: "all"}, {Kind: "reset"}, {Kind: "drain", Index: 1, Minutes: 10081}, {Kind: "swap", Swap: 1}, {Kind: "drain", Index: 1, Immediate: true}, {Kind: "rotate", Index: 1}, {Kind: "resume", Index: 1}, {Kind: "bad"}} {
		request.Pool = p
		if _, _, e := poolChange(all, request, now); e == nil {
			t.Fatal(p)
		}
	}
	for _, p := range []PoolAction{{Kind: "rehash"}, {Kind: "rotate"}, {Kind: "drain", Index: 1, Minutes: 15}, {Kind: "off", Index: 2}} {
		request.Pool = p
		next, row, e := poolChange(all, request, now)
		if e != nil || row == poolFixture || next.Revision != model.Revision(row) {
			t.Fatal(next, e)
		}
		again, _, e := model.ParseState(row)
		if e != nil || again[0].HashSeed != next.HashSeed || again[0].Targets[0] != next.Targets[0] {
			t.Fatal(row, e)
		}
		if all[0].Targets[0].IP != "192.0.2.1" || all[0].Targets[0].Maintenance != "" {
			t.Fatal("draft modified saved state")
		}
		if p.Kind == "drain" {
			clock := windowClock{}
			if task, due := clock.dueReturn(again, now.Unix()); task != nil || due != 1800000900 {
				t.Fatal(task, due)
			}
			task, _ := clock.dueReturn(again, 1800000900)
			if task == nil || task.index != 1 {
				t.Fatal(task)
			}
			_, saved, e := poolChange(again, task.request(), now)
			if e != nil || saved != poolFixture {
				t.Fatal(saved, e)
			}
			if _, _, e = poolChange(all, task.request(), now); e == nil {
				t.Fatal("stale return")
			}
		}
	}
}

func TestReturnStreak(t *testing.T) {
	var s returnState
	for _, v := range []int64{1, 16, 100, 115} {
		if s.observe(v, true) {
			t.Fatal("early return", v)
		}
	}
	if s.observe(130, false) || s.after != 190 || s.observe(190, true) || s.observe(205, true) || !s.observe(220, true) {
		t.Fatal(s)
	}
}

func TestPoolResetChecked(t *testing.T) {
	r := &scriptRunner{answers: map[string]string{"state": poolFixture, "pool-reset": "ok"}}
	m := Manager{Runner: r}
	req := Request{Action: "pool-action", Pool: PoolAction{Kind: "reset", Index: 2, Protocol: "udp"}, Selected: []Selection{{"F000123", model.Revision(poolFixture)}}}
	if _, e := m.Execute(context.Background(), req); e != nil || len(r.calls) != 2 || !strings.HasSuffix(r.calls[1], "pool-reset F000123 "+model.Revision(poolFixture)+" 2 udp") {
		t.Fatal(r.calls, e)
	}
	req.Selected[0].Revision = "old"
	if _, e := m.Execute(t.Context(), req); e == nil || len(r.calls) != 3 {
		t.Fatal(r.calls, e)
	}
	req.Selected[0].Revision = model.Revision(poolFixture)
	req.Pool = PoolAction{Kind: "rotate", Immediate: true}
	next, row, e := poolChange([]model.Connection{mustPool(t)}, req, time.Now())
	if e != nil || next.Targets[0].IP != "192.0.2.2" {
		t.Fatal(next, e)
	}
	if _, e := m.Execute(t.Context(), req); e != nil || len(r.calls) != 6 || !strings.HasSuffix(r.calls[5], "pool-reset F000123 "+model.Revision(row)+" 0 both") {
		t.Fatal(r.calls, e)
	}
}

func mustPool(t *testing.T) model.Connection {
	all, _, err := model.ParseState(poolFixture)
	if err != nil {
		t.Fatal(err)
	}
	return all[0]
}
func TestTrackedPreview(t *testing.T) {
	v := parseActive(destinationReport{}, "active 192.0.2.2 443 443 12 9 4")
	if v.Status != "ok" || v.Tracked["192.0.2.2:443"] != [2]int{9, 4} {
		t.Fatal(v)
	}
	for _, bad := range []string{"1 1", "12 14", "12 -1", "2000000 1"} {
		if parseActive(destinationReport{}, "active 192.0.2.2 443 443 12 "+bad).Status == "ok" {
			t.Fatal(bad)
		}
	}
}
