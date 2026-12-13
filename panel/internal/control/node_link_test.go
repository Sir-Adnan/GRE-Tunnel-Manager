package control

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// pairedRunner answers like src/pair_links.sh.
type pairedRunner struct {
	calls [][]string
	input string
	exit  int
	plain bool // an answer without the "keep" line
}

type exitError int

func (exitError) Error() string   { return "refused" }
func (e exitError) ExitCode() int { return int(e) }

func (r *pairedRunner) Run(_ context.Context, _ string, args []string, in string) (string, error) {
	args = args[2:]
	r.calls = append(r.calls, args)
	switch args[0] {
	case "pair-check-link":
		return strings.Repeat("a", 64) + "\n", nil
	case "pair-apply-link":
		r.input = in
		if r.exit != 0 {
			return "", exitError(r.exit)
		}
		if r.plain {
			return strings.Repeat("b", 64) + "\n", nil
		}
		return "keep 20261213T101010-1234567890123456789-gtm-frp-entrance-de-update,1,1\n" + strings.Repeat("b", 64) + "\n", nil
	case "pair-verify-link", "pair-undo-link", "pair-name":
		return "", nil
	}
	return "", errors.New("unexpected command")
}

func (r *pairedRunner) last(action string) []string {
	for _, c := range slices.Backward(r.calls) {
		if c[0] == action {
			return c
		}
	}
	return nil
}

func linkTask(now time.Time, spec NodeSpec) NodeTask {
	spec.Kind = "link"
	return NodeTask{ID: strings.Repeat("a", 32), Stage: "prepare", Expires: now.Add(10 * time.Minute), Spec: spec}
}

var linkReverse = Reverse{Engine: "backhaul", Name: "de", Role: "entrance", Host: "192.0.2.1", Control: 7000, Public: 443, LocalIP: "127.0.0.1", LocalPort: 443, Protocol: "tcp", Transport: "wss", Token: strings.Repeat("t", 64)}

func TestLinkUpdateKeepsWhatTheWayBackNeeds(t *testing.T) {
	now := time.Now()
	r := &pairedRunner{}
	x := &NodeExecutor{Manager: &Manager{Runner: r}, Directory: t.TempDir(), Now: func() time.Time { return now }}
	task := linkTask(now, NodeSpec{Name: "Frankfurt", Reverse: linkReverse, Link: LinkChange{Service: "gtm-frp-entrance-de", Action: "update"}})
	p := executeNode(t, x, task)
	task.Stage, task.Revision = "apply", p.Revision
	if a := executeNode(t, x, task); a.State != "applied" {
		t.Fatal(a)
	}
	if c := r.last("pair-apply-link"); !slices.Equal(c, []string{"pair-apply-link", p.Revision, "update", "gtm-frp-entrance-de"}) || !strings.HasPrefix(r.input, "backhaul\tde\tentrance\t") {
		t.Fatal(c, r.input)
	}
	// Names and proofs are about the instance the engine change made.
	if c := r.last("pair-name"); !slices.Equal(c, []string{"pair-name", "gtm-backhaul-entrance-de"}) {
		t.Fatal(c)
	}
	task.Stage = "rollback"
	if b := executeNode(t, x, task); b.State != "rolled_back" {
		t.Fatal(b)
	}
	want := []string{"pair-undo-link", "update", "gtm-backhaul-entrance-de", strings.Repeat("b", 64), "20261213T101010-1234567890123456789-gtm-frp-entrance-de-update,1,1"}
	if c := r.last("pair-undo-link"); !slices.Equal(c, want) {
		t.Fatal(c)
	}
}

func TestLinkFailureReportsThatThePreviousEndRuns(t *testing.T) {
	for exit, want := range map[int]string{75: "failed/preflight_changed", 76: "failed/previous_kept", 1: "unknown/apply_needs_inspection"} {
		now := time.Now()
		x := &NodeExecutor{Manager: &Manager{Runner: &pairedRunner{exit: exit}}, Directory: t.TempDir(), Now: func() time.Time { return now }}
		task := linkTask(now, NodeSpec{Link: LinkChange{Service: "gre-tun-7", Action: "delete"}})
		task.Revision = executeNode(t, x, task).Revision
		task.Stage = "apply"
		if a := executeNode(t, x, task); a.State+"/"+a.Code != want {
			t.Fatal(exit, a)
		}
	}
	now := time.Now()
	x := &NodeExecutor{Manager: &Manager{Runner: &pairedRunner{plain: true}}, Directory: t.TempDir(), Now: func() time.Time { return now }}
	task := linkTask(now, NodeSpec{Link: LinkChange{Service: "gre-tun-7", Action: "on"}})
	task.Revision = executeNode(t, x, task).Revision
	task.Stage = "apply"
	if a := executeNode(t, x, task); a.State != "unknown" {
		t.Fatal("an answer without the way back was accepted", a)
	}
}

func TestLinkSpecsAreClosed(t *testing.T) {
	gre := GRE{ID: 7, Role: "iran", Bind: "192.0.2.1", Remote: "198.51.100.2", MTU: 1400}
	good := []NodeSpec{
		{Link: LinkChange{"gre-tun-7", "off"}},
		{Link: LinkChange{"gre-tun-7", "update"}, GRE: gre, Name: "Frankfurt exit"},
		{Link: LinkChange{"gre-tun-7", "update"}, Name: "Frankfurt"},
		{Link: LinkChange{"gtm-gost-entrance-de", "update"}, Reverse: linkReverse},
	}
	for _, s := range good {
		s.Kind = "link"
		if e := s.Validate(); e != nil {
			t.Fatal(s, e)
		}
	}
	other, exit := linkReverse, linkReverse
	other.Name, exit.Role = "nl", "destination"
	bad := []NodeSpec{
		{Link: LinkChange{"sshd", "off"}},
		{Link: LinkChange{"gre-tun-251", "off"}},
		{Link: LinkChange{"gtm-F000001", "delete"}},
		{Link: LinkChange{"gre-tun-7", "restart"}},
		{Link: LinkChange{"gre-tun-7", "update"}},
		{Link: LinkChange{"gre-tun-7", "delete"}, GRE: gre},
		{Link: LinkChange{"gre-tun-8", "update"}, GRE: gre},
		{Link: LinkChange{"gre-tun-7", "update"}, Reverse: linkReverse},
		{Link: LinkChange{"gtm-gost-entrance-de", "update"}, GRE: gre},
		{Link: LinkChange{"gtm-gost-entrance-de", "update"}, Reverse: other},
		{Link: LinkChange{"gtm-gost-entrance-de", "update"}, Reverse: exit},
		{Link: LinkChange{"gre-tun-7", "update"}, Name: "bad\nname"},
	}
	for _, s := range bad {
		s.Kind = "link"
		if s.Validate() == nil {
			t.Fatal("accepted", s)
		}
	}
	if (NodeSpec{Kind: "gre", GRE: gre, Link: LinkChange{"gre-tun-7", "off"}}).Validate() == nil {
		t.Fatal("a create with a change was accepted")
	}
}
