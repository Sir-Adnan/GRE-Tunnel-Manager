package nodes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// linkFixture is one remote Agent that can change existing tunnels.
func linkFixture(t *testing.T, version string) (*fixture, LinkRequest) {
	t.Helper()
	f := newFixture(t)
	id, _ := f.enroll(t, "remote")
	r := sample(t)
	r.Version, r.Capabilities = version, []string{"inventory.read", control.NodeOperationCapability}
	if e := post(context.Background(), transport(client(t, id)), f.s.URL+"/v1/report", r, &map[string]any{}); e != nil {
		t.Fatal(e)
	}
	remote := f.h.Views().Nodes[0]
	return f, LinkRequest{ID: strings.Repeat("d", 32), Name: "Frankfurt", Action: "update",
		Entrance: LinkEnd{Node: NodeChoice{ID: "local", Address: "192.0.2.1"}, Service: "gtm-backhaul-entrance-fra-1a2b3c"},
		Exit:     LinkEnd{Node: NodeChoice{ID: remote.ID, Revision: remote.Revision, Address: "198.51.100.2"}, Service: "gtm-backhaul-destination-fra-1a2b3c"},
		Kind:     "rathole", Transport: "noise", ControlPort: 7000, PublicPort: 443, LocalIP: "127.0.0.1", LocalPort: 8443, Protocol: "tcp"}
}

// both lets each server answer its current task with state.
func both(t *testing.T, f *fixture, remote, state string) {
	t.Helper()
	for _, node := range []string{"local", remote} {
		if w := workFor(t, f.h, node, nil); w.Task != nil {
			workFor(t, f.h, node, ackTask(w, state))
		}
	}
}

func TestLinkUpdateReachesBothEndsWithNewSecrets(t *testing.T) {
	f, in := linkFixture(t, "1.8.1")
	if _, e := f.h.ChangeLink(in); e != nil {
		t.Fatal(e)
	}
	w := workFor(t, f.h, "local", nil)
	far := workFor(t, f.h, in.Exit.Node.ID, nil)
	a, b := w.Task.Spec, far.Task.Spec
	if a.Kind != "link" || a.Link.Service != in.Entrance.Service || a.Reverse.Engine != "rathole" || a.Reverse.Name != "fra-1a2b3c" || a.Name != "Frankfurt" {
		t.Fatal(a)
	}
	if a.Reverse.Token != b.Reverse.Token || a.Reverse.Key == "" || b.Reverse.Key == "" || a.Reverse.Key == b.Reverse.Key || b.Reverse.Role != "destination" {
		t.Fatal("the ends do not match", a.Reverse, b.Reverse)
	}
	for _, state := range []string{"prepared", "applied", "committed"} {
		both(t, f, in.Exit.Node.ID, state)
	}
	p := f.h.Pairs()[0]
	if p.State != "succeeded" || p.Kind != "link-update" {
		t.Fatal(p)
	}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), a.Reverse.Token) || strings.Contains(string(raw), a.Reverse.Key) {
		t.Fatal("the view shows a secret")
	}
}

func TestLinkFailureIsUndoneOnTheOtherServerAndKeepsItsReason(t *testing.T) {
	f, in := linkFixture(t, "1.8.1")
	in.Action, in.Kind, in.Transport, in.Protocol, in.LocalIP = "delete", "", "", "", ""
	in.ControlPort, in.PublicPort, in.LocalPort = 0, 0, 0
	if _, e := f.h.ChangeLink(in); e != nil {
		t.Fatal(e)
	}
	both(t, f, in.Exit.Node.ID, "prepared")
	w := workFor(t, f.h, "local", nil)
	workFor(t, f.h, "local", ackTask(w, "applied"))
	far := workFor(t, f.h, in.Exit.Node.ID, nil)
	workFor(t, f.h, in.Exit.Node.ID, &control.NodeResult{ID: far.Task.ID, Stage: "apply", State: "failed", Code: "previous_kept"})
	both(t, f, in.Exit.Node.ID, "rolled_back")
	p := f.h.Pairs()[0]
	if p.State != "rolled_back" || p.Reason != "previous_kept" || p.ReasonNode != in.Exit.Node.ID {
		t.Fatal(p)
	}
}

func TestLinkRequestsAreCheckedFirst(t *testing.T) {
	f, good := linkFixture(t, "1.8.1")
	cases := map[string]func(*LinkRequest){
		"another tunnel":     func(r *LinkRequest) { r.Exit.Service = "gtm-backhaul-destination-other" },
		"same role":          func(r *LinkRequest) { r.Exit.Service = r.Entrance.Service },
		"GRE to reverse":     func(r *LinkRequest) { r.Entrance.Service, r.Exit.Service = "gre-tun-7", "gre-tun-7" },
		"reverse to GRE":     func(r *LinkRequest) { r.Kind = "gre" },
		"action":             func(r *LinkRequest) { r.Action = "restart" },
		"both missing":       func(r *LinkRequest) { r.Entrance.Missing, r.Exit.Missing = true, true },
		"power, one missing": func(r *LinkRequest) { r.Action, r.Exit.Missing = "off", true },
		"rename, one missing": func(r *LinkRequest) {
			r.Kind, r.Exit.Missing = "", true
		},
		"same port":   func(r *LinkRequest) { r.PublicPort = r.ControlPort },
		"not a name":  func(r *LinkRequest) { r.Name = " " },
		"same server": func(r *LinkRequest) { r.Exit.Node = r.Entrance.Node },
	}
	for name, spoil := range cases {
		in := good
		spoil(&in)
		if _, e := f.h.ChangeLink(in); e == nil {
			t.Fatal(name, "was accepted")
		}
	}
	if len(f.h.Pairs()) != 0 {
		t.Fatal("a refused request left a job")
	}
	// A missing end is created while the other one changes.
	good.Exit.Missing = true
	if _, e := f.h.ChangeLink(good); e != nil {
		t.Fatal(e)
	}
	workFor(t, f.h, "local", nil)
	if w := workFor(t, f.h, good.Exit.Node.ID, nil); w.Task.Spec.Kind != "rathole" || w.Task.Spec.Link != (control.LinkChange{}) {
		t.Fatal(w.Task.Spec)
	}
	old, in := linkFixture(t, "1.8.0")
	if _, e := old.h.ChangeLink(in); e == nil || !strings.Contains(e.Error(), "1.8.1") {
		t.Fatal("an older Agent was asked", e)
	}
}

func TestRenameKeepsTheIdentity(t *testing.T) {
	f, in := linkFixture(t, "1.8.1")
	n := f.h.Views().Nodes[0]
	if e := f.h.Rename(n.ID, n.Revision, "  آلمان ۱ "); e != nil {
		t.Fatal(e)
	}
	if v := f.h.Views().Nodes[0]; v.Name != "آلمان ۱" || v.Revision != n.Revision {
		t.Fatal(v)
	}
	if f.h.Rename(n.ID, in.ID, "other") == nil || f.h.Rename(n.ID, n.Revision, "\n") == nil {
		t.Fatal("a stale or invalid rename was accepted")
	}
	f.enroll(t, "second")
	if f.h.Rename(n.ID, n.Revision, "Second") == nil {
		t.Fatal("two servers share a name")
	}
}

func TestDisplayNamesFitTheEngine(t *testing.T) {
	for in, want := range map[string]string{"fra-exit": "fra-exit", "آلمان DE 1": "DE 1", "سرور": "", "تهران 2": "", "42": "42", "-x- ": "x", strings.Repeat("a", 50): strings.Repeat("a", 40), "a/b": "a b"} {
		if got := displayName(in); got != want {
			t.Fatalf("%q: %q", in, got)
		}
	}
}
