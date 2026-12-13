package nodes

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// The exit listens behind the tunnel; the entrance must enter it at the
// public port. Both ends using the exit's port made every reverse trial fail.
func TestTrialPathEntersReverseTunnelsAtThePublicPort(t *testing.T) {
	here, exit := NodeChoice{ID: "local", Address: "192.0.2.1"}, NodeChoice{ID: "n", Address: "198.51.100.2"}
	token := strings.Repeat("c", 64)
	for _, kind := range []string{"backhaul", "gost", "rathole", "frp"} {
		in := PairRequest{Kind: kind, Entrance: here, Destination: exit, ControlPort: 7000, PublicPort: 31000, LocalIP: "127.0.0.1", LocalPort: 32000, Protocol: "tcp"}
		a, b, e := reverseEnds(in, "lab-x", time.Now())
		if e != nil {
			t.Fatal(kind, e)
		}
		ends := [2]control.NodeSpec{{Kind: kind, Reverse: a}, {Kind: kind, Reverse: b}}
		target, offer := trialPath(LabResult{Kind: kind, Protocol: "both"}, here, exit, ends, 32000, token)
		if target.Address != "192.0.2.1" || target.Port != 31000 || target.Wait == 0 || !target.UDP || target.LocalService != "gtm-"+kind+"-entrance-lab-x" {
			t.Fatalf("%s: %+v", kind, target)
		}
		if offer.Address != "127.0.0.1" || offer.Port != 32000 || offer.Service != "gtm-"+kind+"-destination-lab-x" || offer.validate() != nil || target.order().validate() != nil {
			t.Fatalf("%s: %+v", kind, offer)
		}
	}
	gre := [2]control.NodeSpec{{Kind: "gre", GRE: control.GRE{ID: 9}}, {Kind: "gre", GRE: control.GRE{ID: 9}}}
	target, offer := trialPath(LabResult{Kind: "gre"}, here, exit, gre, 32000, token)
	if target.Address != "10.0.9.1" || offer.Address != "10.0.9.1" || target.Port != 32000 || target.LocalService != "" {
		t.Fatalf("%+v %+v", target, offer)
	}
	target, offer = trialPath(LabResult{Kind: "direct"}, here, exit, [2]control.NodeSpec{}, 32000, token)
	if target.Address != "198.51.100.2" || target.Port != 32000 || target.Wait != 0 || offer.Address != "0.0.0.0" {
		t.Fatalf("%+v %+v", target, offer)
	}
}

// A path that answers only after a while, like a tunnel whose far end is
// still dialing, is measured; without a wait it counts as unreachable.
func TestLabWaitsForANewTunnel(t *testing.T) {
	labSeconds = 1
	defer func() { labSeconds = 5 }()
	offer := LabOffer{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: labPort(), Token: strings.Repeat("b", 64)}
	target := labTarget{Address: "127.0.0.1", Port: offer.Port, Token: offer.Token}
	if _, e := measureLab(context.Background(), target); e == nil || e.Error() != "unreachable" {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(1500*time.Millisecond, func() { (&labResponder{}).start(ctx, offer) })
	target.Wait = 10 * time.Second
	if m, e := measureLab(ctx, target); e != nil || m.UploadMbps == nil {
		t.Fatal(m, e)
	}
}

// Most engines end both directions when one side closes. The upload must
// finish, and be answered, without a half-close.
func TestLabUploadEndsWithoutHalfClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	labSeconds = 1
	defer func() { labSeconds = 5 }()
	offer := LabOffer{Token: strings.Repeat("b", 64)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go labServe(ctx, b, offer)
	if _, e := io.WriteString(a, offer.Token+"\nU\n"); e != nil {
		t.Fatal(e)
	}
	if e := labSendFrames(a, 300*time.Millisecond); e != nil {
		t.Fatal(e)
	}
	_ = a.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 64)
	n, e := a.Read(buffer)
	if e != nil || !strings.HasPrefix(string(buffer[:n]), "U ") {
		t.Fatal(e, string(buffer[:n]))
	}
}

func TestLabMeasurementIsChecked(t *testing.T) {
	good := LabMeasurement{ID: strings.Repeat("a", 32), Code: "no_response", Metrics: LabMetrics{RTTMS: round(70, 1)}}
	if good.validate() != nil || (*LabMeasurement)(nil).validate() != nil {
		t.Fatal("a valid measurement was refused")
	}
	for _, bad := range []LabMeasurement{
		{ID: "x"},
		{ID: good.ID, Code: "<script>"},
		{ID: good.ID, Metrics: LabMetrics{RTTMS: round(-1, 1)}},
		{ID: good.ID, Metrics: LabMetrics{UploadSeries: make([]float64, 65)}},
	} {
		if bad.validate() == nil {
			t.Fatalf("%+v", bad)
		}
	}
	order := LabMeasure{ID: good.ID, Address: "192.0.2.1", Port: 30000, Token: strings.Repeat("b", 64), Wait: 20}
	if order.validate() != nil {
		t.Fatal("a valid order was refused")
	}
	for _, change := range []func(*LabMeasure){
		func(o *LabMeasure) { o.Address = "example.org" },
		func(o *LabMeasure) { o.Port = 22 },
		func(o *LabMeasure) { o.Wait = 600 },
		func(o *LabMeasure) { o.Service = "sshd" },
		func(o *LabMeasure) { o.Token = "short" },
	} {
		bad := order
		change(&bad)
		if bad.validate() == nil {
			t.Fatalf("%+v", bad)
		}
	}
}

// With the panel abroad, a joined server is the entrance: its Agent measures
// while the panel's own server answers as the exit.
func TestLabMeasuresOnAJoinedEntrance(t *testing.T) {
	labSeconds = 1
	defer func() { labSeconds = 5 }()
	f, in := reversePairFixture(t, LabVersion, "rathole", "noise", "tcp")
	node := in.Destination
	entrance := NodeChoice{ID: node.ID, Revision: node.Revision, Address: "127.0.0.1"}
	req := LabRequest{ID: strings.Repeat("d", 32), Entrance: entrance, Destinations: []NodeChoice{{ID: "local", Address: "127.0.0.1"}}, Candidates: []string{"direct"}, ControlPort: 443}
	v, e := f.h.StartLab(req)
	if e != nil || v.Entrance != node.ID {
		t.Fatal(v, e)
	}
	// The Agent's side of /v1/work.
	agent := &labAgent{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ordered := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		measured := agent.meter.get()
		out := workReply{}
		f.h.mu.Lock()
		f.h.labAckLocked(node.ID, workRequest{Measured: measured}, &out)
		f.h.mu.Unlock()
		agent.meter.sent(measured)
		if out.Measure != nil {
			if ordered || out.Measure.validate() != nil {
				t.Fatalf("%+v", out.Measure)
			}
			ordered = true
			agent.meter.start(ctx, *out.Measure)
		}
		if v, _ = f.h.LabView(req.ID); v.State != "running" {
			break
		}
	}
	r := v.Results[0]
	if !ordered || v.State != "done" || r.Verdict != "ok" || r.Metrics.UploadMbps == nil || *r.Metrics.UploadMbps <= 0 {
		t.Fatalf("%+v", v)
	}
	if agent.meter.get() != nil {
		t.Fatal("a delivered result is sent again")
	}
}
