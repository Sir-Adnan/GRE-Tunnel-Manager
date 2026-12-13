package health

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestDialedCountsResentOpeningPackets(t *testing.T) {
	if r := dialed(21, 0, 20.4); r.RTT != 21 || r.Sent != 1 || r.Lost != 0 {
		t.Fatalf("clean handshake: %+v", r)
	}
	// One packet sent again after a second is loss, not a ping of 1042 ms.
	if r := dialed(1042, 1, 20.4); r.RTT != 20.4 || r.Sent != 2 || r.Lost != 1 || !r.OK {
		t.Fatalf("one resent: %+v", r)
	}
	if r := dialed(1042, 1, 0); math.Abs(r.RTT-42) > 0.01 {
		t.Fatalf("without the kernel's figure: %+v", r)
	}
}

func TestResentPacketsAreLossAndNotJitter(t *testing.T) {
	m := New()
	s := Defaults()
	s.Enabled = true
	now := time.Unix(1_700_000_000, 0).UTC()
	if e := m.Configure(now, s, 0); e != nil {
		t.Fatal(e)
	}
	target := Target{Key: "a", Owner: "F000001", Kind: KindTCP, Address: "192.0.2.1", Port: 443}
	for i := range 100 {
		r := dialed(20+float64(i%2), 0, 0)
		if i%10 == 0 {
			r = dialed(1021, 1, 21)
		}
		now = now.Add(30 * time.Second)
		m.Record(now, []Target{target}, map[string]Result{"a": r}, nil)
	}
	o := m.View(now, time.UTC).Owners[0]
	if o.Status != StatusUp || o.Quality == nil || *o.Quality.Jitter > 2 {
		t.Fatalf("owner %s %+v", o.Status, o.Quality)
	}
	// 10 of 110 packets.
	if o.Quality.Loss != 9.1 || *o.Targets[0].Loss24h < 9 {
		t.Fatalf("loss %v, 24 h %v", o.Quality.Loss, *o.Targets[0].Loss24h)
	}
	h, e := m.Latency("F000001", "1h", now, time.UTC)
	if e != nil || math.Abs(*h.Summary.Loss-9.1) > 0.05 || *h.Summary.Max > 22 {
		t.Fatalf("history loss %v max %v %v", *h.Summary.Loss, *h.Summary.Max, e)
	}
}

var lineNow = time.Unix(1_700_000_000, 0).UTC()

// lossyOwner had 100 checks; loss of them needed a second packet.
func lossyOwner(id, address string, loss int) OwnerView {
	t := TargetView{TargetState: TargetState{Target: Target{Kind: KindTCP, Address: address}, Status: StatusUp}}
	for i := range 100 {
		p := Point{T: lineNow.Unix() - int64(i), R: 20}
		if i < loss {
			p.S, p.L = 2, 50
		}
		t.Recent = append(t.Recent, p)
	}
	return OwnerView{Owner: id, Targets: []TargetView{t}}
}

func lineOf(now time.Time, sent, lost int, answers bool) *lineWatch {
	w := &lineWatch{}
	rate := 7e8
	for i := range 10 {
		s := LineSample{Time: now.Add(time.Duration(i-10) * time.Minute), Gateway: "192.0.2.254", Sent: sent, Lost: lost, Received: &rate, Transmitted: &rate, Queues: 1, CPUs: 4}
		if answers {
			ping := 5.0
			s.RTT = &ping
		}
		w.add(s)
	}
	return w
}

func TestLineJudgesWhereThePacketsGo(t *testing.T) {
	now := lineNow
	// One connection to a pool in two places, of which one place is weak.
	pool := lossyOwner("F000005", "192.0.2.1", 11)
	pool.Targets = append(pool.Targets, lossyOwner("", "198.51.100.1", 0).Targets...)
	// Two destinations that were away for a while and are back.
	back := func(id, address string) OwnerView {
		o := lossyOwner(id, address, 0)
		for i := range 30 {
			o.Targets[0].Recent[i+20].R = -1
		}
		return o
	}
	bad := []OwnerView{lossyOwner("F000001", "192.0.2.1", 9), lossyOwner("F000002", "198.51.100.1", 11)}
	one := []OwnerView{lossyOwner("F000001", "192.0.2.1", 9), lossyOwner("F000002", "198.51.100.1", 0)}
	for _, c := range []struct {
		name    string
		watch   *lineWatch
		owners  []OwnerView
		trouble string
	}{
		{"gateway loses too", lineOf(now, 10, 1, true), bad, LineGateway},
		{"one path, gateway loses too", lineOf(now, 10, 1, true), bad[:1], LineGateway},
		{"gateway is fine", lineOf(now, 10, 0, true), bad, LineNetwork},
		{"gateway takes no pings", lineOf(now, 10, 10, false), bad, LineNetwork},
		{"only one far server", lineOf(now, 10, 0, true), one, ""},
		{"one place only", lineOf(now, 10, 0, true), []OwnerView{bad[0], lossyOwner("F000003", "192.0.2.9", 9)}, ""},
		{"two connections to one server", lineOf(now, 10, 0, true), []OwnerView{bad[0], lossyOwner("F000004", "192.0.2.1", 8)}, ""},
		{"half of a pool", lineOf(now, 10, 0, true), []OwnerView{pool}, ""},
		{"two outages that ended", lineOf(now, 10, 0, true), []OwnerView{back("F000006", "192.0.2.1"), back("F000007", "198.51.100.1")}, ""},
		{"through tunnels only", lineOf(now, 10, 0, true), []OwnerView{lossyOwner("F000001", "10.0.1.2", 9), lossyOwner("F000002", "10.9.1.2", 9)}, ""},
		// A gateway may answer pings rarely on purpose; the paths are fine.
		{"paths are fine", lineOf(now, 10, 5, true), []OwnerView{lossyOwner("F000001", "192.0.2.1", 0)}, ""},
	} {
		v := c.watch.view(now, c.owners)
		if v.Trouble != c.trouble || (v.Trouble == "") != (v.Affected == nil) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	v := lineOf(now, 10, 1, true).view(now, bad)
	if *v.Loss != 10 || *v.PathLoss < 8 || *v.PathLoss > 10 || *v.Peak != 7e8 || v.Queues != 1 || len(v.Affected) != 2 {
		t.Fatalf("view %+v", v)
	}
	if v = lineOf(now, 10, 10, false).view(now, bad); v.Loss != nil || v.Ping != nil {
		t.Fatalf("a silent gateway is not loss: %+v", v)
	}
	// A relay's own check cannot show loss, so it must not hide the others.
	relay := lossyOwner("F000009", "203.0.113.9", 0)
	relay.Targets[0].Via = "haproxy"
	if v = lineOf(now, 10, 0, true).view(now, append([]OwnerView{relay}, bad...)); v.Trouble != LineNetwork {
		t.Fatalf("with a relay's check: %+v", v)
	}
	uneven := 60.0
	relay.Quality = &Quality{Ping: 40, Jitter: &uneven, Checks: 100}
	if v = lineOf(now, 10, 0, true).view(now, append([]OwnerView{relay}, bad...)); len(v.Affected) != 3 {
		t.Fatalf("the relay's uneven ping belongs to it: %+v", v)
	}
	// An hour later nothing is known any more.
	if v = lineOf(now, 10, 1, true).view(now.Add(2*time.Hour), bad); v != nil {
		t.Fatalf("stale line: %+v", v)
	}
}

type oneAnswer struct{ result Result }

func (p oneAnswer) Probe(context.Context, Target) Result { return p.result }

func TestLineSamplerReadsRouteAndCard(t *testing.T) {
	files := map[string]string{
		"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
			"wg0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" +
			"eth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
			"eth0\t00000000\tFE0200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
		"/proc/stat": "cpu  1 2\ncpu0 1\ncpu1 1\nintr 5\n",
		"/sys/class/net/eth0/statistics/rx_bytes": "1000\n",
		"/sys/class/net/eth0/statistics/tx_bytes": "2000\n",
	}
	l := &LineSampler{prober: oneAnswer{Result{OK: true, RTT: 4, Sent: 10, Lost: 2}},
		read: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("missing")
		},
		list: func(string) ([]string, error) { return []string{"rx-0"}, nil }}
	s, ok := l.Sample(context.Background(), time.Now())
	if !ok || s.Gateway != "192.0.2.254" || s.Sent != 10 || s.Lost != 2 || *s.RTT != 4 || s.Queues != 1 || s.CPUs != 2 {
		t.Fatalf("sample %+v %v", s, ok)
	}
	files["/proc/net/route"] = "Iface\n"
	if _, ok = l.Sample(context.Background(), time.Now()); ok {
		t.Fatal("no default route is no line")
	}
}
