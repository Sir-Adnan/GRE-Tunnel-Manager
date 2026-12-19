package control

import (
	"context"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/health"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/notify"
	"sync"
	"testing"
	"time"
)

func TestBoundedSNATWatch(t *testing.T) {
	o := &Operations{Health: health.New(), Notify: notify.New()}
	r := &scriptRunner{answers: map[string]string{"snat-pressure": "tcp 192.0.2.2 443 192.0.2.1 51000\ngroups 1"}}
	m := &Manager{Runner: r}
	var wg sync.WaitGroup
	now := time.Now()
	inv := Inventory{Connections: []model.Connection{{ID: "F000001", Enabled: true, Engine: "nftables", SNAT: "masquerade"}}}
	s := health.Defaults()
	check := func(n uint64) {
		o.Health.Record(now, nil, nil, &health.HostSnapshot{ConntrackCount: &n})
		o.watchPorts(context.Background(), &wg, m, now, inv)
		wg.Wait()
	}
	s.Enabled = true
	s.SNATWatch = "bad"
	if s.Validate() == nil {
		t.Fatal("invalid owner")
	}
	s.SNATWatch = ""
	if err := o.Health.Configure(now, s, 0); err != nil {
		t.Fatal(err)
	}
	check(100000)
	s.SNATWatch = "F000001"
	if err := o.Health.Configure(now, s, 1); err != nil {
		t.Fatal(err)
	}
	check(40000)
	if len(r.calls) != 0 || o.ports.view(s).Status != "below" {
		t.Fatal(r.calls)
	}
	now = now.Add(time.Minute)
	check(100000)
	if len(r.calls) != 0 {
		t.Fatal("early scan")
	}
	now = now.Add(4 * time.Minute)
	check(100000)
	if len(r.calls) != 1 || !o.ports.view(s).High || len(o.Notify.View().Events) != 1 {
		t.Fatal(o.ports.view(s), r.calls)
	}
	for _, n := range []uint64{42000, 51000} {
		now = now.Add(5 * time.Minute)
		m.scan.next = time.Time{}
		r.answers["snat-pressure"] = "tcp 192.0.2.2 443 192.0.2.1 42000\ngroups 1"
		check(n)
		if !o.ports.view(s).High || len(o.Notify.View().Events) != 1 {
			t.Fatal(o.ports.view(s))
		}
	}
	now = now.Add(5 * time.Minute)
	check(100)
	if o.ports.view(s).High {
		t.Fatal("did not clear")
	}
	s.Ignore = []string{s.SNATWatch}
	if err := o.Health.Configure(now, s, 2); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute)
	check(100000)
	if o.ports.view(s).Status != "ignored" || len(r.calls) != 3 {
		t.Fatal(r.calls)
	}
}

func TestSignalTransitions(t *testing.T) {
	c := notify.New()
	rate, p := 1e9, 85.0
	s := health.Signals{High: true, Rate: &rate, Traffic: "surge", Repeated: map[string]health.Instability{"a": {Owner: "F000001", Count: 3}}}
	h := &health.HostSnapshot{ConntrackPercent: &p}
	signalEvents(c, time.Now(), health.Signals{}, s, h)
	signalEvents(c, time.Now(), s, s, h)
	if len(c.View().Events) != 3 {
		t.Fatal(c.View())
	}
}
