package control

import (
	"context"
	"testing"
)

func TestPressureLimitsAndReports(t *testing.T) {
	raw := "tcp\t2001:db8::2\t443\t2001:db8::1\t57000\nudp\t2001:db8::2\t443\t2001:db8::1\t5\ngroups\t2\n"
	r := &scriptRunner{answers: map[string]string{"snat-pressure": raw}}
	m := &Manager{Runner: r}
	ctx := context.Background()
	if _, e := m.portPressure(ctx, "F000001;ls"); e == nil || len(r.calls) != 0 {
		t.Fatal(r.calls)
	}
	v, e := m.portPressure(ctx, "F000001")
	if e != nil || v.Status != "ok" || len(v.Peaks) != 2 || v.Peaks[0].Used != 57000 || v.Peaks[0].Endpoint != "[2001:db8::2]:443" || v.Reference != 64512 {
		t.Fatal(v, e)
	}
	if busy, _ := m.portPressure(ctx, "F000002"); busy.Status != "busy" || len(r.calls) != 1 {
		t.Fatal(busy, r.calls)
	}
	for _, bad := range []string{"", "groups 1", "tcp notanip 443 192.0.2.1 2\ngroups 1", "tcp 192.0.2.2 70000 192.0.2.1 0\ngroups 1", raw + "truncated"} {
		if got := parsePorts(portReport{}, bad); got.Status != "unavailable" || len(got.Peaks) > 0 {
			t.Fatal(got)
		}
	}
	if parsePorts(portReport{}, "groups 0").Status != "ok" || parsePorts(portReport{}, "missing").Status != "missing" {
		t.Fatal("missing CLI and empty table must differ")
	}
}

func TestConntrackEventTotals(t *testing.T) {
	v := parseEvents("cpu=0 drop=11 early_drop=2 insert_failed=3 found=20\ncpu=1 early_drop=0 insert_failed=4 drop=10\n")
	if !v.Available || v.Drops != 21 || v.Early != 2 || v.Failed != 7 {
		t.Fatal(v)
	}
	for _, bad := range []string{"missing", "cpu=0 drop=1", "cpu=0 drop=1 early_drop=3 insert_failed=?", ""} {
		if parseEvents(bad).Available {
			t.Error(bad)
		}
	}
}
