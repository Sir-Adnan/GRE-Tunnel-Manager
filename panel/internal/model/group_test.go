package model

import (
	"strings"
	"testing"
)

func TestGroupPolicies(t *testing.T) {
	const base = "F000019\tService\tnftables\tboth\t0.0.0.0\t4902\trandom\t1\tmasquerade\tany\t192.0.2.1:80@1,192.0.2.2:443@3\t7\t"
	for _, policy := range []string{"-", "states=da", "states=aa;roles=pb;ttl=1800;cap=8192"} {
		row := base + policy + "\tDE@0:1800000000:1800003600"
		cs, _, e := ParseState(row)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := cs[0].Rows(cs[0].ID)
		if e != nil || rows[0] != row {
			t.Fatal(e, rows)
		}
	}
	for _, suffix := range []string{"-\tbad name", "states=ad\tDE@0:1800000000:1800003600", "-\tDE@2:1800000000:1800003600", "-\tDE@0:1800000000:1800000001", "-\tDE@0:1800000000:1799999999", "bogus\tDE", "-\tDE@0:1800000000:1800003600;echo"} {
		if _, _, e := ParseState(base + suffix); e == nil {
			t.Fatal(suffix)
		}
	}
	if _, _, e := ParseState(strings.Replace(base, "192.0.2.1", "dns.example", 1) + "-\tDE"); e == nil {
		t.Fatal("DNS")
	}
}
