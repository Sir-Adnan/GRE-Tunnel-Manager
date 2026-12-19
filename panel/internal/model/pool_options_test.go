package model

import (
	"strings"
	"testing"
)

func TestHashOptions(t *testing.T) {
	row := "F000123\tDE\tnftables\tboth\t0.0.0.0\t4902\tstable\t1\tmasquerade\tany\t192.0.2.1:443@1,192.0.2.2:443@1\t6\tstates=da;roles=pp;ttl=0"
	for _, suffix := range []string{";seed=4294967295", ";swap=2048", ";seed=12;swap=15;return=0:1800000300"} {
		cs, _, e := ParseState(row + suffix)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := cs[0].EditRows(cs[0].ID)
		if e != nil || rows[0] != row+suffix {
			t.Fatal(rows, e)
		}
	}
	for _, suffix := range []string{";seed=0", ";seed=4294967296", ";seed=-1", ";seed=1;seed=2", ";swap=2049", ";return=1:1800000300", ";return=3:1800000300"} {
		if _, _, e := ParseState(row + suffix); e == nil {
			t.Fatal(suffix)
		}
	}
	if _, _, e := ParseState(strings.Replace(row, "stable", "random", 1) + ";seed=2"); e == nil {
		t.Fatal("random seed")
	}
}
