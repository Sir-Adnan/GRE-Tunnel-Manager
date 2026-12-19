package model

import (
	"slices"
	"strings"
	"testing"
)

func TestSourcePool(t *testing.T) {
	const pool = "pool:203.0.113.1,203.0.113.9"
	const row = "F000126\tDE\tnftables\tboth\t0.0.0.0\t4902\trandom\t1\t" + pool + "\tany\t192.0.2.1:443@2,192.0.2.2:443@3\t6\tstates=aa;roles=pb;ttl=1800"
	cs, _, err := ParseState(row)
	if err != nil {
		t.Fatal(err)
	}
	c := cs[0]
	if c.SNAT != "masquerade" || len(c.SNATPool) != 2 {
		t.Fatal(c)
	}
	if rows, e := c.Rows(c.ID); e != nil || !slices.Equal(rows, []string{row}) {
		t.Fatal(e, rows)
	}
	for _, bad := range []string{"pool:", "pool:1.2.3.4", pool + ",", pool + ",203.0.113.9", pool + ",127.0.0.1", pool + ",224.0.0.1", pool + ",::1", pool + ";id"} {
		if _, _, e := ParseState(strings.Replace(row, pool, bad, 1)); e == nil {
			t.Fatal(bad)
		}
	}
	for _, bad := range []Connection{{SNAT: "preserve", Engine: "nftables"}, {SNAT: "masquerade", Engine: "iptables"}, {SNAT: "masquerade", Engine: "nftables", Bind: "::"}} {
		bad.SNATPool = c.SNATPool
		if _, e := bad.sourcePolicy(); e == nil {
			t.Fatal(bad)
		}
	}
}
