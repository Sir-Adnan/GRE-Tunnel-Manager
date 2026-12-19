package model

import (
	"strings"
	"testing"
)

func TestNFTMaintenanceRecord(t *testing.T) {
	const row = "F000123\tDE\tnftables\tboth\t0.0.0.0\t4902\tstable\t1\tmasquerade\tany\t192.0.2.1:443@2,192.0.2.2:443@3,192.0.2.3:443@1\t5\tstates=ado"
	records, _, err := ParseState(row)
	if err != nil {
		t.Fatal(err)
	}
	c := records[0]
	if c.Targets[1].Maintenance != "drain" || c.Targets[2].Maintenance != "off" {
		t.Fatal(c.Targets)
	}
	check := func(want string) {
		t.Helper()
		rows, err := c.Rows(c.ID)
		if err != nil || len(rows) != 1 || rows[0] != want {
			t.Fatalf("%q %v", rows, err)
		}
	}
	check(row)
	c.Targets[1], c.Targets[2] = c.Targets[2], c.Targets[1]
	check(strings.NewReplacer("ado", "aod", "192.0.2.2:443@3,192.0.2.3:443@1", "192.0.2.3:443@1,192.0.2.2:443@3").Replace(row))
	c.Targets[1].Maintenance, c.Targets[2].Maintenance = "", ""
	rows, err := c.Rows(c.ID)
	if err != nil || !strings.HasSuffix(rows[0], "\t1") {
		t.Fatal(rows, err)
	}
	for _, pair := range [][2]string{{"ado", "aaa"}, {"ado", "ddd"}, {"ado", "dox"}, {"ado", "ad"}, {"ado", "adod"}, {"stable", "stable64"}, {"nftables", "iptables"}, {"192.0.2.1", "test.example"}} {
		if _, _, err := ParseState(strings.Replace(row, pair[0], pair[1], 1)); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
}
