package model

import (
	"strings"
	"testing"
)

func TestNFTPolicyRoundTrip(t *testing.T) {
	const row = "F000123\tDE\tnftables\tboth\t0.0.0.0\t4902\trandom\t1\tmasquerade\tany\t192.0.2.1:443@2,192.0.2.2:443@3,192.0.2.3:80@1\t6\tstates=ada;roles=ppb;ttl=1800"
	cs, _, err := ParseState(row)
	if err != nil {
		t.Fatal(err)
	}
	c := cs[0]
	if c.StickySeconds != 1800 || !c.Targets[2].Backup || c.Targets[1].Maintenance != "drain" {
		t.Fatal(c)
	}
	check := func(suffix string) {
		t.Helper()
		rows, err := c.EditRows(c.ID)
		if err != nil || len(rows) != 1 || !strings.HasSuffix(rows[0], suffix) {
			t.Fatal(rows, err)
		}
	}
	check(row)
	for _, cap := range []string{"8192", "32768", "65536", "262144"} {
		custom := row + ";cap=" + cap
		data, _, err := ParseState(custom)
		if err != nil {
			t.Fatal(err)
		}
		c = data[0]
		check(custom)
	}
	for _, invalid := range []string{"0", "-1", "131072", "262145", "8192;cap=8192"} {
		if _, _, err := ParseState(row + ";cap=" + invalid); err == nil {
			t.Fatal(invalid)
		}
	}
	c.StickyCapacity = 0
	c.Targets[2], c.Targets[0] = c.Targets[0], c.Targets[2]
	c.StickySeconds = 0
	c.Strategy = "stable"
	check("\t6\tstates=ada;roles=bpp;ttl=0")
	c.Targets[0].Backup = false
	check("\t5\tstates=ada")
	c.Targets[1].Maintenance = ""
	check("\t1")
	for _, pair := range [][2]string{{"random", "source"}, {"nftables", "iptables"}, {"ppb", "bbb"}, {"ppb", "pxp"}, {"ppb", "pp"}, {"ada", "ddd"}, {"1800", "4"}, {"1800", "604801"}, {"1800", "0100"}, {"1800", "10;ttl=5"}, {"192.0.2.1", "test.example"}, {"ppb;ttl=1800", "ppp;ttl=0"}} {
		if _, _, err = ParseState(strings.Replace(row, pair[0], pair[1], 1)); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	c.Strategy = "roundrobin"
	c.Bind = "::"
	c.StickySeconds = 604800
	for i, ip := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
		c.Targets[i].IP = ip
	}
	if _, err = c.Rows(c.ID); err == nil {
		t.Fatal("mixed IPv6 ports")
	}
	c.PortMode = "same"
	check("\t6\tstates=aaa;roles=ppp;ttl=604800")
	c.Ports = "4902-4904"
	if _, err = c.Rows(c.ID); err == nil {
		t.Fatal("unsupported port range")
	}
}
