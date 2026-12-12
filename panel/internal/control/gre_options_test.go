package control

import (
	"context"
	"strings"
	"testing"
)

// optionedUnit is what src/gre_options.sh writes for GRE 7 (Iran side) with
// the return route on and GRE over UDP on port 5507.
const optionedUnit = "# GTM managed GRE v1\n[Unit]\nDescription=GRE Tunnel gre-out-7\nWants=network-online.target\nAfter=network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
	"ExecStartPre=-/sbin/modprobe fou\nExecStartPre=-/sbin/ip fou del port 5507\nExecStartPre=-/sbin/ip rule del pref 5207\nExecStartPre=-/sbin/ip -6 rule del pref 5207\n" +
	"ExecStart=/sbin/ip fou add port 5507 ipproto 47\n" +
	"ExecStart=/sbin/ip tunnel add gre-out-7 mode gre remote 203.0.113.20 local 192.0.2.10 ttl 255 key 7\n" +
	"ExecStart=/sbin/ip link set dev gre-out-7 type gre encap fou encap-sport auto encap-dport 5507\n" +
	"ExecStart=/sbin/ip link set dev gre-out-7 mtu 1400\nExecStart=/sbin/ip link set dev gre-out-7 up\n" +
	"ExecStart=/sbin/ip addr add 10.0.7.2/30 dev gre-out-7\nExecStart=/sbin/ip -6 addr add fd00:7::2/64 dev gre-out-7\n" +
	"ExecStart=/sbin/ip rule add from 10.0.7.2 lookup 5207 pref 5207\nExecStart=/sbin/ip route replace default dev gre-out-7 table 5207\n" +
	"ExecStart=/sbin/ip -6 rule add from fd00:7::2 lookup 5207 pref 5207\nExecStart=/sbin/ip -6 route replace default dev gre-out-7 table 5207\n" +
	"ExecStop=/sbin/ip link del dev gre-out-7\nExecStopPost=-/sbin/ip link del dev gre-out-7\n" +
	"ExecStopPost=-/sbin/ip fou del port 5507\nExecStopPost=-/sbin/ip rule del pref 5207\nExecStopPost=-/sbin/ip -6 rule del pref 5207\n" +
	"[Install]\nWantedBy=multi-user.target\n"

func TestGREOptionsAreReadAndRecovered(t *testing.T) {
	if r, fou := greOptions(7, optionedUnit); !r || fou != 5507 {
		t.Fatal(r, fou)
	}
	// Another tunnel's table is not this tunnel's return route.
	if r, _ := greOptions(8, optionedUnit); r {
		t.Fatal("return route of GRE 7 read as GRE 8")
	}
	g, e := recoveryGRE("gre-tun-7", optionedUnit)
	if e != nil || !g.ReturnRoute || g.FOUPort != 5507 || g.MTU != 1400 || g.Remote != "203.0.113.20" {
		t.Fatal(g, e)
	}
	// Option-shaped lines for another table, or a custom command, still stop recovery.
	for _, bad := range []string{
		strings.Replace(optionedUnit, "lookup 5207 pref 5207\nExecStart=/sbin/ip route", "lookup 5299 pref 5299\nExecStart=/sbin/ip route", 1),
		strings.Replace(optionedUnit, "ExecStart=/sbin/ip route replace default dev gre-out-7 table 5207", "ExecStart=/sbin/ip route replace default dev eth0 table 5207", 1),
		strings.Replace(optionedUnit, "ExecStartPre=-/sbin/ip fou del port 5507", "ExecStartPre=-/bin/sh -c id", 1),
	} {
		if _, e := recoveryGRE("gre-tun-7", bad); e == nil {
			t.Fatal("custom line recovered")
		}
	}
	// The recovery script carries the options as an O row right after the tunnel.
	doc := recoveryDocument{Version: 1, Resources: []BackupResource{{Name: "Exit", GRE: &g}}}
	script, e := recoveryPayload(doc, "rev")
	if e != nil || !strings.Contains(script, "G\t7\tiran\t203.0.113.20\t192.0.2.10\t1400\nO\t7\t1\t5507\nN\tgre-tun-7\tExit\n") {
		t.Fatalf("%v\n%s", e, script)
	}
}

func TestGREOptionsRequestIsChecked(t *testing.T) {
	r := &greRunner{}
	m := &Manager{Runner: r}
	ctx := context.Background()
	if _, e := m.Execute(ctx, Request{Action: "gre-options", GREOptions: GREOptions{ID: 7, ReturnRoute: true, FOUPort: 5507}}); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Execute(ctx, Request{Action: "gre-options", GREOptions: GREOptions{ID: 7}}); e != nil {
		t.Fatal(e)
	}
	if strings.Join(r.calls, ",") != "gre-options 7 1 5507|,gre-options 7 0 0|" {
		t.Fatal(r.calls)
	}
	for _, bad := range []GREOptions{{ID: 0}, {ID: 251}, {ID: 7, FOUPort: 80}, {ID: 7, FOUPort: 70000}} {
		if _, e := m.Execute(ctx, Request{Action: "gre-options", GREOptions: bad}); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}
