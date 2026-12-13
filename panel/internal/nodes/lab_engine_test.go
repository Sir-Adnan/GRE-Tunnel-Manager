package nodes

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
)

// TestLabMeasuresEveryReverseEngine runs each reverse method of the lab with
// its real engine on loopback: the same paired settings, the configurations
// the Bash engine renders, the trial's own path and the real measurement. It
// runs only where GTM_LAB_ENGINES=1 and the engines are in PATH.
func TestLabMeasuresEveryReverseEngine(t *testing.T) {
	if os.Getenv("GTM_LAB_ENGINES") != "1" {
		t.Skip("set GTM_LAB_ENGINES=1 with the engines in PATH")
	}
	labSeconds = 2
	defer func() { labSeconds = 5 }()
	names := []string{}
	for name, c := range labCatalog {
		if control.PairedReverse(c.Kind) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			c := labCatalog[name]
			protocol := "tcp"
			if c.UDP {
				protocol = "both"
			}
			sink, public, dialed := labPort(), labPort(), labPort()
			here := NodeChoice{ID: "local", Address: hostAddress(t)}
			in := PairRequest{Kind: c.Kind, Entrance: here, Destination: here, ControlPort: dialed, PublicPort: public, LocalIP: "127.0.0.1", LocalPort: sink, Protocol: protocol, Transport: c.Transport}
			entrance, exit, e := reverseEnds(in, "lab-test", time.Now())
			if e != nil {
				t.Fatal(e)
			}
			ends := [2]control.NodeSpec{{Kind: c.Kind, Reverse: entrance}, {Kind: c.Kind, Reverse: exit}}
			target, offer := trialPath(LabResult{Kind: c.Kind, Protocol: protocol}, here, here, ends, sink, strings.Repeat("b", 64))
			offer.Service, target.LocalService = "", ""
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			logs := &bytes.Buffer{}
			running := []*exec.Cmd{}
			defer func() {
				cancel()
				for _, cmd := range running {
					_ = cmd.Wait()
				}
				if t.Failed() {
					t.Log(logs.String())
				}
			}()
			responder := &labResponder{}
			responder.start(ctx, offer)
			for i, r := range []control.Reverse{entrance, exit} {
				cmd := engineProcess(t, ctx, r)
				out := &bytes.Buffer{}
				cmd.Stdout, cmd.Stderr = out, out
				if e := cmd.Start(); e != nil {
					t.Fatal(e)
				}
				running = append(running, cmd)
				defer func() { logs.WriteString(r.Role + ": " + out.String() + "\n") }()
				if i == 0 {
					time.Sleep(300 * time.Millisecond)
				}
			}
			m, e := measureLab(ctx, target)
			if e != nil {
				t.Fatal(e, m)
			}
			t.Logf("first %.1f ms, rtt %.2f ms, up %.0f, down %.0f Mbit/s", *m.SetupMS, *m.RTTMS, *m.UploadMbps, *m.DownloadMbps)
			if *m.UploadMbps < 10 || *m.DownloadMbps < 10 || m.UploadStalled || m.DownloadStall {
				t.Fatalf("%+v", m)
			}
			if c.UDP && (m.LossPercent == nil || *m.LossPercent > 10) {
				t.Fatal("UDP was lost", m.LossPercent)
			}
		})
	}
}

// engineProcess renders one end with the Bash engine and returns its command.
func engineProcess(t *testing.T, ctx context.Context, r control.Reverse) *exec.Cmd {
	t.Helper()
	line, e := r.Input()
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	render := exec.CommandContext(ctx, "bash", "testdata/render-reverse.sh", "../../../gre.sh", dir)
	render.Stdin = strings.NewReader(line)
	var problems bytes.Buffer
	render.Stderr = &problems
	out, e := render.Output()
	if e != nil {
		t.Fatal(e, problems.String())
	}
	config := strings.TrimSpace(string(out))
	if filepath.Dir(config) != dir {
		t.Fatal(config)
	}
	binary, args := map[string]string{"frp": "frpc", "rathole": "rathole", "backhaul": "backhaul", "gost": "gost"}[r.Engine], []string{"-c", config}
	switch {
	case r.Engine == "frp" && r.Role == "entrance":
		binary = "frps"
	case r.Engine == "rathole":
		args = []string{config}
	case r.Engine == "gost":
		args = []string{"-C", config}
	}
	return exec.CommandContext(ctx, binary, args...)
}

// hostAddress is an address of this machine the engines can bind and dial;
// paired settings refuse loopback for the entrance.
func hostAddress(t *testing.T) string {
	t.Helper()
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	t.Skip("no IPv4 address besides loopback")
	return ""
}
