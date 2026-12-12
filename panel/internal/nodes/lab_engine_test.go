package nodes

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLabThroughRealRathole measures through a real rathole tunnel on
// loopback (TCP and UDP services on one public port). It runs only where
// GTM_LAB_ENGINES=1 and rathole is installed, as in the dev container.
func TestLabThroughRealRathole(t *testing.T) {
	binary, e := exec.LookPath("rathole")
	if os.Getenv("GTM_LAB_ENGINES") != "1" || e != nil {
		t.Skip("set GTM_LAB_ENGINES=1 with rathole installed")
	}
	labSeconds = 2
	defer func() { labSeconds = 5 }()
	control, public, sink := labPort(), labPort(), labPort()
	for control == public || public == sink || control == sink {
		public, sink = labPort(), labPort()
	}
	dir := t.TempDir()
	server := fmt.Sprintf(`[server]
bind_addr = "127.0.0.1:%d"
[server.transport]
type = "tcp"
[server.services.t]
token = "lab-token"
type = "tcp"
bind_addr = "127.0.0.1:%d"
[server.services.u]
token = "lab-token"
type = "udp"
bind_addr = "127.0.0.1:%d"
`, control, public, public)
	client := fmt.Sprintf(`[client]
remote_addr = "127.0.0.1:%d"
[client.transport]
type = "tcp"
[client.services.t]
token = "lab-token"
type = "tcp"
local_addr = "127.0.0.1:%d"
[client.services.u]
token = "lab-token"
type = "udp"
local_addr = "127.0.0.1:%d"
`, control, sink, sink)
	for name, text := range map[string]string{"server.toml": server, "client.toml": client} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	running := []*exec.Cmd{}
	// Stop rathole before waiting for it.
	defer func() {
		cancel()
		for _, cmd := range running {
			_ = cmd.Wait()
		}
	}()
	for _, name := range []string{"server.toml", "client.toml"} {
		cmd := exec.CommandContext(ctx, binary, filepath.Join(dir, name))
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		running = append(running, cmd)
	}
	r := &labResponder{}
	offer := LabOffer{ID: strings.Repeat("a", 32), Address: "127.0.0.1", Port: sink, Token: strings.Repeat("b", 64), UDP: true}
	r.start(ctx, offer)
	time.Sleep(2 * time.Second) // rathole connects and binds its services
	m, e := measureLab(ctx, labTarget{Address: "127.0.0.1", Port: public, Token: offer.Token, UDP: true})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("setup %.1f ms, rtt %.2f ms, up %.0f, down %.0f Mbit/s, loss %.0f%%", *m.SetupMS, *m.RTTMS, *m.UploadMbps, *m.DownloadMbps, *m.LossPercent)
	if *m.UploadMbps < 10 || *m.DownloadMbps < 10 || m.UploadStalled || m.DownloadStall || *m.LossPercent > 10 {
		t.Fatalf("%+v", m)
	}
}
