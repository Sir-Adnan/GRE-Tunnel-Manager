package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

const savedBackhaul = `[server]
bind_addr = "192.0.2.10:7000"
transport = "wssmux"
accept_udp = false
token = "0123456789abcdef0123456789abcdef"
keepalive_period = 75
nodelay = true
tls_cert = "/etc/gre-manager/gtm-backhaul-entrance-de.crt"
tls_key = "/etc/gre-manager/gtm-backhaul-entrance-de.key"
ports = ["192.0.2.10:443=127.0.0.1:8443"]
`

// engineRecorder answers the engine's calls; render echoes the saved file.
type engineRecorder struct {
	render string
	calls  [][]string
	input  string
}

func (r *engineRecorder) Run(_ context.Context, name string, args []string, input string) (string, error) {
	r.calls = append(r.calls, args)
	if len(args) > 2 && args[2] == "recovery-render" {
		return r.render, nil
	}
	r.input = input
	return "Updated.\n", nil
}

func reverseManager(t *testing.T, files map[string]string) (*Manager, *engineRecorder) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r := &engineRecorder{}
	return &Manager{Runner: r, ConfigDir: dir, UnitDir: dir}, r
}

func TestReverseSettingsHoldNoSecretAndNameWhatIsMissing(t *testing.T) {
	m, r := reverseManager(t, map[string]string{"gtm-backhaul-entrance-de.toml": savedBackhaul})
	r.render = savedBackhaul
	out, e := m.Execute(context.Background(), Request{Action: "reverse-settings", Service: "gtm-backhaul-entrance-de"})
	if e != nil {
		t.Fatal(e)
	}
	text, _ := json.Marshal(out)
	if strings.Contains(string(text), "0123456789abcdef") {
		t.Fatalf("the token left the server: %s", text)
	}
	v := out.(ReverseSettings)
	if v.Custom || len(v.Unknown) != 0 || v.Settings.Control != 7000 || v.Settings.Public != 443 || v.Settings.LocalPort != 8443 || v.Settings.Transport != "wssmux" || v.Revision != model.Revision(savedBackhaul) {
		t.Fatalf("%+v", v)
	}
	r.render = strings.Replace(savedBackhaul, "= 75", "= 60", 1)
	out, e = m.Execute(context.Background(), Request{Action: "reverse-settings", Service: "gtm-backhaul-entrance-de"})
	if e != nil || !out.(ReverseSettings).Custom {
		t.Fatal("a file the renderer would not write was not reported", e)
	}
	for id, want := range map[string]string{
		"rathole destination": "public", "backhaul destination": "public,target,protocol", "gost entrance": "target",
		"frp entrance": "target,protocol", "gost destination": "", "backhaul entrance": "",
	} {
		engine, role, _ := strings.Cut(id, " ")
		if got := strings.Join(unknownReverse(Reverse{Engine: engine, Role: role, Transport: "tcp"}), ","); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}

func TestReverseUpdateKeepsIdentityAndSavedSecrets(t *testing.T) {
	m, r := reverseManager(t, map[string]string{"gtm-backhaul-entrance-de.toml": savedBackhaul})
	request := Request{Action: "reverse-update", Service: "gtm-backhaul-entrance-de", ReverseRevision: model.Revision(savedBackhaul),
		Reverse: Reverse{Engine: "gost", Name: "another", Role: "destination", Host: "192.0.2.10", Control: 7100, Public: 8443, Protocol: "both", Transport: "mwss"}}
	if _, e := m.Execute(context.Background(), request); e != nil {
		t.Fatal(e)
	}
	call := r.calls[len(r.calls)-1]
	if strings.Join(call[2:], " ") != "reverse-update gtm-backhaul-entrance-de "+model.Revision(savedBackhaul) {
		t.Fatal(call)
	}
	f := strings.Split(strings.TrimSuffix(r.input, "\n"), "\t")
	if len(f) != 16 || f[0] != "gost" || f[1] != "de" || f[2] != "entrance" || f[4] != "7100" || f[11] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%q", f)
	}
	request.ReverseRevision = strings.Repeat("0", 64)
	if _, e := m.Execute(context.Background(), request); e == nil {
		t.Fatal("an edit of an old copy was accepted")
	}
	request.Service = "gre-tun-7"
	if _, e := m.Execute(context.Background(), request); e == nil {
		t.Fatal("a GRE tunnel is not a reverse tunnel")
	}
}

func TestMergeReverseHandlesRatholeKeys(t *testing.T) {
	private, public := strings.Repeat("A", 43)+"=", strings.Repeat("B", 42)+"A="
	entrance := Reverse{Engine: "rathole", Name: "de", Role: "entrance", Transport: "noise", Key: private, Token: demoReverseToken, Public: 443}
	// A key typed for an entrance is never used: it is the other end's.
	if v, e := mergeReverse(entrance, Reverse{Engine: "rathole", Transport: "noise", Key: public}); e != nil || v.Key != private {
		t.Fatal(v.Key, e)
	}
	if v, _ := mergeReverse(entrance, Reverse{Engine: "rathole", Transport: "plain"}); v.Key != "" {
		t.Fatal("plain TCP needs no key")
	}
	destination := entrance
	destination.Role, destination.Key = "destination", public
	if v, _ := mergeReverse(destination, Reverse{Engine: "rathole", Transport: "noise"}); v.Key != public {
		t.Fatal("the saved public key was lost")
	}
	if v, _ := mergeReverse(destination, Reverse{Engine: "rathole", Transport: "noise", Key: private}); v.Key != private {
		t.Fatal("a new public key was ignored")
	}
	if _, e := mergeReverse(entrance, Reverse{Engine: "rathole", Transport: "tls"}); e == nil {
		t.Fatal("TLS needs the certificate of a paired tunnel")
	}
	secure := entrance
	secure.Transport, secure.Certificate, secure.Key = "tls", "certificate", "key"
	if v, e := mergeReverse(secure, Reverse{Engine: "rathole", Transport: "tls", Control: 7100}); e != nil || v.Certificate != "certificate" || v.Key != "key" {
		t.Fatal(v, e)
	}
	// A placeholder port never meets the control port.
	if v, _ := mergeReverse(destination, Reverse{Engine: "rathole", Transport: "noise", Control: 443, LocalPort: 444}); v.Public != 445 {
		t.Fatal(v.Public)
	}
}

func TestNoisePublicKeyMatchesOpenSSL(t *testing.T) {
	// A throwaway pair from "openssl genpkey -algorithm X25519".
	private, public := "IMK4YVkOafPSYYsfGSEAKFprILbMhCm2UTVtfxwOgHs=", "IeGJoKumidhX+vlxj6qkNQy4/04J97o869h7oS6gLXg="
	got, e := noisePublicKey(private)
	if e != nil || got != public {
		t.Fatal(got, e)
	}
	peer, e := reversePeer(Reverse{Engine: "rathole", Role: "entrance", Transport: "noise", Token: "t", Key: private})
	if e != nil || peer.Key != got || peer.Token != "t" {
		t.Fatal(peer, e)
	}
	if _, e = reversePeer(Reverse{Engine: "rathole", Role: "entrance", Transport: "wss"}); e == nil {
		t.Fatal("a code cannot carry the certificate")
	}
}

func TestReverseHistoryReadsCopiesAndIgnoresEverythingElse(t *testing.T) {
	id := "gtm-backhaul-entrance-de"
	first, second := "20261212T101010-0000000000000000001-"+id+"-update", "20261213T101010-0000000000000000002-"+id+"-delete"
	m, r := reverseManager(t, map[string]string{
		id + ".toml": savedBackhaul,
		"backups/reverse/" + first + "/" + id + ".toml":  strings.Replace(savedBackhaul, ":7000", ":7001", 1),
		"backups/reverse/" + first + "/name":             "-\n",
		"backups/reverse/" + second + "/" + id + ".toml": savedBackhaul,
		"backups/reverse/" + second + "/name":            "Frankfurt main\n",
		"backups/reverse/.snapshot.abc/name":             "x\n",
		"backups/reverse/notes.txt":                      "x\n",
	})
	out, e := m.Execute(context.Background(), Request{Action: "reverse-history"})
	if e != nil {
		t.Fatal(e)
	}
	points := out.(ReverseHistory).Points
	if len(points) != 2 || points[0].Point != second || points[0].Action != "delete" || points[0].Current != "same" || points[0].Saved.Name != "Frankfurt main" || points[0].Saved.Target != "127.0.0.1:8443" {
		t.Fatalf("%+v", points)
	}
	if points[1].Current != "changed" || points[1].Saved.Control != 7001 || points[1].Saved.Name != "de" || points[1].Time.Format("15:04:05") != "10:10:10" {
		t.Fatalf("%+v", points[1])
	}
	if _, e := m.Execute(context.Background(), Request{Action: "reverse-restore", ReversePoint: "../" + first}); e == nil {
		t.Fatal("a path was accepted")
	}
	if _, e := m.Execute(context.Background(), Request{Action: "reverse-restore", ReversePoint: first}); e != nil || r.calls[0][2] != "reverse-restore" {
		t.Fatal(e, r.calls)
	}
}

func TestDemoReverseEditHistoryAndRestore(t *testing.T) {
	d := NewDemo()
	do := func(r Request, into any) error {
		t.Helper()
		raw, e := d.Do(context.Background(), r)
		if e == nil && into != nil {
			e = json.Unmarshal(raw, into)
		}
		return e
	}
	row := func(id string) *Resource {
		var v Inventory
		if e := do(Request{Action: "inventory"}, &v); e != nil {
			t.Fatal(e)
		}
		for i := range v.Resources {
			if v.Resources[i].ID == id {
				return &v.Resources[i]
			}
		}
		return nil
	}
	var v ReverseSettings
	if e := do(Request{Action: "reverse-settings", Service: demoReverseID}, &v); e != nil || v.Settings.Token != "" || v.Settings.Control != 3080 {
		t.Fatal(v, e)
	}
	next := v.Settings
	next.Engine, next.Transport, next.Control = "gost", "mwss", 3090
	if e := do(Request{Action: "reverse-update", Service: demoReverseID, ReverseRevision: v.Revision, Reverse: next}, nil); e != nil {
		t.Fatal(e)
	}
	if got := row("gtm-gost-entrance-istanbul"); got == nil || got.Control != 3090 || got.Name != "Istanbul panel" || row(demoReverseID) != nil {
		t.Fatal(got)
	}
	var h ReverseHistory
	if e := do(Request{Action: "reverse-history"}, &h); e != nil || len(h.Points) != 1 || h.Points[0].Action != "update" || h.Points[0].Current != "absent" {
		t.Fatal(h, e)
	}
	if e := do(Request{Action: "reverse-delete", Service: "gtm-gost-entrance-istanbul"}, nil); e != nil {
		t.Fatal(e)
	}
	if e := do(Request{Action: "reverse-restore", ReversePoint: h.Points[0].Point}, nil); e != nil || row(demoReverseID) == nil || row(demoReverseID).Control != 3080 {
		t.Fatal(e)
	}
}
