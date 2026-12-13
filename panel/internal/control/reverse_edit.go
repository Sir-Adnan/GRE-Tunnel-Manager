package control

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// Editing a reverse tunnel: its saved settings for the form, the values the
// other server needs, the copies made before each change and restoring them.
// Keys and tokens stay on the server; only reverse-peer sends the shared ones,
// because the other end cannot be set up without them.

// ReverseSettings are a saved tunnel's settings without its token and key.
type ReverseSettings struct {
	ID       string  `json:"id"`
	Revision string  `json:"revision"`
	Settings Reverse `json:"settings"`
	// Unknown names what this end's configuration does not hold ("public",
	// "target", "protocol"); those settings are placeholders.
	Unknown []string `json:"unknown,omitempty"`
	// Custom: the file was changed by hand or written by an older release.
	// Saving writes the standard one.
	Custom bool `json:"custom,omitempty"`
}

// ReversePeer holds the secrets the other end shares with this one.
type ReversePeer struct {
	Token string `json:"token"`
	// Key is the public key of a Noise entrance, for its destination.
	Key string `json:"key,omitempty"`
}

// ReversePoint is one saved tunnel as it was before Action.
type ReversePoint struct {
	Point  string    `json:"point"`
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	// Current compares the copy with the tunnel now: same, changed or absent.
	Current string   `json:"current"`
	Saved   Resource `json:"saved"`
}

type ReverseHistory struct {
	Points []ReversePoint `json:"points"`
}

var reverseSnapshotName = regexp.MustCompile(`^([0-9]{8}T[0-9]{6})-[0-9]{19}-(` + model.ReverseIDPattern + `)-(update|delete|readdress|restore)$`)

// savedReverse reads an instance back from its files, secrets included, and
// the revision the engine checks before an edit (src/reverse_edit.sh).
func (m *Manager) savedReverse(id string) (r Reverse, raw, gateway, revision string, e error) {
	if !reverseID.MatchString(id) {
		return r, "", "", "", errors.New("invalid reverse instance")
	}
	if raw, e = boundedConfig(m.ConfigDir, reverseConfigName(id)); e != nil {
		return r, "", "", "", e
	}
	if name, ok := strings.CutPrefix(id, "gtm-frp-entrance-"); ok {
		gateway, e = boundedConfig(m.ConfigDir, "gtm-gateway-"+name+".conf")
		if e != nil && !os.IsNotExist(e) {
			return r, "", "", "", e
		}
	}
	if r, e = recoveryReverse(id, raw, gateway); e != nil {
		return r, "", "", "", e
	}
	if r.Engine == "rathole" && model.RatholeTLS(r.Transport) {
		if e = m.ratholeTLSFiles(id, &r); e != nil {
			return r, "", "", "", e
		}
	}
	return r, raw, gateway, model.Revision(raw + gateway), nil
}

// unknownReverse lists the settings this end's configuration does not hold.
func unknownReverse(r Reverse) []string {
	out := []string{}
	entrance := r.Role == "entrance"
	if !entrance && oneOf(r.Engine, "rathole", "backhaul") {
		out = append(out, "public")
	}
	if entrance != (r.Engine == "backhaul") {
		out = append(out, "target")
	}
	if (entrance && r.Engine == "frp") || (!entrance && r.Engine == "backhaul" && r.Transport == "tcp") {
		out = append(out, "protocol")
	}
	return out
}

func reverseSettings(id, revision string, r Reverse) ReverseSettings {
	v := ReverseSettings{ID: id, Revision: revision, Settings: r, Unknown: unknownReverse(r)}
	v.Settings.Token, v.Settings.Key = "", ""
	if r.Engine != "frp" {
		v.Settings.Certificate = ""
	}
	return v
}

// mergeReverse completes an edit with what the form leaves out: the name and
// role never change, an empty token or key keeps the saved one, and settings
// this end does not use take a valid placeholder.
func mergeReverse(saved, in Reverse) (Reverse, error) {
	in.Name, in.Role = saved.Name, saved.Role
	if in.Token == "" {
		in.Token = saved.Token
	}
	if in.Group == "" {
		in.Group = saved.Group
	}
	if in.LocalIP == "" {
		in.LocalIP = saved.LocalIP
	}
	if in.LocalPort == 0 {
		in.LocalPort = saved.LocalPort
	}
	if in.Public == 0 {
		in.Public = saved.Public
		for in.Public == in.Control || in.Public == in.LocalPort {
			in.Public++
		}
	}
	if in.Engine == "rathole" {
		if !slices.Contains(model.RatholeTransports, in.Transport) {
			in.Transport = "noise"
		}
		same := saved.Engine == "rathole" && saved.Transport == in.Transport
		switch {
		case model.RatholeTLS(in.Transport):
			if !same {
				return in, errors.New("rathole TLS needs the tunnel certificate; create it as a paired tunnel")
			}
			in.Certificate, in.Key = saved.Certificate, saved.Key
		case in.Transport == "noise" && in.Role == "entrance":
			// Its private key never comes from a browser: the saved one, or a new one.
			in.Key = ""
			if same {
				in.Key = saved.Key
			}
		case in.Transport == "noise" && in.Key == "" && same:
			in.Key = saved.Key
		}
	}
	return in, nil
}

// noisePublicKey is the public half of a rathole Noise (X25519) private key.
func noisePublicKey(private string) (string, error) {
	raw, e := base64.StdEncoding.DecodeString(private)
	if e != nil {
		return "", errors.New("invalid Noise key")
	}
	key, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil {
		return "", errors.New("invalid Noise key")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func reversePeer(r Reverse) (ReversePeer, error) {
	if r.Engine == "rathole" && model.RatholeTLS(r.Transport) {
		return ReversePeer{}, errors.New("the other end of a TLS tunnel needs its certificate; create both ends together in Servers")
	}
	out := ReversePeer{Token: r.Token}
	if r.Engine == "rathole" && r.Transport == "noise" && r.Role == "entrance" {
		key, e := noisePublicKey(r.Key)
		if e != nil {
			return out, e
		}
		out.Key = key
	}
	return out, nil
}

func reverseInstance(r Reverse) string { return "gtm-" + r.Engine + "-" + r.Role + "-" + r.Name }

func (m *Manager) reverse(ctx context.Context, r Request) (any, error) {
	switch r.Action {
	case "reverse-create":
		input, e := r.Reverse.Input()
		if e != nil {
			return nil, e
		}
		return m.call(ctx, "reverse-create", input)
	case "reverse-delete":
		if !reverseID.MatchString(r.Service) {
			return nil, errors.New("invalid reverse instance")
		}
		return m.call(ctx, "reverse-delete", "", r.Service)
	case "reverse-settings":
		saved, raw, gateway, revision, e := m.savedReverse(r.Service)
		if e != nil {
			return nil, e
		}
		v := reverseSettings(r.Service, revision, saved)
		v.Custom = m.customReverse(ctx, saved, raw, gateway)
		return v, nil
	case "reverse-peer":
		saved, _, _, _, e := m.savedReverse(r.Service)
		if e != nil {
			return nil, e
		}
		return reversePeer(saved)
	case "reverse-update":
		saved, _, _, revision, e := m.savedReverse(r.Service)
		if e != nil {
			return nil, e
		}
		if r.ReverseRevision != revision {
			return nil, errors.New("the tunnel changed meanwhile; open it again")
		}
		next, e := mergeReverse(saved, r.Reverse)
		if e != nil {
			return nil, e
		}
		input, e := next.Input()
		if e != nil {
			return nil, e
		}
		out, e := m.call(ctx, "reverse-update", input, r.Service, revision)
		if id := reverseInstance(next); e == nil && id != r.Service {
			m.moveOrder("reverse", r.Service, id)
		}
		return out, e
	case "reverse-history":
		return m.reverseHistory()
	case "reverse-restore":
		if !reverseSnapshotName.MatchString(r.ReversePoint) {
			return nil, errors.New("invalid restore point")
		}
		return m.call(ctx, "reverse-restore", "", r.ReversePoint)
	}
	return nil, errors.New("unknown reverse action")
}

// customReverse reports a file the renderer would not write today. When that
// cannot be told, nothing is claimed.
func (m *Manager) customReverse(ctx context.Context, r Reverse, raw, gateway string) bool {
	input, e := r.Input()
	if e != nil {
		return false
	}
	rendered, e := m.call(ctx, "recovery-render", input, r.Engine)
	if e != nil {
		return false
	}
	if normalizeNative(rendered) != normalizeNative(raw) {
		return true
	}
	if gateway == "" {
		return false
	}
	rendered, e = m.call(ctx, "recovery-render", input, "gateway")
	return e == nil && normalizeNative(rendered) != normalizeNative(gateway)
}

// reverseHistory lists the copies the engine made, newest first. The engine's
// files are read with the parsers of the live ones, so a copy that a newer or
// changed format left unreadable still shows its name and time.
func (m *Manager) reverseHistory() (ReverseHistory, error) {
	view := ReverseHistory{Points: []ReversePoint{}}
	directory := filepath.Join(m.ConfigDir, "backups", "reverse")
	entries, e := os.ReadDir(directory)
	if os.IsNotExist(e) {
		return view, nil
	}
	if e != nil {
		return view, e
	}
	for i := len(entries) - 1; i >= 0; i-- {
		f := reverseSnapshotName.FindStringSubmatch(entries[i].Name())
		if f == nil || !entries[i].IsDir() {
			continue
		}
		id := f[2]
		saved := reverseResource(id)
		folder := filepath.Join(directory, entries[i].Name())
		readReverseListener(folder, &saved)
		readReverseLink(folder, &saved)
		if name, e := boundedConfig(folder, "name"); e == nil && resourceNameValid(strings.TrimSpace(name)) {
			saved.Name = strings.TrimSpace(name)
		}
		p := ReversePoint{Point: entries[i].Name(), Time: pointTime(f[1] + "-0-0.tsv"), Action: f[len(f)-1], Current: "absent", Saved: saved}
		if now, e := boundedConfig(m.ConfigDir, reverseConfigName(id)); e == nil {
			p.Current = "changed"
			if then, e := boundedConfig(folder, reverseConfigName(id)); e == nil && then == now {
				p.Current = "same"
			}
		}
		view.Points = append(view.Points, p)
	}
	return view, nil
}

// reverseResource is an instance as its unit name describes it.
func reverseResource(id string) Resource {
	parts := strings.SplitN(strings.TrimPrefix(id, "gtm-"), "-", 3)
	return Resource{ID: id, Engine: parts[0], Role: parts[1], Name: parts[2], Configured: true}
}
