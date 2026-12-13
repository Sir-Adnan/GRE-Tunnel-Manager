package control

// Node operations deliberately have a smaller vocabulary than the local panel.
// A root-owned receipt makes delivery retryable; an interrupted create is never
// blindly replayed. Unconfirmed creates are leases, not permanent changes.
import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

const NodeOperationCapability = "connections.pair.v1"

type NodeSpec struct {
	Kind    string  `json:"kind"`
	GRE     GRE     `json:"gre"`
	Reverse Reverse `json:"reverse"`
	// Readdress moves every owned GRE tunnel whose Use address is Old to New
	// (kind "readdress", v1.6.0+ Agents). omitzero keeps older specs' digests.
	Readdress Readdress `json:"readdress,omitzero"`
	// MTU changes one paired tunnel's MTU on this end (kind "gre-mtu",
	// v1.8.0+ Agents).
	MTU GREMTU `json:"mtu,omitzero"`
	// Link changes or removes an existing end (kind "link", v1.8.1+ Agents).
	Link LinkChange `json:"link,omitzero"`
	// Name is what both servers call the tunnel; older Agents ignore it.
	Name string `json:"name,omitempty"`
}

// GREMTU moves tunnel ID from MTU Old to MTU New. New may equal Old when
// only the other end changes; that end then just proves its MTU.
type GREMTU struct {
	ID  int `json:"id"`
	New int `json:"new"`
	Old int `json:"old"`
}

// MTUVersion is the first release whose Agents run paired MTU changes.
const MTUVersion = "1.8.0"

// undo is the task that reverses a readdress or MTU change; ok is false for
// kinds that are undone by deleting what they created.
func (s NodeSpec) undo() (NodeSpec, bool) {
	switch s.Kind {
	case "readdress":
		return NodeSpec{Kind: "readdress", Readdress: s.Readdress.reverse()}, true
	case "gre-mtu":
		return NodeSpec{Kind: "gre-mtu", MTU: GREMTU{ID: s.MTU.ID, New: s.MTU.Old, Old: s.MTU.New}}, true
	}
	return NodeSpec{}, false
}

// Readdress is one side of a paired IP change: Use is local on the server
// whose address changed and remote on the server at the other end.
type Readdress struct {
	Old string `json:"old"`
	New string `json:"new"`
	Use string `json:"use"`
}

// ReaddressVersion is the first release whose Agents run readdress tasks.
const ReaddressVersion = "1.6.0"

// reverse is the change that undoes this one.
func (r Readdress) reverse() Readdress { return Readdress{Old: r.New, New: r.Old, Use: r.Use} }

type NodeTask struct {
	ID       string    `json:"id"`
	Stage    string    `json:"stage"`
	Expires  time.Time `json:"expires"`
	Revision string    `json:"revision"`
	Spec     NodeSpec  `json:"spec"`
}
type NodeResult struct {
	ID       string     `json:"id"`
	Stage    string     `json:"stage"`
	State    string     `json:"state"`
	Revision string     `json:"revision,omitempty"`
	Deadline *time.Time `json:"deadline,omitempty"`
	Code     string     `json:"code,omitempty"`
}
type nodeReceipt struct {
	Schema      int        `json:"schema"`
	Spec        NodeSpec   `json:"spec"`
	Result      NodeResult `json:"result"`
	Fingerprint string     `json:"fingerprint"`
	// Undo is what a changed end needs to go back (src/pair_links.sh).
	Undo    string    `json:"undo,omitempty"`
	Expires time.Time `json:"expires"`
}
type NodeExecutor struct {
	Manager      *Manager
	Directory    string
	Now          func() time.Time
	nextRecovery time.Time
}

var taskID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var taskHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (s NodeSpec) Service() string {
	if s.Kind == linkKind {
		return s.Link.Service
	}
	if s.Kind == "gre-mtu" {
		return "gre-tun-" + strconv.Itoa(s.MTU.ID) + " mtu " + strconv.Itoa(s.MTU.Old) + " -> " + strconv.Itoa(s.MTU.New)
	}
	if s.Kind == "readdress" {
		return "gre " + s.Readdress.Use + " " + s.Readdress.Old + " -> " + s.Readdress.New
	}
	if s.Kind == "gre" {
		return "gre-tun-" + strconv.Itoa(s.GRE.ID)
	}
	return "gtm-" + s.Kind + "-" + s.Reverse.Role + "-" + s.Reverse.Name
}

// ReversePairVersion is the first release whose Agents create paired
// Backhaul, GOST and rathole tunnels; FRP pairs work with every Agent.
const ReversePairVersion = "1.8.0"

// PairedReverse reports whether kind is a reverse engine paired setup creates.
func PairedReverse(kind string) bool { return oneOf(kind, model.ReverseEngines...) }
func (s NodeSpec) Validate() error {
	if s.Name != "" && !resourceNameValid(s.Name) {
		return errors.New("invalid tunnel name")
	}
	if s.Kind == linkKind || s.Link != (LinkChange{}) {
		return s.validateLink()
	}
	if s.Kind == "gre-mtu" {
		m := s.MTU
		if m.ID < 1 || m.ID > 250 || m.New < 1280 || m.New > 1472 || m.Old < 1280 || m.Old > 1472 || s.GRE != (GRE{}) || s.Reverse != (Reverse{}) || s.Readdress != (Readdress{}) {
			return errors.New("invalid paired MTU change")
		}
		return nil
	}
	if s.MTU != (GREMTU{}) {
		return errors.New("unsupported paired connection")
	}
	if s.Kind == "readdress" {
		r := s.Readdress
		a, e := netip.ParseAddr(r.Old)
		b, f := netip.ParseAddr(r.New)
		if e != nil || f != nil || a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() || !a.IsGlobalUnicast() || !b.IsGlobalUnicast() || a == b || a.Is4() != b.Is4() || a.String() != r.Old || b.String() != r.New || !oneOf(r.Use, "local", "remote") || s.GRE != (GRE{}) || s.Reverse != (Reverse{}) {
			return errors.New("invalid paired address change")
		}
		return nil
	}
	if s.Readdress != (Readdress{}) {
		return errors.New("unsupported paired connection")
	}
	if s.Kind == "gre" {
		g := s.GRE
		a, e := netip.ParseAddr(g.Remote)
		b, f := netip.ParseAddr(g.Bind)
		// Paired tunnels keep the default inner network: Agents before v1.8.0
		// would silently create that one anyway.
		if e != nil || f != nil || a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() || !a.IsGlobalUnicast() || !b.IsGlobalUnicast() || a == b || a.Is4() != b.Is4() || g.ID < 1 || g.ID > 250 || !oneOf(g.Role, "kharej", "iran") || g.MTU < 1280 || g.MTU > 1472 || (!a.Is4() && g.MTU > 1452) || g.Inner != "" || s.Reverse != (Reverse{}) {
			return errors.New("invalid paired GRE settings")
		}
		return nil
	}
	r := s.Reverse
	if !PairedReverse(s.Kind) || s.GRE != (GRE{}) || r.Engine != s.Kind || r.Internal != 0 || !pairedTransport(r) {
		return errors.New("unsupported paired connection")
	}
	h, e := netip.ParseAddr(r.Host)
	local, f := netip.ParseAddr(r.LocalIP)
	if e != nil || f != nil || !h.IsGlobalUnicast() || h.Is4In6() || local.IsUnspecified() || local.IsMulticast() || local.Is4In6() {
		return errors.New("invalid paired reverse addresses")
	}
	_, e = r.Input()
	return e
}

// pairedTransport allows the transports a paired tunnel can set up on its
// own: no operator certificate paths, and rathole keys or certificates only
// where the transport uses them.
func pairedTransport(r Reverse) bool {
	switch r.Engine {
	case "frp":
		return oneOf(r.Transport, "tcp", "websocket", "quic", "kcp") && r.Certificate == "" && r.Key == ""
	case "rathole":
		if model.RatholeTLS(r.Transport) {
			return r.Certificate != ""
		}
		return oneOf(r.Transport, "noise", "plain", "websocket") && r.Certificate == "" && (r.Transport == "noise" || r.Key == "")
	case "backhaul":
		return slices.Contains(model.BackhaulTransports, r.Transport) && r.Certificate == "" && r.Key == "" && r.Group == "" && !r.Mux
	case "gost":
		return slices.Contains(model.GostTransports, r.Transport) && r.Certificate == "" && r.Key == "" && r.Group == "" && !r.Mux
	}
	return false
}
func taskDigest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (x *NodeExecutor) now() time.Time {
	if x.Now != nil {
		return x.Now()
	}
	return time.Now()
}
func (x *NodeExecutor) save(r nodeReceipt) error {
	if e := os.MkdirAll(x.Directory, 0700); e != nil {
		return e
	}
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(x.Directory, ".receipt-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(x.Directory, r.Result.ID+".json")); e != nil {
		return e
	}
	if r.Result.State == "applied" && r.Result.Deadline != nil && (x.nextRecovery.IsZero() || r.Result.Deadline.Before(x.nextRecovery)) {
		x.nextRecovery = *r.Result.Deadline
	}
	return nil
}
func (x *NodeExecutor) load(id string) (nodeReceipt, error) {
	var r nodeReceipt
	f, e := os.Open(filepath.Join(x.Directory, id+".json"))
	if e != nil {
		return r, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return r, errors.New("invalid receipt file")
	}
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil {
		return r, e
	}
	if len(b) > 16384 || json.Unmarshal(b, &r) != nil || r.Schema != 1 || r.Result.ID != id || r.Spec.Validate() != nil || r.Expires.IsZero() || !oneOf(r.Result.State, "prepared", "executing", "applied", "committed", "rolled_back", "failed", "unknown") || !oneOf(r.Result.Stage, "prepare", "apply", "confirm", "rollback") {
		return r, errors.New("invalid node receipt")
	}
	if oneOf(r.Result.State, "applied", "committed") && (!taskHash.MatchString(r.Fingerprint) || r.Result.Deadline == nil) {
		return r, errors.New("invalid applied receipt")
	}
	if r.Result.State == "prepared" && !taskHash.MatchString(r.Result.Revision) {
		return r, errors.New("invalid preparation receipt")
	}
	return r, nil
}
func (x *NodeExecutor) Execute(ctx context.Context, t NodeTask) (NodeResult, error) {
	bad := NodeResult{ID: t.ID, Stage: t.Stage, State: "failed", Code: "invalid_task"}
	if !taskID.MatchString(t.ID) || !oneOf(t.Stage, "prepare", "apply", "confirm", "rollback", "status") || t.Spec.Validate() != nil {
		return bad, nil
	}
	if !t.Expires.After(x.now()) || t.Expires.After(x.now().Add(11*time.Minute)) {
		bad.Code = "expired"
		return bad, nil
	}
	r, e := x.load(t.ID)
	if os.IsNotExist(e) {
		if t.Stage != "prepare" {
			bad.Code = "receipt_missing"
			return bad, nil
		}
		entries, e := os.ReadDir(x.Directory)
		if e != nil && !os.IsNotExist(e) {
			return bad, e
		}
		// Keep receipts until their authorization window has closed. Old job IDs
		// cannot execute again because expired requests are rejected above.
		count := 0
		for _, f := range entries {
			if strings.HasSuffix(f.Name(), ".json") {
				count++
			}
		}
		if count >= 256 {
			bad.Code = "receipt_capacity"
			return bad, nil
		}
		r = nodeReceipt{Schema: 1, Spec: t.Spec, Result: NodeResult{ID: t.ID, Stage: t.Stage, State: "prepared"}, Expires: t.Expires}
		out, e := x.check(ctx, t.Spec)
		if e != nil || !taskHash.MatchString(lastLine(out)) {
			bad.Code = "preflight_failed"
			r.Result = bad
		} else {
			r.Result.Revision = lastLine(out)
		}
		if e = x.save(r); e != nil {
			return bad, e
		}
		return r.Result, nil
	}
	if e != nil {
		return bad, e
	}
	if taskDigest(r.Spec) != taskDigest(t.Spec) {
		bad.Code = "idempotency_conflict"
		return bad, nil
	}
	if r.Result.State == "executing" {
		r.Result.State = "unknown"
		r.Result.Code = "interrupted"
		if e = x.save(r); e != nil {
			return bad, e
		}
	}
	if t.Stage == "status" {
		return r.Result, nil
	}
	if t.Stage == "prepare" || r.Result.State == "unknown" {
		return r.Result, nil
	}
	if t.Stage == "apply" {
		if r.Result.State != "prepared" {
			return r.Result, nil
		}
		if !r.Expires.After(x.now()) {
			bad.Code = "expired"
			return bad, nil
		}
		if t.Revision != r.Result.Revision {
			bad.Code = "revision_conflict"
			return bad, nil
		}
		// Persist before the first side effect. A crash here requires inspection,
		// never a second create against potentially existing network resources.
		r.Result.State = "executing"
		r.Result.Stage = "apply"
		deadline := x.now().Add(5 * time.Minute)
		r.Result.Deadline = &deadline
		if e = x.save(r); e != nil {
			return bad, e
		}
		out, e := x.apply(ctx, t.Spec, t.Revision)
		fp := lastLine(out)
		if e != nil || !taskHash.MatchString(fp) {
			r.Result.State = "unknown"
			r.Result.Code = "apply_needs_inspection"
			var exit interface{ ExitCode() int }
			if errors.As(e, &exit) && exit.ExitCode() == 75 {
				r.Result.State = "failed"
				r.Result.Code = "preflight_changed"
			} else if t.Spec.Kind == linkKind && errors.As(e, &exit) && exit.ExitCode() == 76 {
				// The engine put the previous end back and it runs again.
				r.Result.State = "failed"
				r.Result.Code = "previous_kept"
			}
		} else {
			r.Result.State = "applied"
			r.Fingerprint = fp
			if t.Spec.Kind == linkKind {
				if undo, ok := keptState(out); ok {
					r.Undo = undo
				} else {
					r.Result.State, r.Result.Code = "unknown", "apply_needs_inspection"
				}
			}
			x.name(ctx, t.Spec)
		}
	} else if t.Stage == "confirm" {
		if r.Result.State == "committed" {
			return r.Result, nil
		}
		if r.Result.State != "applied" || r.Result.Deadline == nil || !r.Result.Deadline.After(x.now()) {
			bad.Code = "confirmation_expired"
			return bad, nil
		}
		if r.Spec.Kind == linkKind {
			if x.verifyLink(ctx, r) != nil {
				bad.Code = "resource_changed"
				return bad, nil
			}
		} else if undo, ok := r.Spec.undo(); ok {
			// The tunnels the change touched must be exactly as it left them.
			out, e := x.check(ctx, undo)
			if e != nil || lastLine(out) != r.Fingerprint {
				bad.Code = "resource_changed"
				return bad, nil
			}
		} else if _, e = x.Manager.call(ctx, "pair-verify", "", r.Spec.Service(), r.Fingerprint); e != nil {
			bad.Code = "resource_changed"
			return bad, nil
		}
		r.Result.State = "committed"
		r.Result.Stage = "confirm"
	} else if t.Stage == "rollback" {
		if r.Result.State == "rolled_back" {
			return r.Result, nil
		}
		if r.Result.State == "committed" && !r.Expires.After(x.now()) {
			bad.Code = "committed_resource"
			return bad, nil
		}
		if r.Result.State == "applied" || r.Result.State == "committed" {
			if r.Spec.Kind == linkKind {
				e = x.undoLink(ctx, r)
			} else if undo, ok := r.Spec.undo(); ok {
				// Undo puts the same tunnels back, only if nothing changed them since.
				_, e = x.apply(ctx, undo, r.Fingerprint)
			} else {
				_, e = x.Manager.call(ctx, "pair-delete", "", r.Spec.Service(), r.Fingerprint)
			}
			if e != nil {
				r.Result.State = "unknown"
				r.Result.Code = "rollback_needs_inspection"
			} else {
				r.Result.State = "rolled_back"
				r.Result.Code = ""
			}
		} else if r.Result.State == "prepared" || r.Result.State == "failed" {
			r.Result.State = "rolled_back"
			r.Result.Code = ""
		}
		r.Result.Stage = "rollback"
	}
	if e = x.save(r); e != nil {
		return bad, e
	}
	return r.Result, nil
}
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
func (x *NodeExecutor) check(ctx context.Context, s NodeSpec) (string, error) {
	if s.Kind == linkKind {
		return x.checkLink(ctx, s)
	}
	if s.Kind == "gre-mtu" {
		m := s.MTU
		return x.Manager.call(ctx, "pair-check-mtu", "", strconv.Itoa(m.ID), strconv.Itoa(m.New), strconv.Itoa(m.Old))
	}
	if s.Kind == "readdress" {
		r := s.Readdress
		return x.Manager.call(ctx, "readdress-check", "", r.Old, r.New, r.Use)
	}
	if s.Kind == "gre" {
		g := s.GRE
		return x.Manager.call(ctx, "pair-check-gre", "", strconv.Itoa(g.ID), g.Role, g.Remote, g.Bind, strconv.Itoa(g.MTU))
	}
	in, e := s.Reverse.Input()
	if e != nil {
		return "", e
	}
	if s.Kind == "frp" {
		return x.Manager.call(ctx, "pair-check-frp", in)
	}
	return x.Manager.call(ctx, "pair-check-reverse", in)
}
func (x *NodeExecutor) apply(ctx context.Context, s NodeSpec, rev string) (string, error) {
	if s.Kind == linkKind {
		return x.applyLink(ctx, s, rev)
	}
	if s.Kind == "gre-mtu" {
		m := s.MTU
		return x.Manager.call(ctx, "pair-apply-mtu", "", rev, strconv.Itoa(m.ID), strconv.Itoa(m.New), strconv.Itoa(m.Old))
	}
	if s.Kind == "readdress" {
		r := s.Readdress
		return x.Manager.call(ctx, "readdress-apply", "", rev, r.Old, r.New, r.Use)
	}
	if s.Kind == "gre" {
		g := s.GRE
		return x.Manager.call(ctx, "pair-apply-gre", "", rev, strconv.Itoa(g.ID), g.Role, g.Remote, g.Bind, strconv.Itoa(g.MTU))
	}
	in, e := s.Reverse.Input()
	if e != nil {
		return "", e
	}
	if s.Kind == "frp" {
		return x.Manager.call(ctx, "pair-apply-frp", in, rev)
	}
	return x.Manager.call(ctx, "pair-apply-reverse", in, rev)
}

// Recover is called under the broker mutex, including once at startup. Expiry
// never depends on the browser, Controller, or outbound Agent remaining online.
func (x *NodeExecutor) Recover(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			x.nextRecovery = time.Time{}
		}
	}()
	if x.nextRecovery.After(x.now()) {
		return nil
	}
	x.nextRecovery = x.now().Add(time.Hour)
	files, e := os.ReadDir(x.Directory)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, f := range files {
		id := strings.TrimSuffix(f.Name(), ".json")
		if !taskID.MatchString(id) || f.IsDir() {
			continue
		}
		r, e := x.load(id)
		if e != nil {
			x.nextRecovery = time.Time{}
			return e
		}
		if r.Result.State == "executing" {
			r.Result.State = "unknown"
			r.Result.Code = "interrupted"
			if e = x.save(r); e != nil {
				x.nextRecovery = time.Time{}
				return e
			}
		}
		if r.Result.State == "applied" && r.Result.Deadline != nil && !r.Result.Deadline.After(x.now()) {
			var outcome NodeResult
			outcome, e = x.Execute(ctx, NodeTask{ID: id, Stage: "rollback", Expires: x.now().Add(time.Minute), Spec: r.Spec})
			if e != nil {
				x.nextRecovery = time.Time{}
				return e
			}
			if outcome.State == "unknown" {
				log.Printf("node lease recovery needs inspection: %s", id)
			}
		}
		if r.Result.State == "applied" && r.Result.Deadline != nil && r.Result.Deadline.After(x.now()) && r.Result.Deadline.Before(x.nextRecovery) {
			x.nextRecovery = *r.Result.Deadline
		}
		// Never prune unresolved changes or an active confirmation lease.
		if oneOf(r.Result.State, "committed", "rolled_back", "failed", "prepared") && x.now().Sub(r.Expires) > 48*time.Hour {
			if e = os.Remove(filepath.Join(x.Directory, f.Name())); e != nil {
				return e
			}
		}
	}
	return nil
}
