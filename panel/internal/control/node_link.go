package control

// Changes to an existing paired tunnel (v1.8.1+ Agents): new settings, on, off
// and delete, the same change on both servers. src/pair_links.sh does the work
// and returns what the end needs to go back, which the receipt keeps until the
// change is confirmed.
import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// LinkVersion is the first release whose Agents run these changes.
const LinkVersion = "1.8.1"

// LinkChange names the end a change is about, as it is called now. An update
// takes its new settings from the spec's GRE or Reverse; with neither, only
// the display name changes.
type LinkChange struct {
	Service string `json:"service"`
	Action  string `json:"action"`
}

const linkKind = "link"

var linkState = regexp.MustCompile(`^keep ([a-zA-Z0-9_.-]{1,160},[01],[01])$`)

func (l LinkChange) gre() bool { return strings.HasPrefix(l.Service, "gre-tun-") }

func (s NodeSpec) validateLink() error {
	bad := errors.New("invalid change of a paired tunnel")
	l := s.Link
	if s.Kind != linkKind || !oneOf(l.Action, "update", "delete", "on", "off") || s.MTU != (GREMTU{}) || s.Readdress != (Readdress{}) {
		return bad
	}
	if !(greID.MatchString(l.Service) && ServiceOK(l.Service)) && !reverseID.MatchString(l.Service) {
		return bad
	}
	if s.GRE == (GRE{}) && s.Reverse == (Reverse{}) {
		if l.Action == "update" && s.Name == "" {
			return bad
		}
		return nil
	}
	if l.Action != "update" {
		return bad
	}
	next := NodeSpec{Kind: "gre", GRE: s.GRE, Reverse: s.Reverse}
	if !l.gre() {
		next.Kind = s.Reverse.Engine
	}
	// The name and the role are how the other server knows the tunnel.
	if next.Validate() != nil || (l.gre() && next.Service() != l.Service) || (!l.gre() && linkIdentity(next.Service()) != linkIdentity(l.Service)) {
		return bad
	}
	return nil
}

// linkIdentity is a reverse instance without its engine: role and name.
func linkIdentity(service string) string {
	parts := strings.SplitN(service, "-", 3)
	return parts[len(parts)-1]
}

// after is the instance once the change is made.
func (s NodeSpec) after() string {
	if s.Reverse != (Reverse{}) {
		return reverseInstance(s.Reverse)
	}
	return s.Link.Service
}

// linkCall is the engine's description of the change: arguments, then stdin.
func (s NodeSpec) linkCall() ([]string, string, error) {
	args := []string{s.Link.Action, s.Link.Service}
	if g := s.GRE; g != (GRE{}) {
		return append(args, g.Role, g.Remote, g.Bind, strconv.Itoa(g.MTU)), "", nil
	}
	if s.Reverse == (Reverse{}) {
		return args, "", nil
	}
	in, e := s.Reverse.Input()
	return args, in, e
}

func (x *NodeExecutor) checkLink(ctx context.Context, s NodeSpec) (string, error) {
	args, in, e := s.linkCall()
	if e != nil {
		return "", e
	}
	return x.Manager.call(ctx, "pair-check-link", in, args...)
}

func (x *NodeExecutor) applyLink(ctx context.Context, s NodeSpec, revision string) (string, error) {
	args, in, e := s.linkCall()
	if e != nil {
		return "", e
	}
	return x.Manager.call(ctx, "pair-apply-link", in, append([]string{revision}, args...)...)
}

// keptState is the line before the digest: what undoing the change takes.
func keptState(out string) (string, bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return "", false
	}
	m := linkState.FindStringSubmatch(lines[len(lines)-2])
	if m == nil {
		return "", false
	}
	return m[1], true
}

func (x *NodeExecutor) verifyLink(ctx context.Context, r nodeReceipt) error {
	_, e := x.Manager.call(ctx, "pair-verify-link", "", r.Spec.Link.Action, r.Spec.after(), r.Fingerprint)
	return e
}

func (x *NodeExecutor) undoLink(ctx context.Context, r nodeReceipt) error {
	_, e := x.Manager.call(ctx, "pair-undo-link", "", r.Spec.Link.Action, r.Spec.after(), r.Fingerprint, r.Undo)
	return e
}

// name gives a created or changed end the name both servers show. The tunnel
// works without it, so a failure is not reported.
func (x *NodeExecutor) name(ctx context.Context, s NodeSpec) {
	if s.Name == "" || (s.Kind == linkKind && s.Link.Action != "update") {
		return
	}
	service := s.Service()
	if s.Kind == linkKind {
		service = s.after()
	}
	_, _ = x.Manager.call(ctx, "pair-name", s.Name+"\n", service)
}
