package control

import (
	"context"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Use the real TSV codec, flock, publication, receipts and recovery. Substitute
// only privileged system operations, in a temporary root with no live rules.
type groupFixture struct {
	root string
	fail bool
}

func (f *groupFixture) Run(ctx context.Context, name string, args []string, input string) (string, error) {
	const script = `
source ../../../gre.sh || exit 1
GTM_CONFIG_DIR=$1 GTM_RUN_DIR=$1/run GTM_SERVICE_DIR=$1/units
gtm_paths
gtm_root() { :; }
gtm_install_runner() { :; }
gtm_preflight() { :; }
gtm_kernel_apply() { [[ $simulate != fail ]] || { simulate=recovered; return 1; }; }
gtm_relays_apply() { :; }
gtm_dns_timer_sync() { :; }
simulate=$3
gtm_api "$2"
`
	mode := "pass"
	if f.fail {
		mode = "fail"
	}
	cmd := exec.CommandContext(ctx, "bash", "-c", script, "test", f.root, args[2], mode)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
func TestGroupTransactionWithEngine(t *testing.T) {
	f := &groupFixture{root: t.TempDir()}
	m := &Manager{ConfigDir: f.root, Runner: f}
	a := stateFixture()
	b := strings.NewReplacer("F000001", "F000002", "28443", "28444").Replace(a)
	other := strings.NewReplacer("F000001", "F000003", "28443", "28445").Replace(a)
	file := filepath.Join(f.root, "connections.tsv")
	data := a + "\n" + b + "\n" + other + "\n"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	r := Request{Action: "group-apply", Selected: []Selection{{"F000001", model.Revision(a)}, {"F000002", model.Revision(b)}}, Group: GroupChange{Name: "DE", Members: []string{"F000001", "F000002"}, Targets: []model.Target{{IP: "203.0.113.20", Port: 443, Weight: 2}, {IP: "203.0.113.21", Port: 443, Weight: 1, Backup: true}}, Window: &model.DrainWindow{Index: 0, Start: now.Unix() + 60, End: now.Unix() + 360}}}
	f.fail = true
	if _, err := m.changeGroup(t.Context(), r, now); err == nil || !strings.Contains(err.Error(), "Restoring") {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got) != data {
		t.Fatal("incomplete rollback")
	}
	f.fail = false
	out, err := m.changeGroup(t.Context(), r, now)
	if err != nil || !changeReceipt.MatchString(out) {
		t.Fatal(out, err)
	}
	for _, at := range []int64{60, 360} {
		all, raw, err := m.state(t.Context())
		if err != nil || len(all) != 3 || raw["F000003"] != other {
			t.Fatal(err, all)
		}
		changes, _ := dueGroup(all, now.Unix()+at)
		if len(changes) != 2 {
			t.Fatal(changes)
		}
		if _, e := m.commitGroup(t.Context(), raw, changes); e != nil {
			t.Fatal(e)
		}
	}
	all, _, err := m.state(t.Context())
	if err != nil || all[1].Window != nil || all[0].Targets[0].Maintenance != "" || !all[0].Targets[1].Backup {
		t.Fatal(err, all)
	}
}
