package control

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestQuickSetupKeepsGoingAfterAFailure(t *testing.T) {
	done := func(already bool, e error) func() (bool, error) { return func() (bool, error) { return already, e } }
	r, e := quickSteps(QuickSetup{Health: true, Traffic: true, Snapshots: true}, done(true, nil), done(false, errors.New("nftables missing")), done(false, nil))
	if e != nil || len(r.Items) != 3 || r.Items[0].State != "already" || r.Items[1].State != "failed" || r.Items[2].State != "on" || len(r.Failed()) != 1 {
		t.Fatalf("%+v %v", r, e)
	}
	if _, e = quickSteps(QuickSetup{}, nil, nil, nil); e == nil {
		t.Fatal("an empty choice is not a setup")
	}
}

func TestDemoQuickSetupTurnsOnOnlyWhatIsOff(t *testing.T) {
	d := NewDemo()
	d.metrics.Settings.Enabled = false
	raw, e := d.Do(context.Background(), Request{Action: "quick-setup", Setup: QuickSetup{Health: true, Traffic: true}})
	if e != nil {
		t.Fatal(e)
	}
	var r QuickSetupResult
	if e = json.Unmarshal(raw, &r); e != nil || len(r.Items) != 2 || r.Items[0].State != "already" || r.Items[1].State != "on" || !d.metrics.Settings.Enabled {
		t.Fatalf("%s", raw)
	}
}
