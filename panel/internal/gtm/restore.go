package gtm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/config"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/tui"
)

// restorePlan is a recovery file that was opened before any change.
type restorePlan struct {
	file                          string
	passwordEnv                   string
	paused, noTraffic, noSettings bool
	addresses, interfaces         mappings
	archive, password             string
}

// mappings collects repeated OLD=NEW options.
type mappings map[string]string

func (m *mappings) String() string { return "" }

func (m *mappings) Set(value string) error {
	from, to, ok := strings.Cut(value, "=")
	if !ok || from == "" || to == "" {
		return errors.New("use OLD=NEW")
	}
	if *m == nil {
		*m = mappings{}
	}
	(*m)[from] = to
	return nil
}

func (a *App) broker() control.Client {
	if a.Broker != nil {
		return a.Broker
	}
	return control.NewUnixClient(config.Socket)
}

// openRestore reads the file and asks for its password, so a wrong password
// or a damaged file stops the command before anything is installed.
func (a *App) openRestore(p *restorePlan) error {
	info, e := os.Stat(p.file)
	if e != nil || !info.Mode().IsRegular() || info.Size() > control.BackupMaxBytes {
		return errors.New("the backup must be a readable .gtm-backup file up to 28 MiB")
	}
	data, e := os.ReadFile(p.file)
	if e != nil {
		return e
	}
	p.archive = string(data)
	if p.passwordEnv != "" {
		if p.password, e = a.secretFromEnv(p.passwordEnv); e != nil {
			return e
		}
		_, e = control.CheckBackup(p.archive, p.password)
		return e
	}
	if !a.UI.Interactive && !a.UI.Accessible {
		return errors.New("pass the backup password with --backup-password-env NAME when there is no terminal")
	}
	return a.UI.Hidden("Backup password", "The password chosen when the backup was downloaded.", &p.password, func(secret string) error {
		_, e := control.CheckBackup(p.archive, secret)
		return e
	})
}

func (a *App) restore(ctx context.Context, args []string) error {
	p := restorePlan{}
	fs := a.flags("restore", "Restore a .gtm-backup file on this server and turn on what was on. The server must have no managed tunnels yet.")
	fs.StringVar(&p.passwordEnv, "backup-password-env", "", "Read the backup password from this environment variable")
	fs.BoolVar(&p.paused, "paused", false, "Save everything turned off; turn it on later in the panel")
	fs.BoolVar(&p.noTraffic, "no-traffic", false, "Leave the saved traffic records out")
	fs.BoolVar(&p.noSettings, "no-settings", false, "Leave monitoring, alerts and maintenance plans out")
	fs.Var(&p.addresses, "address", "Replace an IP everywhere: OLD=NEW; repeat for more")
	fs.Var(&p.interfaces, "interface", "Replace a network interface: OLD=NEW; repeat for more")
	yes := fs.Bool("yes", false, "Use the proposed addresses and ask nothing")
	if e := a.parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 1 {
		return errors.New("usage: gtm restore [options] FILE.gtm-backup")
	}
	p.file = fs.Arg(0)
	if e := a.requireRoot(); e != nil {
		return e
	}
	a.UI.Header("GRE Tunnel Manager", "v"+a.Version, "Restoring a backup")
	if e := a.openRestore(&p); e != nil {
		return e
	}
	return a.runRestore(ctx, &p, *yes)
}

// runRestore reviews the file against this server, then restores it and
// follows each stage.
func (a *App) runRestore(ctx context.Context, p *restorePlan, assumeYes bool) error {
	u, client := a.UI, a.broker()
	in := control.BackupInput{Archive: p.archive, Password: p.password, IncludeTraffic: !p.noTraffic, IncludeSettings: !p.noSettings, Activate: !p.paused, Addresses: p.addresses, Interfaces: p.interfaces}
	review, e := reviewRestore(ctx, client, in)
	if e != nil {
		return e
	}
	rows := []tui.Row{{Label: "From", Value: review.Host + " · " + review.Created.Local().Format("2006-01-02 15:04")}, {Label: "Holds", Value: fmt.Sprintf("%d tunnels and forwards", len(review.Items))}}
	changed := false
	for _, group := range []struct {
		items  []control.BackupLocal
		values *map[string]string
		what   string
	}{{review.Local, &in.Addresses, "IP"}, {review.LocalInterfaces, &in.Interfaces, "interface"}} {
		for _, item := range group.items {
			if item.Here || (*group.values)[item.Value] != "" {
				continue
			}
			if item.Suggest == "" {
				rows = append(rows, tui.Row{Label: "Missing", Value: fmt.Sprintf("%s %s is not on this server; use --%s %s=NEW", group.what, item.Value, map[string]string{"IP": "address", "interface": "interface"}[group.what], item.Value), Tone: tui.Warning})
				continue
			}
			if *group.values == nil {
				*group.values = map[string]string{}
			}
			(*group.values)[item.Value] = item.Suggest
			rows = append(rows, tui.Row{Label: "Replaces", Value: item.Value + " → " + item.Suggest})
			changed = true
		}
	}
	if len(review.Engines) > 0 {
		rows = append(rows, tui.Row{Label: "Installs", Value: strings.Join(review.Engines, ", ")})
	}
	for _, path := range review.Certificates {
		rows = append(rows, tui.Row{Label: "Needs", Value: "certificate file " + path, Tone: tui.Warning})
	}
	u.Card("Backup", rows)
	for _, blocker := range review.Blockers {
		switch blocker {
		case "recoveryExisting":
			return errors.New("this server already has managed tunnels or forwards; a restore needs an empty installation")
		case "recoveryTrafficExisting":
			return errors.New("this server already has traffic records; add --no-traffic to keep them")
		default:
			return errors.New("the restore is blocked: " + blocker)
		}
	}
	if !assumeYes && (u.Interactive || u.Accessible) {
		proceed := true
		if e = u.Confirm("Restore this setup here?", "Peers that use an old public IP must be changed on their own server.", &proceed); e != nil {
			return e
		}
		if !proceed {
			return tui.ErrCancelled
		}
	}
	if changed {
		if review, e = reviewRestore(ctx, client, in); e != nil {
			return e
		}
	}
	in.Revision = review.Revision
	u.Step("Restoring the setup")
	done := make(chan error, 1)
	go func() {
		_, e := client.Do(ctx, control.Request{Action: "backup-restore", Backup: in})
		done <- e
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	current := ""
	for running := true; running; {
		select {
		case e = <-done:
			if e != nil {
				return e
			}
			running = false
		case <-ticker.C:
			if run, e := restoreProgress(ctx, client); e == nil {
				for _, s := range run.Steps {
					if s.State == "running" && s.Kind != "save" {
						if label := stepLabel(s); label != current {
							current = label
							verb := "Starting"
							if s.Kind == "engine" {
								verb = "Installing"
							}
							u.Step("%s %s", verb, label)
						}
						break
					}
				}
			}
		}
	}
	run, e := restoreProgress(ctx, client)
	if e != nil {
		return e
	}
	failed := []string{}
	rows = nil
	for _, s := range run.Steps {
		row := tui.Row{Label: stepLabel(s)}
		switch s.State {
		case "ok":
			row.Value, row.Tone = "ready", tui.Good
		case "failed":
			row.Value, row.Tone = "failed", tui.Warning
			failed = append(failed, strings.TrimSuffix(row.Label+": "+stepReason(s), ": "))
		case "off":
			row.Value, row.Tone = "off, as in the backup", tui.Quiet
		default:
			row.Value, row.Tone = "saved, turned off", tui.Quiet
			if s.Kind == "engine" {
				row.Value = "not installed yet"
			}
		}
		rows = append(rows, row)
	}
	notes := []string{}
	if len(failed) > 0 {
		notes = append(notes, "The rest is saved and running. Fix the cause, then choose", "Try failed items again under Backup & restore.")
	}
	if p.paused {
		notes = append(notes, "Turn the setup on in the panel under Backup & restore.")
	}
	title := "Restore finished"
	if len(failed) == 1 {
		title = "Restore finished; 1 item needs attention"
	} else if len(failed) > 1 {
		title = fmt.Sprintf("Restore finished; %d items need attention", len(failed))
	}
	u.Card(title, rows, notes...)
	for _, line := range failed {
		u.Warn("%s", line)
	}
	u.Blank()
	return nil
}

func stepLabel(s control.RestoreStep) string {
	switch s.Kind {
	case "save":
		return "configuration"
	case "engine":
		return "engine " + s.Engine
	case "traffic":
		return "traffic records"
	case "settings":
		return "panel settings"
	}
	if s.Name != "" {
		return s.Name
	}
	return s.ID
}

func stepReason(s control.RestoreStep) string {
	known := map[string]string{"restoreEngineMissing": "its engine is not installed", "restoreEngineFailed": "the engine could not be installed", "restoreStopped": "the service stopped right after starting", "restoreTimeout": "time ran out"}[s.Code]
	switch {
	case known != "" && s.Detail != "":
		return known + ": " + s.Detail
	case known != "":
		return known
	}
	return s.Detail
}

func reviewRestore(ctx context.Context, client control.Client, in control.BackupInput) (control.BackupReview, error) {
	var review control.BackupReview
	data, e := client.Do(ctx, control.Request{Action: "backup-review", Backup: in})
	if e != nil {
		return review, e
	}
	return review, json.Unmarshal(data, &review)
}

func restoreProgress(ctx context.Context, client control.Client) (control.RestoreRun, error) {
	var run control.RestoreRun
	data, e := client.Do(ctx, control.Request{Action: "backup-progress"})
	if e != nil {
		return run, e
	}
	return run, json.Unmarshal(data, &run)
}

// backup writes an encrypted recovery file, so another machine can fetch it
// on a schedule (scp) without a browser.
func (a *App) backup(ctx context.Context, args []string) error {
	fs := a.flags("backup", "Write an encrypted .gtm-backup file with every managed tunnel, forward and panel setting.")
	fromEnv := fs.String("backup-password-env", "", "Read the backup password from this environment variable")
	noTraffic := fs.Bool("no-traffic", false, "Leave the saved traffic records out")
	if e := a.parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() > 1 {
		return errors.New("usage: gtm backup [options] [FILE or DIRECTORY]")
	}
	if e := a.requireRoot(); e != nil {
		return e
	}
	secret := ""
	var e error
	if *fromEnv != "" {
		if secret, e = a.secretFromEnv(*fromEnv); e != nil {
			return e
		}
	} else if !a.UI.Interactive && !a.UI.Accessible {
		return errors.New("pass the backup password with --backup-password-env NAME when there is no terminal")
	} else if e = a.UI.Secret("Backup password", &secret, func(s string) error {
		if len([]rune(s)) < 8 || len(s) > 256 {
			return errors.New("use at least 8 characters")
		}
		return nil
	}); e != nil {
		return e
	}
	a.UI.Step("Reading the managed setup")
	data, e := a.broker().Do(ctx, control.Request{Action: "backup-export", Backup: control.BackupInput{Password: secret, IncludeTraffic: !*noTraffic}})
	if e != nil {
		return e
	}
	var file control.BackupDownload
	if e = json.Unmarshal(data, &file); e != nil {
		return e
	}
	target := fs.Arg(0)
	if target == "" {
		target = "."
	}
	if info, e := os.Stat(target); e == nil && info.IsDir() {
		target = filepath.Join(target, filepath.Base(file.Filename))
	}
	// Never replace an earlier backup by accident.
	out, e := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return fmt.Errorf("could not create %s: %w", target, e)
	}
	_, e = out.WriteString(file.Archive)
	if e = errors.Join(e, out.Sync(), out.Close()); e != nil {
		_ = os.Remove(target)
		return e
	}
	a.UI.Done("Encrypted backup saved to %s", target)
	a.UI.Note("Copy it off this server and keep the password separately; it cannot be recovered")
	return nil
}
