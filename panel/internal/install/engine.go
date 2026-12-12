package install

import "context"

// Runner is the engine's boot reconciler (gre-manager-forwarding.service). It
// exists once forwards were saved on this host.
const Runner = LibDir + "/apply.sh"

// refreshForwarding reapplies the saved kernel forwarding rules with the
// engine just deployed. The boot reconciler is a snapshot of the engine that
// last saved a change, so without this step an update's rule fixes would wait
// for the next change. The engine rewrites the reconciler only when its
// version differs. A failure is reported, never fatal: the previous rules keep
// running and Maintenance can refresh them later.
func (in *Installer) refreshForwarding(ctx context.Context) {
	r, l, h := in.report(), in.Layout, in.Host
	r.Step("Reapplying forwarding rules with the new engine")
	if _, e := h.Run(ctx, "/bin/bash", l.Path(Engine), "--api", "kernel-refresh"); e != nil {
		r.Warn("Forwarding rules were not reapplied and keep running as before; refresh them under Maintenance")
		return
	}
	r.Done("Forwarding rules reapplied; established connections kept")
}

// forwardingSaved reports whether this host has a boot reconciler to refresh.
func (in *Installer) forwardingSaved() bool { return regular(in.Layout.Path(Runner)) }
