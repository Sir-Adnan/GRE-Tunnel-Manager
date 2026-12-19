# Traffic accounting

The full accounting workspace is optional and local to the panel server. Other Nodes can opt into [read-only summaries](#remote-summaries-from-agents). The workspace separates **Usage**, **Customers**, **Details & history**, and **Traffic collection**. Collection and retained history are off by default. Tunnels work independently of the panel.

For a breakdown by destination, use [Traffic by destination](HEALTH-AND-MAINTENANCE.md#traffic-by-destination). Those counters cover the current nftables rules only. Keep them separate from cycle usage, quota decisions and retained history.

The Usage tab shows, from top to bottom: the live speed and the busiest connections, [traffic over time](#traffic-over-time), the [quota outlook](#quota-outlook) and the list of every connection. Each row shows its speed now, its cycle usage split into received and sent, and its quota. The list has:

- **Status**: **All** (everything that exists now), **On**, **Off** and **Removed**, each with its count, plus search by name, port, customer or ID and a kind filter.
- **Group by**: kind, status, customer, exit server, GRE tunnel or none. The choice stays in this browser. A section's total adds its forwards and reverse tunnels; a GRE tunnel's own bytes count only where nothing else stands in the section, and are the total when grouping by GRE tunnel.
- **Sort**: your saved order, name, usage or quota. **Reorder** changes the same order every other page uses.

Turn a forward on or off on the Connections page. Select a row for details and history; use its menu for reset and customer/quota settings. Missing samples display as unavailable. The list does not sum overlapping GRE and forward totals. Automatic traffic pause is a separate opt-in policy. Mobile layouts use compact rows instead of a wide table.

## Track a port or customer

1. Create a forward with a dedicated entrance port. A batch of ports creates independent connection IDs, so each port can have its own accounting.
2. In **Traffic collection**, enable collection, choose all supported connections or a subset, and save. The interval is 15–3600 seconds; 60 seconds is the default. Port accounting requires nftables even when the forwarding engine is HAProxy, Realm or iptables.
3. In **Usage**, find the connection by name, entrance port or customer label, optionally filtering by engine. Select it, or open **Details & history**.
4. Open **Customer & quota**. Enter an optional customer/reference label, quota in GiB and the counted direction: received, sent or their sum. Zero means no quota. To pause traffic at the quota, enable **Pause traffic at quota** after enabling collection for this resource.
5. Export the filtered list as CSV when needed. Values are quoted and leading spreadsheet formulas are neutralized. The export contains recorded byte values as well as resource IDs and cycle timestamps.

A customer label is a reference, not a user account. Multiple users sharing the same entrance port cannot be separated by these network counters. Use separate ports/connections when attribution matters. There is no customer billing portal or invoice calculation.

## Start a new cycle

**Reset usage** requires confirmation. The broker captures pending samples when collection is active, archives the current cycle and moves the selected resource's application baseline. It does not zero kernel/interface counters, recreate the tunnel, change its port, or change another resource's cycle. Lifetime recorded totals remain available. Up to 12 completed cycle summaries, including the customer label at reset time, are retained per resource.

Resets and policy edits use a ledger revision. An old dialog or repeated request is rejected after a competing management change. The dialog captures the resource identity and revision when opened; a background refresh cannot retarget the operation. A persistence failure restores the previous in-memory cycle. If active counters cannot be read, reset fails instead of silently discarding pending bytes.

When collection is paused, a reset uses the last recorded totals; unmeasured traffic cannot be recovered. Reusing a deleted GRE/reverse technical ID can associate it with the old accounting key: export and **Forget archived usage** before creating a replacement with that ID if a separate ledger is required.

## Traffic over time

The chart covers the last hour (5-minute columns), 24 hours (hours), 7 days (6-hour columns) or 30 days (days) in the browser's time zone, and compares the total with the period before when the record is long enough. The six busiest connections have a color of their own, which stays with the connection when the ranking changes; the rest are **Other connections**. GRE interfaces are left out, because the forwards over them already count the same bytes.

It needs retained history. The record is kept apart from the ledger in `usage.json`: 5-minute steps for three hours and half-hour steps for twice the retention, so a period can be compared. The bytes between two samples are spread over the time between them. Two full hours are checked for an **unusual jump**: at least 1 GiB in one hour and at least three times the usual hour of that connection in the last week, once a day of history exists.

**Price per GiB** and **Currency** in Traffic collection are optional and only multiply the shown bytes. The result is an estimate, not an invoice.

**Customers** adds up connections whose customer label is the same. **Copy report** copies one customer's connections and totals as text; the CSV export covers all.

## Quota outlook

Each quota shows its fill level, its average day (from up to the last 7 days of the current record) and when it fills at that pace. There is no forecast while the record is too short or when more than a year is left. A quota turns to warning from 80 percent, or when it fills within three days.

The notification center, and the webhook and Telegram channels when chosen, receive **close to its quota** at 80 and 95 percent and **reached its quota** at 100 percent, once each per cycle. A reset or a raised quota arms them again.

## Quotas and automatic pause

Existing quotas remain **advisory** unless **Pause traffic at quota** is explicitly enabled. Lists and details show the actual quota, cycle usage and counted direction. Collection must be enabled for that resource and the quota must be positive.

At the next successful broker sample after the selected received/sent/total quota is reached, the accounting reconciler installs scoped nftables **drop** rules in its existing `inet gtm_panel_metrics` table. Both directions are blocked, including established DNAT connections. HAProxy/Realm sockets, supported reverse public entrance ports and GRE input/output/forward interface paths are covered. Other host ports, the host firewall ruleset and conntrack table are preserved. Services remain configured/running; this pauses traffic rather than disabling a service or deleting a tunnel. The UI marks a resource paused only after successful rule application.

**Resume** by resetting that resource's cycle, raising its quota above current usage, or turning its automatic-pause option off. These changes reconcile immediately. Resetting does not require re-creating the tunnel. Collection cannot be disabled, nor can a protected existing resource be excluded, while its automatic-pause policy is active: turn that policy off first. Deleted resources can still be forgotten.

This is a **sampled operational cutoff, not a precise byte quota**. The configured 15–3600 second interval, queued broker work and reconciliation delays can allow an overrun. The broker must be running to detect new crossings. Existing drop rules continue in the kernel if the panel stops, but rules do not survive a reboot until the broker re-applies them. Failed reads/applications are reported rather than shown as successful protection. Counter reload/crash gaps still apply. External hardware/software flow offload can bypass ordinary forwarding hooks and is outside this guarantee. GRE interface received bytes can include packets subsequently blocked by the guard.

A GRE pause affects every port using that GRE interface. Avoid enabling it on the only route used to administer the server. Reverse destination/control multiplexing is not assigned per customer. Policies belong to the local panel server; remote Node summaries remain read-only. Portable restore retains labels/limits but turns automatic pause off so recovery cannot unexpectedly block a new host.

Turning a forward off is done on the Connections page, with the existing revision-checked network operation. It may close relay connections. Existing kernel DNAT connections can remain until their normal conntrack expiry; disabling is not a hard byte cutoff. No host conntrack flush is performed. Enable/delete the connection from its dedicated engine page. GRE/reverse service lifecycle remains in its own manager to avoid accidentally interrupting a management route from the accounting page.

After a resource is deleted, its accounting remains visible under **Removed**, with the name, engine and port it had at the last sample. A resource removed before this was recorded shows its technical ID. **Forget archived usage** permanently removes only that deleted resource's ledger, policy and history. The server rejects this operation for a resource still present in inventory.

## Retained history and limits

Retention is optional: off, 24 hours, 7 days or 30 days in the UI. Each resource keeps the latest **288 actual samples**, subject to that maximum age. This is a rolling sample cap, not a promise of full coverage for the selected duration. At a 60-second interval, 288 samples cover approximately 4.8 hours; use a longer interval for a longer span. Reset starts a new chart; completed cycles retain summaries rather than full historical charts. Missing collection periods are not backfilled.

The ledger permits at most 128 entries in each bounded resource map; a collection-capacity error leaves existing counters intact until the selection/archive is reduced. Limits also include 288 samples per history and 12 cycle summaries per resource. The persisted JSON has a 16 MiB read limit and invalid baselines/IDs fail closed. Expired chart samples are filtered when read and pruned on the next write/startup. Turning history off removes retained chart samples when settings are saved; completed cycle summaries and lifetime totals remain.

The browser fetches a compact summary and only the selected resource's history. Mutation jobs retain small receipts, not complete histories. The Traffic page polls summaries only while collection is enabled and the page is visible, no faster than every 30 seconds. Live speeds (`GET /api/metrics/live`) read the same counters on demand, every second by default while a page that shows them is visible (every 30 seconds while collection is off, which answers without touching the kernel); concurrent viewers share one reading within a second, and readings are never written to the ledger. Overview totals and the live total leave GRE interface counters out, because forwards over a tunnel already count the same bytes. No separate database, daemon or sampling service is added. The existing broker does no inventory/collection work while collection is disabled.

## What the numbers mean

- Received/sent are from this server's perspective, not necessarily a VPN client's upload/download direction.
- Port counters count network bytes and can include headers and retransmissions. GRE interface counters and forwarded ports may overlap; the UI never sums them into a misleading global total.
- Reverse accounting covers supported public entrance listeners. Shared control/multiplexed destination traffic is not guessed per customer.
- Reloads, reboots, external counter deletion, process crashes, and unobserved interface replacement can leave gaps. Raw-counter decreases are handled, but two kernel/filesystem states cannot be committed atomically. This is operational accounting, not guaranteed billing-grade metering or an exact volume limiter.
- Optional remote Agents can report bounded read-only lifetime/cycle summaries through the Nodes page. Retained histories and remote quota/reset operations remain unavailable. Inventory selection does not enable remote collection. Do not sum identical traffic measured on two Nodes.
- All system-generated display numbers use Latin digits in both languages; Persian labels and RTL layout remain available.

The root-owned ledger is `/var/lib/gre-manager-panel/metrics.json`; the chart record beside it is `usage.json`. A damaged chart record starts empty and never affects totals or quotas. Keep backups private: customer references and accounting history can be sensitive. Panel removal deletes this ledger and only the separate `inet gtm_panel_metrics` table, while preserving tunnel/forwarding configuration.

Automatic-pause policies require a manager version that understands `stop_on_limit`. Turn them off before downgrading; older releases treat quotas as advisory and can replace the table without its guard rules. This change does not extend the remote Node operation protocol.

## Remote summaries from Agents

The panel supports optional read-only accounting snapshots to **Nodes → View details → Traffic**. They are separate from the panel host's **Traffic usage** page. Use matching current packages; v1.3.0 predates this feature.

### Enable it on an Agent

Install or update the Agent with traffic reporting available:

```bash
sudo gtm agent install --traffic
```

Existing identity and explicit paired-operation opt-in are preserved. The installer checks `gtm-panel nodes traffic-version` before stopping a working Agent. Adding `--traffic` does not install nftables, enable sampling, or change forwarding rules. Its broker opens the separate root-owned accounting ledger; the network Agent only reads summaries.

The [destination view](USER-GUIDE.md#checking-exit-load) reads forwarding counters independently of this ledger. Its short browser-only rate history depends on the view being open. Closing it leaves the accounting schedule and stored traffic intact.

When ready, install nftables if needed for port accounting, then enable collection locally:

```bash
sudo apt-get update && sudo apt-get install -y nftables
sudo gtm-panel nodes traffic --enable --interval 60
```

This deliberately selects **all supported local resources**, with no chart retention. The interval accepts 15–3600 seconds. At most 128 accounting resource keys can be retained. Missing tools, invalid managed state and collection-capacity failures are reported rather than changing unrelated resources. These settings do not create a tunnel or install its engine.

To pause collection and remove the owned accounting table while retaining totals:

```bash
sudo gtm-panel nodes traffic --disable
```

The Agent still sends a paused summary. Re-running installation preserves the `--traffic` service flags and saved enabled/paused state; it never silently enables collection. To restart after a reboot, the saved setting is reconciled by the existing Agent broker when enabled. Stopping the Agent/broker is not the same as disabling accounting: installed kernel counters remain until explicitly removed. Disable collection before retiring the Agent.

The panel host needs no Agent or these commands. Use its ordinary **Traffic usage** settings instead. Do not run panel and Agent accounting brokers against the same host/table.

### Read the report

- **Received / Sent:** current cycle bytes from the measured server's perspective.
- **Lifetime recorded:** received and sent lifetime values, displayed separately. They are not an additional combined global total.
- **Last sample:** time supplied by the Agent's local collector. Keep Node clocks synchronized.
- **Report received:** Controller receipt time for the last readable snapshot. A fresh report does not prove a fresh counter sample; check both times.
- **Paused:** collection is disabled; previously recorded totals remain visible.
- **Stale or unavailable:** the report is older than three minutes or collection/read failed. A failed summary read retains the previous successful values and their receipt timestamp.

Reports normally follow successful inventory reports every 60–70 seconds, independent of the sampling interval. Browser refresh reads the latest cached report and does not force a Node scan. The Traffic tab refreshes every 60 seconds only while mounted and the page is visible. Closing/switching the tab stops that timer. Search works by connection name, technical ID or local port.

No report yet can mean reporting was not enabled, the Agent is older, its local broker is unavailable, or no report has arrived since Controller restart. Inventory can continue normally without traffic reporting. A revoked Node's traffic snapshot is removed and no longer returned.

### Transport and compatibility

`POST /v1/traffic` uses the same dedicated TLS 1.3 listener, active per-Node mTLS certificate and revocation checks as inventory. It has its own **traffic protocol 1**, independent of application SemVer, inventory protocol 1 and paired-operation negotiation. It is an additive sideband endpoint: ordinary inventory reports and capability arrays are unchanged. An older Controller rejects this optional endpoint; the Agent logs a traffic warning on state change and continues inventory/paired work. Identity expiry/revocation remains fatal. Upgrade the Controller to receive traffic.

The body is a closed schema, at most 64 KiB and 128 counters. It carries enabled state, interval, collector start, lifetime/cycle bytes, sample/cycle timestamps and a fixed source/failure vocabulary. Invalid IDs, baselines, unknown fields, extra objects and arbitrary error strings are rejected. Agent-supplied clocks do not determine connection freshness.

The Controller keeps only one in-memory snapshot per identity. It does not persist remote history, queue reports, send traffic through itself or aggregate potentially duplicated bytes across servers. A Controller restart clears these snapshots; the Agent's root-owned ledger survives independently. A failure in traffic reporting does not replace inventory or alter paired-job results.

Authenticated browser access uses `GET /api/nodes/traffic?id=NODE_ID`. The normal public-operation API cannot target a remote server. There are no remote configure/reset/quota/history endpoints in this milestone. The optional private Agent broker admits only metrics summary/configuration in addition to its existing inventory and separately enabled pair operations; general lifecycle, reset, customer policy, history, file and shell operations remain rejected. The local CLI requires Linux root; the private broker socket retains its existing `greagent` group boundary.

### Data and ownership

Agent collection reuses the existing accounting engine and the separate `inet gtm_panel_metrics` table. Its ledger is `/var/lib/gre-manager-agent-traffic/metrics.json`, root-owned, with mode 600 in a mode-700 directory. Local setting changes use the broker mutex and existing accounting recovery path. Customer labels, quotas, history, raw counter baselines, native files, credentials and local error strings are excluded from reports. Inventory already supplies display names separately.

The [local accounting limitations](#what-the-numbers-mean) still apply: overlapping paths, network overhead, restart/crash gaps, asymmetric routing and offloads can affect results. These are operational observations, not billing guarantees or hard volume enforcement. Remote reset/history, scheduled cycles and automatic cutoffs remain separate follow-up work.
