# Health monitoring and maintenance

The web panel's **Health** and **Maintenance** pages are optional and independent. Both are off on a new or upgraded installation. While off they start no probes, subprocesses or disk writes; the broker only reads one in-memory setting per second.

## Health monitoring

Turn it on with the switch on **Health**. With **Automatic** selected, each round checks from this server.

| Target | Check |
| --- | --- |
| Enabled TCP or TCP/UDP connection | One TCP connection per destination, closed before any payload is sent |
| Enabled UDP-only connection | A burst of four ICMP echoes per address. Testing a UDP service requires a protocol-specific exchange. |
| HAProxy connection | Its systemd unit state; destinations use HAProxy's own health check (status, check time, sessions, backup) read from its stats socket, or one TCP connection when checks are off |
| Realm connection | Its systemd unit state |
| GRE link | Its unit state and a burst of pings (default) or a TCP connection to the peer's inner address, read from the owned unit (`10.0.ID.1`/`.2`; legacy units are read the same way) |
| FRP, rathole, Backhaul or GOST tunnel | Its unit state, and the tunnel's own TCP connection to the other server: connected or not, the peer's address and the round trip the kernel measured (`ss`), plus pings to that address for jitter and loss. QUIC, KCP and UDP transports have no TCP connection to read and show only the unit state |

### Scheduled method per forward

For GRE, open **Health → Settings → GRE peer checks**. A service that runs while every ping fails can give 50% over equally sampled checks. That percentage describes checks, not packet loss. Prefer keeping internal Echo available. If that is impossible, select TCP and a port on the actual inner peer. An application outage then also fails the check. Returning to ICMP removes the override. The local service check remains. Manual diagnostics, quality, MTU and Node reports keep their own ICMP tests.

Choose **Protection & review → Health check method** in the connection editor. Existing records keep Automatic. The selection applies to the panel’s scheduled destination checks and eligible fast checks. It does not change manual preflight, Diagnostics, the gateway sample, GRE peers or HAProxy’s own independent routing decisions.

| Choice | Scheduled behavior |
| --- | --- |
| TCP | Open and close a TCP connection without a payload. Optionally check one common port. |
| Ping | ICMP echo per IP, shared by all ports on that IP |
| TLS handshake | Verify TLS 1.2 or later against system roots and the server name or IP |
| HTTP / HTTPS | Send HEAD to the root path. Accept 200–399 without following redirects. HTTPS also verifies TLS. |
| Traffic only (nftables) | Observe both directions without a destination probe. Idle, one-way and missing samples remain unknown. No automatic failover. |
| Automatic + traffic (nftables) | Keep the automatic checks for routing and display traffic direction separately. Traffic volume and direction never drive failover. |

A blank port uses the destination’s port or the first forwarded port. A shared check represents every matching destination index. Choose it only when that service represents all those ports. For web checks, the optional name sets Host and, with TLS, the certificate identity. The connection always goes to the configured destination IP. No URL, proxy, cookies or custom headers are accepted. Response headers are limited to 8 KiB. A TCP check is usually a better fit for a non-HTTP service.

Passive and hybrid observations share one read of the owned nftables forward chain per full round, with a one-second deadline. Two samples are needed. A missing rule, counter reset, command error or truncated read clears the comparison. Only selected targets are retained in memory. No client IP list is collected. A two-way sample shows activity, not application correctness or measured latency.

The probe originates on the server running the check. Suppressing incoming echo requests there still permits outgoing checks. A peer that ignores echo can fail an ICMP check while accepting traffic. See [Ping and service reachability](TROUBLESHOOTING.md#ping-and-service-reachability) before enabling automatic failover.

Defaults: every 30 seconds, down after 3 consecutive failures, up again after 2 successes, degraded above 300 ms, 30 days of history. All of these are in **Settings** (10–300 s, 1–10 checks, 0 or 20–5000 ms, 1–90 days). Service units have no packet loss to smooth, so one failed state marks them down at once.

A tunnel with several destinations is **down** when all of them are down and **degraded** when some are. An outage starts at the first failed check of the streak that crossed the threshold and ends when the target recovers, is removed from the configuration or monitoring is turned off. Uptime counts checks whose resulting status was not down, so a single lost probe does not cost uptime.

The page opens with one sentence about the whole server, the time of the last check, the average quality and uptime. Below it:

- **Fix these first**: every path that is down, degraded, stopped by the firewall, waiting for its other server or of weak quality, with its [likely cause](#likely-causes) and a button to the place that fixes it.
- **Status**: one row per path with its status, [quality](#quality), ping and uptime, on one time axis for the whole list: 24 hourly cells or 30 daily ones. The outlined last cell is the current hour or day. Expanding a row shows 24 h / 7 d / 30 d uptime, latency history, [busy hours](#busy-hours), each check, its last error, the share of failed checks in 24 hours (packet loss for pings) and who checked it (this panel or HAProxy). `#/health?focus=ID` opens the page with that row expanded. nftables forwards also show **traffic by destination**, and GRE links a **path MTU test** (both below).
- **[Pulse](#pulse)** compares individual monitored paths and highlights capacity and instability.
- **Outages**: newest first, with an ongoing-only filter.
- **Weekly report**: calendar weeks in the maintenance time zone, starting Saturday in Persian and Monday in English. It shows uptime, outages (overlapping destinations are merged, not summed), downtime, latency average, peak and jitter, server load and conntrack peak, maintenance runs and, when [traffic accounting](TRAFFIC-ACCOUNTING.md) history exists, per-tunnel traffic. Export it as CSV or print it. Hourly rollups are UTC hours, so a week boundary in a half-hour time zone is accurate to 30 minutes.
- **Server**: conntrack usage, hash buckets, idle-TCP timeout and drops since the previous check, plus CPU, steal, softirq and I/O wait shares and memory and disk use, all read from the kernel without a command.

### Pulse

The Pulse tab reads the same full health rounds as Status. It orders troubled paths first and excludes service-unit checks. Search includes owner ID, name, address and shared group. Group coverage counts members with a known status. Its path count includes each monitored destination once per owner, so several listeners can report the same server. Up describes the probe, independently of eligibility for new flows. Expand one path for 1h, 24h, 7d or 30d history subject to retention. Missing intervals remain gaps.

| Signal | Evidence | Reset |
| --- | --- | --- |
| Conntrack pressure | At least 75% for two full samples | Below 65%, missing reading or a gap longer than three intervals |
| Traffic surge | Each of three latest samples reaches 100 Mbps and three times the median of the preceding twelve | The condition clears or the baseline adapts |
| Traffic dip | Previous median at least 100 Mbps, each of three latest samples at most 20% of that median | Same as surge |
| Unstable path | Three or more confirmed outage starts for the same active probe over the last 30 minutes | Fewer than three starts in the rolling window |
| Optional SNAT watch | Busiest matching tuple reaches 70% of 64,512 | Below 60% on a successful observation or a sufficiently low total |

Traffic samples use the busier of receive and transmit during the existing gateway check. They are short observations of the host, not continuous accounting. Missing samples, a gateway change or a long gap restart the baseline. A traffic change may be legitimate. These signals never trigger failover or change forwarding. New incidents appear in the panel. [External delivery](MONITORING.md#webhook-and-telegram) is opt-in.

**Health → Settings → Watch SNAT ports** selects one enabled translating nftables or iptables forward. It defaults to off. Every five minutes at most, after a successful full round, the broker checks the total tracking count. If even the entire table cannot reach the threshold, it skips enumeration. A high reading uses the lower reset threshold on the next check. When the count is unknown or sufficiently large, the broker uses the [bounded port check](#snat-port-pressure) outside the probe loop. The 30-second cooldown is shared with manual scans. An ignored, missing or disabled forward cannot launch a scan. Check the timestamp and status before relying on a reading. A large table can briefly increase CPU usage. The last observation and the traffic window are memory-only.

### Server load warning

Each round also compares CPU, memory (what programs cannot get back) and the disk that holds `/` with a limit: 90 percent for each by default. A resource counts as busy when its **average over five minutes** reaches the limit, so a short spike does not warn, and as normal again when that average falls 5 points below it. While it is busy, **Needs attention** on the Overview lists it; the change each way is one [notification](MONITORING.md#notification-center).

**Settings → Server load warning** sets the three limits (50–99, or 0 for off) and the time (2–60 minutes). The check runs only while health monitoring is on and adds no process. Its readings are in memory: after a panel restart it needs a full period again, and can repeat a warning that is still true.

### Likely causes

The cause is worked out in the browser from data the page already has: the checks, the inventory, the firewall review and, when the Controller is on, the Nodes' reports. It starts no probe. From first to last:

| Cause | Evidence |
| --- | --- |
| Engine not installed, service stopped | The inventory and the unit state |
| This server's firewall | The firewall review reports the listener or the forward as blocked |
| This server's line | Every path shares it and it loses packets; see [below](#this-servers-line) |
| This server's network | Three or more paths are checked and none answers |
| The tunnel it uses is down | The forward's destination is inside a GRE tunnel that is down |
| Waiting for the other server | A reverse tunnel nobody has connected to yet |
| The other server disconnected | A reverse tunnel's connection is gone |
| Path probably blocked | The destination does not answer, but its Node reports to this panel as online |
| GRE does not pass | The tunnel's peer does not answer, but the same server answers another way |
| Far server down | Nothing on that address answers |
| Port closed | The server refused the connection |
| Some destinations down, slow, jitter, loss | The checks themselves |

These are likely causes, not proof: an online Node shows that the server can reach this panel, not that every port is open. **Diagnose** runs the step-by-step check.

### This server's line

Every path starts with the same step: from this server to its provider's gateway. When packets are lost there, each connection looks weak although no far server is at fault. Each full round therefore sends 10 pings to the IPv4 default gateway, about a second in all, and reads the network card's byte counters around them. The last hour stays in memory. It runs only while health monitoring is on.

| Verdict | Evidence |
| --- | --- |
| Packets are lost before they leave the datacenter | The gateway lost more than 1.5% of at least 40 pings, and at least half of the far addresses lose packets too |
| Every path loses packets at the same time | Every measured far address loses more than 1.5%, in at least two different networks |

Only packets of answered checks count, so an outage is not mistaken for loss. Connections to the same address count once, and addresses inside tunnels do not count. A gateway that never answers pings is not evidence.

The page then shows one card with the measured figures and the connections it affects, instead of one loss or jitter card for each. **What can I do?** lists advice by what was measured: a port near 100 Mbit/s, 1, 2.5 or 10 Gbit/s, CPU steal of 10% or more, or a network card with one receive queue on a server with several processors. **Server → This server's line** always shows the figures. A virtual machine cannot see the host or the switch, so the card says where packets are lost, not which device loses them.

### Quality

Ping, jitter and packet loss come from the last hour of checks, and the worst of the three decides the grade:

| Grade | Ping | Jitter | Loss |
| --- | --- | --- | --- |
| Excellent | up to 80 ms | up to 8 ms | up to 0.3% |
| Good | up to 160 ms | up to 20 ms | up to 1.5% |
| Fair | up to 280 ms | up to 45 ms | up to 5% |
| Weak | more | more | more |

A ping check sends a short burst, so its jitter and loss are within one check. TCP checks have one round trip each; their jitter is the change from one check to the next. An opening packet (SYN) that had to be sent again counts as a lost packet, read from the kernel's `TCP_INFO`; the second of waiting it causes is not part of the ping or jitter. Loss is lost packets divided by sent packets. A destination that is down counts as an outage, not as loss. Jitter is left out when the other server ignores pings.

### Busy hours

An expanded row averages each hour of the day over the last seven days and names the longest stretch that is clearly slower or loses more than the rest of the day. It appears after about a day of checks and reads the stored hourly history; nothing extra is probed.

### Choices in the forms

Connection and GRE forms have a **Health and protection** section, and GRE cards a shield button with the same choices:

- When health checks are off, one switch turns them on with the current settings as the form is saved.
- **Monitor this connection** (on by default) adds or removes the owner from the `ignore` list; ignored owners are not probed and show a grey dot.
- **Automatic failover** adds a kernel forward that ends up with two or more destinations (domains count their resolved addresses) to the failover list.
- **Notify me** removes the owner from the `quiet` list; quiet owners' outages stay in the notification center but are not sent to the webhook or Telegram.
- **Safe apply** (connections) keeps the restore point taken before the change and reverts to it after 2, 5 or 10 minutes unless *Keep changes* is pressed in the banner. The broker checks every 30 seconds, reverts through the change history only if the configuration revision is still the one right after the change, and emits a `change-reverted` notification either way. The pending change survives a broker restart in `safe-change.json`.

### Failover for kernel forwards

The kernel rules select destinations without probing them. Enable monitoring and **Automatic failover** on an eligible forward to let the panel temporarily exclude failed destinations. Check the thresholds in **Protection & review** or change them in Health settings.

- The fast round defaults to 5 seconds (2–30 s). Full rounds also probe these destinations and restart the fast timer. The form shows the shorter configured interval. Thresholds count consecutive results, so probe duration and the next full round can affect elapsed time.
- After 3 consecutive failures by default, the destination leaves the distribution map. The engine retains its rules and tries to delete only that destination's tracked flows for this forward. Without the `conntrack` command, stale mappings expire naturally. A TCP client must establish a fresh connection to use another server.
- If every administratively active destination is down, the engine falls back to the active list. Draining and paused endpoints remain outside it. Health skips those endpoints. Return them to service through the connection editor.
- With [backup destinations](USER-GUIDE.md#primary-and-backup-destinations), the engine prefers primaries within that list. Backups remain monitored. Loss of one of several healthy primaries keeps backups idle. The last unavailable primary triggers takeover. When a primary completes recovery, backups stop taking new flows. Only timed assignments to ports leaving rotation are retired. This includes backup assignments on primary recovery. Healthy established flows can outlive the transition.
- The configured recovery streak (2 successes by default) ends the reported outage. With **Delay return to service** off, this also allows new flows. With the delay on, the first successful check at or after the extra wait (1–900 seconds) allows return. A failed check restarts the wait on the next success. A gap longer than twice the shorter check interval plus the 3-second probe timeout restarts it. For 2-second fast checks, a 5-second gap retains the streak and a gap over 7 seconds restarts it. A recovered endpoint may return sooner if all healthy alternatives disappear.
- Optional repeated-outage protection doubles the base delay on each confirmed down transition within 10 minutes of the preceding one. The wait caps at 900 seconds. A longer interval between confirmed outages resets the next wait to the base. The health record keeps these per-target decisions across broker restarts.
- The engine uses the saved endpoint list in `/run/gre-manager/excluded.tsv` to remap exclusions by IP and port range on a reorder, addition or weight edit. It checks the ordered list again under lock before applying a probe decision and restores the previous exclusions if apply fails. Reboot clears the runtime file. Rules can temporarily include all administratively active endpoints until the broker reconciles. Turning off monitoring restores only that active list.
- With legacy source IP affinity, removing a destination can redirect new flows for other destinations too. With [stable affinity](USER-GUIDE.md#keeping-an-exit-stable-during-maintenance), removal only reassigns buckets that belonged to the removed destination. Returning it with unchanged weights and membership restores those buckets for new flows.

Expand a **Status** row to see excluded endpoints and the earliest return time for a recovering endpoint. A cleanup receipt shows the number of tracked flows cleared, a missing tool or an incomplete cleanup. A rule error is reported separately. Each change is audited (`health-failover`). HAProxy uses its own checks. Realm has no built-in destination checks in this adapter.

### Latency history

An expanded row shows the latency history of its connection or tunnel: the average round trip as a line, a band up to the peak, and bars for failed checks, over the last hour, 24 hours, 7 days or 30 days, with the range's average, peak, jitter and loss above the chart. The last hour comes from each target's recent checks in one-minute steps; longer ranges come from the hourly rollups the monitor keeps for the retention period (30 days by default), in 1-hour, 6-hour and 1-day steps. Nothing extra is probed or stored, steps without checks stay empty rather than dropping to zero, and service targets (systemd units) have no round trip and are left out. The chart loads only when a row is expanded and refreshes every minute for the last hour, less often for longer ranges.

### Traffic by destination

Choose **Show distribution** in **Health → Status**, or open **Connections → Destinations** for the [per-destination view](USER-GUIDE.md#checking-exit-load). The snapshot combines TCP and UDP on a combined listener. Balancing-chain NAT counters count initial packets. Single-target forwards use the entrance counter. The forward hook counts bytes toward each IP and port range and bytes on the return path. The selector changes the percentage bars between new flows and two-way volume. Shares may differ because connections carry different amounts of data. A paused destination has no accept counters. Draining may retain return traffic. Replacing the owned table resets these readings. The diagnostic does not write the traffic ledger.

**Count active connections** uses a single filtered DNAT listing. It counts established TCP and all matching UDP entries, including idle ones. A wildcard listener matches addresses assigned locally. The original destination and port must match the listener and the reply source must match a configured destination and port. Interface identity is unavailable. Removing a destination removes it from this report. Drain it first to observe remaining sessions. A manual scan shares the SNAT cooldown and stops after two million input records or eight seconds.

The optional weight hint requires at least 1000 new flows, two eligible destinations, a volume share more than 12 percentage points above the eligible weight share, and flow share no more than five points below that weight share. Evidence of flows assigned outside the current group suppresses the hint. A single large transfer can explain a difference. Verify sustained demand and capacity separately before acting.

### Receive queues and capacity

The existing host sample also reads bounded per-core CPU lines from `/proc/stat` and the drop and time-squeeze columns of `/proc/net/softnet_stat`. Only the highest per-core softirq percentage and two host-wide deltas are returned. Missing baselines, queue row count changes and decreasing counters yield unavailable readings. A peak of 60% or any backlog drops add a hint. A time-squeeze indicates budget pressure and is insufficient evidence of loss. The conntrack card shows remaining slots from 70% and critical pressure from 90%. These indicators do not tune the machine.

For fixed single-port nftables targets, the browser estimates the busiest group as concurrent flows × largest eligible weight ÷ total eligible weight ÷ source count ÷ 64,512. It repeats for each single loss, honoring maintenance and preferring primaries. A recommended total uses the higher share at 80% utilization, rounded up. No spare group means no single-loss estimate. This excludes live exclusions, previous mappings, competition between listeners and skew. See [Planning source capacity](USER-GUIDE.md#planning-source-capacity).

### SNAT port pressure

For a masqueraded kernel forward, **Connections → Destinations → Check ports** performs one manual scan. It reads source translations for the selected IP family, considers TCP or UDP as configured, matches remote addresses and ports including ranges, and groups by local translated address, remote IP, actual remote port and protocol. Matching translations from other listeners also consume that group's space. The top 12 groups are ranked by tracked mappings with translated ports from 1024 to 65535. The 64,512 reference is approximate. Reservations, unobserved consumers, zones and allocation behavior can affect actual capacity. Counts include mappings waiting to expire.

The panel gives an early notice at 70%, warns at 80% and escalates at 90%. Manual checks do not send notifications or adjust routing. For alerts use the optional [Pulse watch](#pulse). The broker allows one attempt per 30 seconds across all forwards and limits the read to 8 seconds. The reader rejects scans above 2,000,000 rows or 8192 matching groups. A missing utility, failure or interrupted scan cannot produce a reassuring zero.

### Path MTU test

For a GRE link, **Test MTU** sends at most 24 ICMP echoes with Don't Fragment set (`IP_PMTUDISC_PROBE`) to the peer's inner address and finds the largest packet that gets a reply between 1200 bytes and the interface MTU. A result below the interface MTU means larger packets are dropped on the path; set the tunnel's MTU to the result on both servers. It takes a few seconds and runs only on request.

### Server pressure

**Health → Server** shows host-wide connection tracking pressure. The three event counters report changes between consecutive valid readings of `/proc/net/stat/nf_conntrack`. A dash marks the first sample, a gap in the readings or a counter reset. Zero means a valid interval with no increase. Weekly reports retain the combined event count. These counters alone cannot establish SNAT port exhaustion or identify a specific forward.

When the utility is installed, **Read conntrack totals** queries `conntrack -S` on demand. The broker sums named per-CPU fields separately from interval deltas. This remains useful on kernels without the procfs statistics file. The monitor continues to sample without running a subprocess.

| Hint | Condition |
| --- | --- |
| Idle TCP kept for days | `nf_conntrack_tcp_timeout_established` ≥ 1 day |
| Table at least 80 % full | `nf_conntrack_count / nf_conntrack_max` ≥ 0.8 |
| Packet drops | Increase in `drop` |
| Early evictions | Increase in `early_drop` |
| Failed inserts | Increase in `insert_failed` |
| Undersized hash table | limit more than 8 × `hashsize` |
| CPU steal ≥ 10 % | the provider's host is busy; outside this server's control |
| Softirq ≥ 25 % | packet processing dominates CPU |

Health sampling changes no kernel setting. Follow the hints to review the Connection tracking and Packet queues groups in [Optimization](OPTIMIZATION.md).

### Cost

A round with ten destinations opens ten short TCP connections or pings and reads a few `/proc` files; HAProxy destinations cost one stats-socket read per instance instead. Failover adds a 5-second round for the selected forwards' destinations only, and a kernel rule reapply only when a destination changes state. Inventory, which runs the Bash helper and `systemctl show`, is refreshed at most every 30 seconds. History is one bounded JSON file written every five minutes and on each status change. Probe parallelism is limited to eight and each probe times out after three seconds.

The **Status** tab can show **All**, only **Problems** (down or degraded) or only **Healthy** rows, each with its count, and searches names and addresses once there are more than five; problems are always listed first. The dashboard repeats the worst six in its **Tunnel health** card with their last 24 hours. Filtering is view-only and changes no setting.

## Maintenance plans

A plan combines one action, a scope, one trigger and optional guards. Plans run only while **Scheduled maintenance** is on; **Run now** works either way and skips the guards.

### Actions

| Action | Kernel forward (nftables/iptables) | HAProxy | Realm | GRE, FRP, rathole |
| --- | --- | --- | --- | --- |
| **Soft refresh** (no disconnect) | Reapply owned rules from saved state; established flows keep their mappings | `systemctl reload` (graceful worker reload) | not applicable, skipped | not applicable, skipped |
| **Restart** (users reconnect) | Clear only this forward's tracked flows (see below) | `systemctl restart` | `systemctl restart` | `systemctl restart` of the owned unit |
| **Reboot server** | `systemctl reboot` | | | |

A kernel forward has no process to restart, and reapplying its rules does not affect existing flows. **Restart** therefore deletes the conntrack entries that this forward DNATed to its own targets: the original destination port (and address, unless the bind is a wildcard) plus each target as the reply source. For a kernel forward this has the same effect as a reboot. Other forwards, the host's own connections and the rest of the table are untouched, and the host table is never flushed. This needs the `conntrack` tool (package `conntrack`); without it, these steps fail with a clear message and the page warns in advance.

### Triggers

- **Every day** at 1–6 local times.
- **Every few hours** (1–168 h), counted from the previous run.
- **On weekdays** at chosen times.
- **After long uptime** (reboot only): checked at chosen times, runs when uptime exceeds 1–60 days.
- **When health fails**: a check of a scoped tunnel is down, or its latency stays above a limit, for 1–120 minutes. Only the affected tunnels are acted on. Requires health monitoring.

A scheduled run that starts more than ten minutes late, for example because the panel was stopped, is recorded as missed instead of running at an unexpected time.

### Guards

| Guard | Effect |
| --- | --- |
| Time window | Interval and health plans run only between two local times; windows may wrap past midnight |
| Quiet traffic | Wait until total host traffic is below a rate, for up to 360 minutes; then skip (default) or run |
| Cooldown | Minimum minutes between two runs of the plan |
| Runs per day | 1–48, counted per local day |
| Notice | A cancellable countdown, shown on the page, before the run starts |
| Pause between items | Seconds between tunnels, so not everything drops at once |
| Minimum uptime | Reboot loop guard: no automatic reboot this soon after boot (default 30 minutes) |
| Dry run | Records what would happen without doing it |

Saving an enabled reboot plan that is not a dry run requires a second confirmation. A reboot is recorded before `systemctl reboot` is called; after the next boot the record is completed with the boot time.

### Templates

**Nightly soft refresh**, **Nightly connection reset** (04:30, once traffic is below 20 Mbps), **Auto-heal outages** (down for 3 minutes), **Fix sustained high latency** (above 400 ms for 10 minutes between 02:00 and 07:00), **Weekly reboot** (Friday 04:30 with a 5-minute notice) and **Reboot after long uptime** (7 days). Every template can be edited before saving.

### History

Each step is recorded with its plan, trigger (schedule, health or manual), target, result (done, failed, skipped, dry run, cancelled, rebooting) and message. History keeps the newest 1,000 entries; the page shows the latest 300 and filters problems.

## Boundaries

- Every action uses an existing allowlisted operation: `systemctl reload|restart` on units that pass the managed-service check, the Bash API's `kernel-refresh` and `flows-reset ID`, or `systemctl reboot`. No command, path or unit name comes from the browser.
- Each step takes the broker's mutation lock only for its own command, so a staggered plan does not block other changes.
- Plan and setting changes are revision-checked. Background runs are audited by action name.
- Agent brokers have neither feature. Demo mode simulates probes and runs and labels every record.
- Health checks measure reachability from this server, not from clients or through the client's network. A destination that accepts TCP connections can still fail for VPN clients.

Local evidence: Go unit tests for the state machine, schedules, guards and reports; a namespace test that rule refresh keeps established flows and flow reset clears only the selected forward. Long-running behavior, real reboots and provider networks still need checks on real servers; see [Operations](OPERATIONS.md#deployment-checks-still-requiring-real-hosts).

### Group drain windows

Use [Destination groups](USER-GUIDE.md#destination-groups) to schedule one drain and return for a local nftables group. The browser converts local dates to Unix seconds. The broker's existing five-second maintenance tick checks file identity, size and modification time. It loads the state on startup, change or deadline. With no pending work this adds a file metadata check and no command or network probe. The next deadline is held in memory. At most one group is processed per tick, under the broker mutation lock and the engine's writer lock with exact old rows. Scheduled transitions create normal recovery points.

A busy writer, pending Safe Apply or stopped broker can postpone a change. At restart the broker applies a drain only inside its interval and clears an expired schedule without starting it. A failed state read waits a minute. A failed group is deferred for one minute independently so another due group can return. Review broker logs and audit records if a transition is late. At end or cancellation the scheduled member is released, other manual states remain intact and normal health exclusions and backup priorities still govern eligibility. This feature does not inspect active clients or force a reset when a deadline passes.
