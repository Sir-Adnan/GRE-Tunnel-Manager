# Connect two servers

Without Nodes, **Connections → Two servers** on the entrance server creates its GRE end and the forward through it, and lists the values to enter on the foreign server; see [Tunnel to a foreign server](USER-GUIDE.md#tunnel-to-a-foreign-server).

The Nodes page can coordinate a new **GRE** tunnel or a **reverse tunnel** (Backhaul, GOST, rathole or FRP) across two servers. Choose the panel host and a remote Node, or two remote Nodes. A third management server is optional. Existing engine pages still manage the panel host only.

This feature is included in v1.3.3. Use matching release packages on Controller/Agents; v1.3.0 predates Node support. Source/offline packages can still be installed with `--package-dir`.

## Enable only where needed

1. Install/update the panel and enable its optional Controller using [NODES.md](NODES.md).
2. GRE needs nothing extra. A reverse engine that is missing on a selected server is installed during apply: the pinned, checksum-verified release from its official page, the same files **Tunnel engines** installs (the server needs `curl` and outbound HTTPS). The read-only check before apply only confirms this is possible; if the install fails, nothing else changes.
3. Opt remote Agents into the bounded operation contract:

   ```bash
   sudo gtm agent install --operations
   ```

   On a server without an Agent yet:

   ```bash
   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)" @ --agent --operations
   ```

4. Enter a fresh hidden invitation only for a new identity; upgrades preserve existing enrollment. Confirm `gtm-panel nodes operations-version` prints `1` on both sides.
5. Refresh Nodes. Select **Connect two servers → New connection**. Read-only or stale Nodes are excluded from the form.

Omitting `--operations` on a fresh Agent keeps its broker read-only. An upgrade preserves a previous explicit opt-in; it must not silently remove a live recovery worker. The panel host uses its existing local root broker and needs no Agent.

Operations-mode installation enables `gre-manager-agent-broker.service` independently at boot, with `StopWhenUnneeded=no`. Keep that service running while unconfirmed changes exist, even if the outbound Agent is stopped. A normal read-only installation retains its previous lifecycle and opens no additional listener.

To retire operation access, finish or recover active jobs first, revoke the Node in the panel, and stop its outbound Agent. Keep the broker running long enough to process outstanding leases. Converting the broker back to read-only or deleting its journal is an explicit local maintenance task after inspecting all receipts; there is no unsafe automatic downgrade switch.

## Guided setup

The **New tunnel guide** (GRE and Reverse tunnels pages) offers **Set up both servers** when two or more hub servers are online; it opens this form with the suggested method, preset and protocol chosen.

1. Choose the method on its card (GRE, Backhaul, GOST, rathole or FRP) and an optional display name. An empty name gets a generated default. Display names are metadata, separate from technical service IDs.
2. Choose two different servers. GRE needs concrete assigned addresses reachable between peers. A reverse tunnel needs only the entrance's assigned reachable address; its destination service may be on loopback and the destination needs no public listener. The workflow does not infer NAT mapping or alter provider firewall policy.
3. For GRE, choose the shared ID (1–250) and MTU. Entrance maps to the existing `iran` role, destination to `kharej`. Existing keys, interface names and internal addresses remain compatible.
4. For a reverse tunnel, choose a measured preset or any transport under *All transports*, the protocol it carries, the public and control ports and the destination service IP/port. The hub generates every secret: a shared token for each tunnel, rathole's Noise key pair (the private key goes only to the entrance) and, for rathole TLS/WSS, a self-signed certificate for a name derived from the tunnel (its key goes only to the entrance). FRP keeps its TLS and token authentication with TCP, WebSocket, QUIC or KCP; FRP's WSS gateway stays a single-server option.
   - rathole TLS and WSS are offered only here, because the certificate must reach both servers, and only on x86_64 servers (the official ARM build has neither; ARM servers are refused before anything changes).
   - Backhaul, GOST and rathole pairs need Agent 1.8.0 or newer on both servers; the form marks older Agents. FRP pairs work with older Agents.
5. Review both servers and start. Both sides preflight before creation. Entrance applies first, then destination.
6. Test the actual service path yourself, then select **Connection works — keep it** before the earliest displayed lease deadline. Local service startup is not proof of public reachability.

GRE needs protocol 47 permitted between peers. A reverse tunnel needs its selected control/public ports; QUIC, KCP and UDP transports need the control port over UDP. The workflow does not open these automatically or install default routes, host firewall policies or global tuning.

## State and failures

| State | Meaning |
| --- | --- |
| Waiting its turn | A hub job queued behind another job on the same server (see [Hub](#hub-one-entrance-several-exits)) |
| Checking servers | Validate closed settings, dependencies, assigned address, ports/IDs and current resource/state revision |
| Creating connection | Both checks passed; entrance creates before destination |
| Test and confirm | Both reported creation; each root broker still owns a five-minute confirmation lease |
| Saving confirmation | Explicit administrator confirmation is being recorded on both servers |
| Confirmed on both servers | Both brokers persisted confirmation; tunnels remain independent of the panel |
| Recovering | Request failed, expired or was cancelled; compensate known changes individually |
| Removed / no new resource retained | Each potentially changed side acknowledged safe compensation, or no apply was attempted |
| Inspection required | An interrupted create, missing receipt, changed file, failed cleanup, revoked identity or recovery timeout leaves an uncertain outcome |

Requests expire ten minutes after creation. A broker rejects an expired apply, including after reconnection, and cannot extend an expired preparation using a fresh delivery expiry. Each successfully recorded create has a five-minute lease measured on that server. The Controller starts bounded recovery if a lease expires or a side fails. A recovery attempt has a two-minute acknowledgment window; later retries require the administrator's current job revision.

Broker recovery is independent of the browser, Controller and Agent. It runs on startup and when the next lease becomes due; while idle, it avoids repeated disk scans. A busy broker, stopped service, power failure or failed system operation can delay or prevent compensation. After reboot it retries overdue known leases. This is **not** a hard real-time rollback guarantee or a distributed atomic transaction.

The root receipt is written before create. If the process dies before a verified resource fingerprint is saved, the outcome is unknown and the create is never automatically replayed. Recovery never guesses ownership from a matching name. A recorded fingerprint is compared under the shared Bash lock before confirmation or deletion. An operator edit or an existing dependency can block deletion; inspect the server instead of removing the guard.

Cancellation cannot interrupt an operation already executing in a root broker. Results arriving after cancellation do not revive an expired apply. A failed acknowledgment can be redelivered: the same request ID, stage and settings return the existing receipt, rather than a second creation. Keep system clocks synchronized; expiry is checked independently by Controller and broker.

An individual confirmation can be compensated only within the original ten-minute authorization window if the peer failed to confirm. Once that window closes, a committed resource requires local inspection/removal; a fresh rollback expiry cannot revive remote delete authority. The displayed confirmation deadline is bounded by both the root lease and the original job expiry.

## Scope and authorization

- Administrator session, exact Origin and CSRF checks protect browser writes. Job decisions require the current optimistic revision.
- The separate control listener requires active, unexpired, non-revoked mTLS identities on every work request. Only the assigned Node receives its own task and the secrets for its end.
- Protocol 1 adds the optional capability `connections.pair.v1`. Existing `inventory.read` Agents remain compatible and cannot pull work. Older Controllers reject this new capability; upgrade the Controller before opting in Agents.
- The Agent remains unprivileged. The operations broker accepts only `node-task` plus inventory/capabilities; it still rejects general service commands, arbitrary package installation, forwarding CRUD, logs and arbitrary native configuration. The only download is the pinned engine release a reverse pair needs, during apply.
- Root tasks have only prepare/apply/confirm/rollback/status stages and validated GRE and reverse-tunnel specifications. There is no executable, shell text, generic argv, file path or remote SSH endpoint.
- The local panel's broader API remains local. Remote forwarding edits and higher-level balancing groups are outside this workflow.

## Address changes

Since v1.6.0 the same job can move both ends of existing GRE tunnels after one server's address changed. It is started from **IP addresses → IP changed**, not from this tab, and appears here with the label **IP changed**. The task kind `readdress` carries only the old address, the new address and which end (`local` or `remote`); it creates and deletes nothing. The Controller offers it only to Agents reporting v1.6.0 or later and checks that the changed server already reports the new address. An older Agent that still receives it rejects it as `invalid_task`, which rolls the job back. Confirmation and rollback compare the moved GRE units' digest, so a unit edited by hand meanwhile is left for inspection. See [IP addresses](IP-ADDRESSES.md).

## Hub: one entrance, several exits

Since v1.8.0, **Nodes → Hub** shows this server with the other Nodes as its exits. For each exit it shows whether a GRE tunnel connects it to this server: both ends, one end only, or none. Matching uses the tunnel's public addresses in both inventories. **Connect** creates one paired GRE job per selected exit (up to 16) in a single request (`POST /api/nodes/batch`). Each job uses a tunnel ID that is free on this server and on that exit, and the same MTU. With a reverse engine (`kind` with `transport`, `protocol`, `local_ip` and `local_port` in the request), each exit gets its own `control_port` and `public_port` on this server instead; the dialog counts them up from the first ones and the Controller refuses a port used twice. Every job gets its own token and keys, and reverse batches need Agent 1.8.0 or newer for Backhaul, GOST and rathole. Every exit is checked first; nothing is queued if one is invalid.

A server takes part in only one unfinished job at a time, and this server is in every hub job. The jobs are therefore stored with the state **Waiting its turn** (`queued`) and start one after another. A queued job starts when both of its servers are free. It is cancelled with `node_unavailable` if a server is offline or revoked when its turn comes, and with `queue_expired` if its turn has not come after two hours. **Cancel** on a waiting job removes it without contacting either server.

Hub jobs confirm themselves once both ends report creation, so the administrator has no confirmation step. Each server still holds its five-minute lease until the confirmation is recorded. A failed job is rolled back on its own servers and does not affect the others. Check the tunnels afterwards in Health or with the far-side checks.

### MTU on both ends

**Set MTU on both ends** on a connected exit queues a `gre-mtu` job (`POST /api/nodes/mtu`). Each end receives the tunnel ID, the new MTU and the MTU the Controller saw on that end. The broker's `pair-check-mtu` refuses if the unit no longer has that MTU. Its revision covers the unit and the target MTU. `pair-apply-mtu` changes the MTU live (`ip link set`, as a local edit) and returns a digest that confirmation and rollback compare, so a unit edited by hand in between is left for inspection. An end that already has the new MTU only proves it and changes nothing. Rollback puts the old MTU back. The job confirms itself like a hub job. The Controller offers it only to Agents reporting v1.8.0 or later.

### Forward through exits

**Forward through exits** creates an ordinary kernel forward on this server (`create` with protection). Its destinations are the far inner addresses of the chosen tunnels, on the same port numbers. It uses source-IP hashing (keeps each client on one exit) or round robin. Health monitoring and failover are turned on for it, so an exit that stops answering is taken out of the set until it recovers. Nothing is created on the exits; their services must listen on the tunnel address or on all addresses.

## Tunnel Lab

Since v1.8.0 **Nodes → Lab** tries methods between this server (always the entrance) and one to four exits, measures each one and ranks them. Exits need an Agent 1.8.0+ installed with `--operations`.

1. Choose the exits and a set: *Quick* (the strongest method of each engine), *Looks like web*, *UDP-based* or *Everything*. Single methods can be added or removed; rathole WebSocket, TLS and WSS are marked *x86_64 only*.
2. **Start** runs the trials exit by exit. The route shows the method under test; **Stop** ends the run, removes the trial in progress and keeps the results so far.
3. Choose what matters most. The score (0–100) compares the working methods on the same exit with these weights:

   | Goal | Speed | Latency | Jitter | Stability | UDP loss | CPU |
   | --- | --- | --- | --- | --- | --- | --- |
   | Balanced | 35% | 15% | 5% | 25% | 10% | 10% |
   | Speed | 70% | 5% | – | 15% | 10% | – |
   | Low latency | 10% | 50% | 20% | 10% | 10% | – |
   | Stability | 10% | 5% | 15% | 45% | 25% | – |
   | Light on CPU | 25% | 5% | – | 15% | 5% | 50% |

   Scores read as *Excellent* (85+), *Good* (70–84), *Fair* (50–69) or *Weak* (under 50).

   Speed is the geometric mean of upload and download, so a method that is slow one way does not win. A method whose data stalled, that did not connect or was not built has no score. *Direct, no tunnel* is the baseline and is never recommended. Across several exits, only a method that worked on all of them can be recommended.
4. **Build** opens the Hub's connect dialog with the method, transport and ports filled in; **Set up by hand** opens Connect two servers the same way.

The Lab saves no tunnel by itself. An engine that a trial installed stays installed.

### Engine and API

`POST /api/nodes/lab` takes the exits, the candidates (any of the 28: `direct`, `gre`, or `engine:transport` such as `backhaul:tcp`, `gost:mwss`, `rathole:noise`, `frp:quic`), a GRE ID free on every server when GRE is tried, and the control port the exits dial on this server. `GET /api/nodes/lab?id=` returns the results and `POST /api/nodes/lab/cancel` stops a run. One lab runs at a time and the last four are kept in memory until the panel restarts. Ranking happens in the browser (`panel/web/src/features/lab/lab-model.ts`); the server returns raw measurements.

- **A trial is a paired job that is never confirmed.** It is prepared and applied like any pair (a missing engine is installed then), measured while both ends wait for confirmation, then rolled back. If the panel stops meanwhile, each server's lease removes its unconfirmed end. Trials run one after another; they wait while another job uses the same server and are hidden from the connection list.
- **The Agent runs a short responder** behind the path: the reverse tunnel's local service on `127.0.0.1`, the GRE inner address `10.0.ID.1`, or all addresses for the direct baseline. The request rides on the work channel with a one-time token, ends after the measurement or 90 seconds, and the Controller asks the Agent to poll every second while a job or trial is under way.
- **Measured:** first-response time, round trip, jitter, upload and download (Mbit/s per quarter second), stalls (under 256 KB or a second with nothing after data started — the pattern of direct relays from Iran), a stability score, UDP loss and round trip where the path carries UDP (GRE and engines run with *TCP + UDP*), and the CPU share of the engine on each end from its cgroup (`cpu.stat`; none for GRE and direct).
- **What it cannot tell:** a firewall on this server must let the exits reach the control port, and the direct and GRE baselines need the test port open on the exit. Such failures show as *unreachable* or a setup code, not as slow paths. Results are a short sample on the current route; repeat at another hour before deciding.

## Persistence and limits

Controller `pairs.json` stores up to 32 retained plans and individual results. It contains the generated tokens, rathole keys and certificate keys, so back it up with `controller.json` under restricted permissions. List APIs return a redacted view, never these tokens or native configuration.

Each root broker stores up to 256 private receipts in `/var/lib/gre-manager-node-operations`, protected by an exclusive process-held lock. Confirmed, rolled-back, failed and unused prepared receipts become eligible for pruning 48 hours after original request expiry. Unresolved outcomes are retained for inspection. Controller successful/rolled-back jobs have the same 48-hour minimum retention, then may be pruned when creating another job. When the 32 places are full, the oldest successful or rolled-back jobs make room for new ones (only their history is lost); jobs requiring inspection remain. Capacity exhaustion requires local journal inspection/maintenance, not silent eviction of unresolved work. Idempotency is bounded by this retention; IDs must never be reused for a new request.

One active pair job per Node avoids conflicting concurrent orchestration; hub jobs wait in the queue instead of being refused. Different Nodes can have independent jobs. Successful job records are history, not a complete live inventory; refresh Nodes or inspect local engine pages for current service state. An administrator can still change resources locally after confirmation.

Enabled Agents pull one task every five to six seconds with bounded failure backoff. Inventory remains on the 60–70 second cadence; only the latest report is retained. The browser polls pair status every two seconds only while it has active jobs and is mounted. These are control messages, not tunnel data or traffic sampling.

## Recovery checklist

Inspect `systemctl status gre-manager-agent-broker gre-manager-agent` and their journals on the affected server. Verify the exact service/interface/config paths shown for each side, network reachability, clock, engine availability and any manual edits. Root receipts contain secrets; do not paste them into issues or browser logs.

**Retry safe recovery** can redeliver compensation when a Node reconnects and its root receipt still proves ownership. An interrupted create without a saved fingerprint cannot be recovered automatically. Inspect and remove any verified owned resource through existing local manager controls; do not edit the receipt to force a successful state.

Revocation immediately prevents further work transport. It does not promise deletion of a previously committed resource. Unconfirmed leases can still expire locally, while the Controller records any unacknowledged side as requiring inspection. Never restore an old Controller/root journal while operations are active without reconciling the actual server state.
