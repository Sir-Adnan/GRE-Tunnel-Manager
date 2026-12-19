# Changelog

## v1.9.0 — Advanced traffic management and reliability

See the [upgrade and rollback notes](INSTALL.md#upgrading-to-v190) before enabling new nftables policies.

### Traffic management and operations

- Redistribute nftables source affinity with persistent seeds, equal-weight list rotation or partial stable-map swaps. Keep live mappings by default and preview changes before applying.
- Add revision-checked destination menus, protocol-scoped flow resets, manual estimates, timed TCP-verified return and drain progress. Clarify pressure warnings and shorten setup guidance in both languages.
- Extended nftables policies require a compatible reader. Before downgrade, restore a snapshot from before using these options.

- Share Quick connect across GRE and Reverse. Explain the Controller, enrollment, Agent reports and permissions before setup. Keep local manual setup and independent installation available.
- Add touch and keyboard help for destination groups, compare shared and one-time replacements, and flag changes to single-target balancing before confirmation.

- Group usage, compatibility, release notes, repository candidates, build checks and recovery in each engine's detail view. A manual check samples systemd counters once and caches the result for five minutes.
- Pin FRP 0.72.1 for amd64 and arm64. Verify managed configurations before replacing either binary. Add optional client wire protocol and loopback-only metrics to local reverse instances.
- Record a checked local rollback point for matching binary upgrades. Preserve current configurations and running processes.
- Add optional HAProxy 3.x address-based server identities for consistent source hashing. Keep the existing identity by default.
- Allow the scheduled GRE inner check to use an explicit TCP service instead of ping. The unit check stays active.

- Add optional scoped IPv4 and IPv6 echo filters, rate limits, trusted networks and kernel status to Firewall with the existing timed revert.
- Add scheduled TCP, ping, TLS, HTTP and HTTPS choices per forward, plus nftables traffic-only and hybrid observation. Existing defaults are preserved. No quality-based failover.
- Document echo suppression at either end, GRE diagnostics and UDP-only failover.

### Compatibility and fixes

- Stop installation if the packaged version command fails, even if it prints the expected version. Distinguish execution errors from version mismatches.

- Raise the Vite development dependency to 8.3.7 and refresh its locked dependencies.

- **Upgrade impact.** Stable nftables affinity now chooses the IP before its port. The first rebuild can remap new flows. The editor and failure simulator distinguish exit IP changes from port changes.
- Preserve timed assignments to eligible exits through health changes, maintenance and primary recovery. Retire only entries for ports leaving rotation.
- Isolate unavailable SNAT pools on boot, failover and refresh. Keep save checks strict, warn with the affected ID and detect recovery on address refresh.
- Include the TCP probe timeout in the recovery gap allowance so a slow peer does not keep restarting a 60-second hold on 2-second checks.

### Monitoring and previews

- Add an on-demand nftables failure simulator to connection details. Compare ordinary and stable source affinity, test multiple outages and standby takeover, and restore individual exits in a local preview.

- Make all launcher results reachable with keyboard and touch paging, restore searches after inspecting actions and link directly to Pulse, destination groups, destination details and selected settings.
- Match Persian and Arabic input across list searches. Search connection groups, protocols, port ranges and resolved destinations locally.
- Load only the selected language on entry and defer Overview and Settings until opened. Retain the current language if a switch fails.

- Add Health → Pulse in English and Persian. Compare individual paths, filter by shared group and open one destination's existing latency and loss history.
- Detect sustained changes in sampled server traffic, high conntrack use and repeated outages. Offer one optional guarded SNAT watch and suppress duplicate external warnings for ten minutes.

### Routing and capacity

- Add local nftables destination groups, one-time templates, bulk port and weight controls, shared primary and backup roles, and per-listener impact review in English and Persian.
- Apply complete group changes with one locked revision check, recovery point and optional confirmation window. Preserve group membership and scheduled drains in v7 records.
- Evaluate bounded single-destination drains from the existing broker maintenance tick. Skip expired starts, defer during Safe Apply, and isolate failed group retries. Show aggregate destination checks without new probes.

- Add optional nftables SNAT pools for 2–16 local IPv4 addresses. Validate outgoing interfaces before apply and include pool members in address replacement and portable recovery.
- Add a local SNAT calculator for normal operation and the worst single destination loss. Show early port and conntrack pressure from 70%, peak per-core softirq and receive queue changes. No new polling loop.
- Exercise translated TCP and UDP replies in isolated namespaces and add an optional five-mode, 100,000-source UDP check.

- Add a bilingual destination view for nftables with opt-in rate charts, measured shares alongside eligible weights, recent incidents and manual active connection counts.
- Make timed memory capacity configurable. Add a bounded occupancy check, capacity warnings and a confirmed single-listener clear. Default map identities remain stable.
- Preview the impact of destination edits and skip identical forwarding updates under lock, preserving counters and avoiding empty recovery points.

- Add optional timed source IP memory for weighted random and round-robin nftables forwards. Share one bounded kernel map between TCP and UDP on a combined rule. Preserve assignments on a rename, reorder or unrelated apply.
- Add primary and backup groups for nftables. Roles survive reordering, maintenance and portable recovery. Show the group counts, manual fallback warning and duration in both languages. Existing records require no migration.

- Show per-destination directional bytes and new-flow shares in Connections and Health. Keep large nftables verdict maps out of broker responses.
- Add bounded, manual SNAT pressure checks and separate cumulative conntrack event totals. No automatic routing changes.
- Compare filtered servers by CPU, memory, conntrack occupancy and GRE loss with report timestamps and stale-sample handling.

- Add opt-in stable weighted nftables affinity for full source addresses or IPv6 /64. Preview the change in hash space and per-destination shares in the editor.
- Add persistent nftables drain, pause and resume actions to the destination menu. Keep maintenance separate from temporary health exclusions. Limit flow cleanup for mapped ranges to the exact translated port.

- Add optional delayed return and bounded backoff for repeatedly failing kernel destinations. Preserve the existing immediate return after the configured recovery streak unless the delay is enabled.
- Preserve exclusions across destination edits by address and port. Reject stale probe positions under the engine lock and restore previous exclusions on apply failure.
- Include the conntrack CLI with kernel engine installs, offer a separate install on Health, warn in doctor and show targeted cleanup results in the expanded health row.
- Explain exit-IP changes in the kernel forwarding form and offer an nftables shortcut to source IP affinity. Saved strategies and forwarding rules are unchanged.
- Show the destination check interval, failure and recovery thresholds together in the protection step. Warn when the host reports that the optional `conntrack` tool is missing.
- Separate packet drops, early evictions and failed inserts on Health → Server. Mark unavailable intervals with a dash, including the first sample after a gap or counter reset.

## v1.8.1 — Servers on one page, tunnels edited on both ends, a full connection form

Updating: `sudo gtm update` on every server. The Lab with a joined server in Iran, and changing a tunnel on both servers together, need Agent 1.8.1.

### Reverse tunnels are tested and connected from abroad to Iran

- **The Lab measures reverse methods correctly.** Two faults made every Backhaul, GOST, FRP and most rathole trials fail on real servers, so only the direct path and GRE had a result. The entrance connected to the exit's port instead of the tunnel's public port, and an upload ended in a way most engines do not pass on. All 26 reverse methods now measure through their real engine in the test container. A new tunnel also gets 20 seconds to connect before it counts as failed.
- **Choose which server is in Iran.** The entrance can be this panel's server or a joined one, so a panel abroad tests and builds for the server in Iran. The panel proposes it from the tunnels you already have. Joined servers need Agent 1.8.1 for the Lab.
- **Quick connect on the Reverse tunnels page** makes both ends at once: the Iran server, one or more servers abroad, the engine, the ports. Progress shows on the page, and a failed tunnel is undone on its own.
- **A settings code for two separate panels.** The by-hand form gives one line to paste into the other server's panel; that end fills itself with the opposite role.
- **One form for a tunnel on two servers**, whether you start from the server list, the Lab or Quick connect. It proposes ports that are free on the entrance and marks one that is taken. Tunnels are named after their exit instead of `pair-37e4…`.

### Windows open in the centre, and the GRE forms are redrawn

- **Every window opens in the centre on a computer**: connection details, notifications, firewall access, adding an IP and changing one used to slide in from the side. Phones keep the bottom sheet. Connection details have room for two columns.
- **Windows move**: they rise into place and their parts follow; more content above or below fades at the edge. Reduced-motion settings turn this off.
- **Editing a GRE tunnel scrolls again**, on computers and phones. Restore review and change password had the same fault; the cause is gone for all of them.
- **The GRE forms are in order**: create, edit and add several show the two servers with the tunnel between them, then MTU and options in sections. The server's other addresses are one tap away, each error stands at its own field, and the scrollbar no longer covers the fields.
- Numbers start at the left in both languages, like ports and addresses. Window buttons share one row on phones.
- Brackets after a Latin word no longer change sides in Persian text, for example in **UDP port (same on both servers)**.

### One full connection form, known destinations and a changeable engine

- **A saved connection can change its engine**: HAProxy, Realm, nftables and iptables, in any direction, with all its destinations, their ports and shares. Changing the engine of a copy used to keep only the first destination. Name, history, quota and access rules stay too.
- **A card says what the new engine does differently**: UDP that stops, the nearest balancing method, routing rules or a PROXY header that no longer apply, and who takes a dead destination out. **Undo** brings every setting back. A pool that moves from a relay to nftables or iptables gets automatic failover; one that moves to HAProxy gets its checks.
- **A port range can move to HAProxy or Realm**: it becomes one connection per port (up to 32) in one change with one restore point. Adding ports to a saved connection works the same way; before, saving it failed. Access rules, the UFW opening and health choices apply to every part.
- **New connection opens with every setting.** The short form and the templates are gone. A saved connection opens any step directly and can be saved from each.
- **Quick pick** offers the destinations this server knows: GRE tunnels, joined servers and addresses used before. One tap adds one with its usual port; several make a pool.
- A mapped range such as `2000-2003` to `3000-3003` works on HAProxy and Realm. Mixed IPv4 and IPv6 destinations, and a range iptables cannot move, are named in the form instead of failing on save.
- On phones the current step shows its number again.

### GRE and reverse tunnels are lists like Connections, and a reverse tunnel can be edited

- **Both tunnel pages show rows like the Connections page** instead of boxes: the two servers with the wire between them, the answer time and moving packets on it, the live speed, an on/off switch, **Edit** and one menu for the rest. Search, filter by state or engine, sort, reorder; cards with swipe actions on phones. A joined server appears by its name.
- **A reverse tunnel can be edited**: engine, transport, protocol, addresses, ports, service and token. The review lists only what changes, with the old value beside the new one, and says when the other server needs the same change. Its name and this server's role stay.
- **A change that does not start undoes itself.** The tunnel's files are copied first; if the new settings fail, the previous tunnel runs again within seconds. A tunnel that was off stays off.
- **Duplicate** starts a new reverse tunnel from an existing one, with its own name and token.
- **Restore points for reverse tunnels**, as GRE has them: the newest 60 copies from before an edit, delete, IP change or restore. They bring back a deleted tunnel with its keys.
- **The other server's settings stay available.** Every tunnel's details have **Other server**: the code for a reverse tunnel (now with the Noise key, which had to be copied by hand) and the matching values for GRE. The code also updates an existing tunnel when pasted into its edit form.
- **Tunnel details** show speed, health, usage, the connections that ride on a GRE tunnel, and its quality, MTU and fault tests in one window.
- A tunnel whose own address left this server says so, and so does one that will not start after a reboot.
- The network map and Health open the tunnel itself instead of the whole list.
- Broker: `reverse-settings`, `reverse-peer`, `reverse-history` (reads), `reverse-update`, `reverse-restore`. Engine: `reverse-update ID REVISION`, `reverse-restore POINT`; `reverse-delete` and IP changes save a copy first.

### One list for the tunnels between servers, edited on both ends

- **The Hub and Connect two servers are one list now**: *Tunnels between servers*. Every tunnel between this panel's servers is a row with both servers, the wire, the answer time and the live speed, also when it was made by hand or runs between two other servers. Old addresses of both tabs open it.
- **Edit changes both servers together.** Addresses and MTU of a GRE tunnel; engine, transport, protocol, ports and service of a reverse tunnel; the name both servers show. The review lists only what changes. If one server refuses, or the new settings do not start, both go back to what they were. Until now a change on one server cut the tunnel until the other one was changed by hand.
- **The switch and Delete reach both servers** too. Each server keeps a copy for its restore points.
- **A tunnel that only one server has is named**, and **Complete** makes the missing end again. Differing MTUs, an end that is off, a lost address and an offline server are named as well.
- **Reverse tunnels are made here like GRE**, for one exit or several at once. Servers without a tunnel are offered together.
- **Servers are rows** with CPU and memory, their tunnels and connections, and what they need: an old Agent, or one that only reports. Search, filter, sort, reorder, **rename**, the Agent's update command, and details with the server's tunnels, connections, checks and traffic. Cut-off servers are hidden unless asked for.
- **Add server** takes one server or up to 16 with the same command.
- A failed change says why and on which server; before, the reason disappeared once the change was undone. **Tools → Changes on both servers** keeps the latest ones.
- A GRE tunnel made for two servers is named after its exit on both, instead of `GRE 7`.
- Changes need Agent 1.8.1 on both servers; with 1.8.0 only the MTU can be changed from here. API: `POST /api/nodes/link`, `POST /api/nodes/rename`. Engine: `pair-check-link`, `pair-apply-link`, `pair-verify-link`, `pair-undo-link`, `pair-name`.

### A usage list you can arrange, and clear details and settings

- **The usage list works like the Connections page.** **Reorder** is here too and saves the same order. Filter by **On**, **Off** or **Removed** and by kind; group by kind, status, customer, exit server or GRE tunnel, or not at all; sort by your order, name, usage or quota. Every section shows what it moved this cycle. Phones have all of it in one sheet.
- **On, off and removed look different.** A connection that is off keeps its row in quiet gray with **Off** in place of its speed. Removed connections have a filter of their own, with the time they were last seen. They keep their **name, engine and port**; before, only a technical ID was left. This starts with the first sample after the update, so connections removed earlier still show their ID.
- **Details & history shows one connection at a time**: a searchable list beside it on wide screens, a selector with previous and next on narrower ones. Usage this cycle stands next to its quota and forecast, the chart splits received and sent over an hour, a day, a week or a month, and finished cycles are listed with their length, daily average and cost.
- **Traffic collection asks four short questions**: on or off, what is counted, how often and how long, and the price. **Save** and **Discard** appear only when something changed.

### One order for every page and device

- **The order you set is the order everywhere.** The connections' custom order now also applies to the Overview (connections, health and the network map), Health, Traffic usage, the exit-server view, the firewall list and the command palette. Before, only the Connections page used it. A page that is open on another device follows within a minute, or as soon as you return to it.
- **GRE tunnels, reverse tunnels and Nodes have Reorder too**, with the same numbered list, **Save order** and **Undo**.
- **The dashboard layout is shared** by all devices instead of kept in one browser. The first browser that opens the Overview after the update hands over the layout it had.
- **Backups keep all of it**: the order of every list and the dashboard layout come back with **panel settings**, which a restore selects by default.
- Health no longer moves slow paths to the top of its list, which changed the order all the time; **Fix these first** above it still shows the worst first. The Overview's health card always includes a path with a problem.
- Traffic usage opens in your order; sorting by a column never changes it.

### Routes line up, and an entrance says where it listens

- **On phones every connection has the same shape**: equal heights, equally wide speed capsules, and one start and end edge for the pencil, the protocol, the ping and the copy icon. A connection that is turned off keeps that shape in quiet gray, and the line about its destinations no longer breaks in two.
- **Every route has the same columns** on the Overview and in the Connections table, whether the connection is up, weak, down or turned off and whatever the length of its address. Destination addresses no longer break before their port.
- **An entrance on every address says All IPs** under its port. Before, only `:443` was shown, as if an address was missing. A long list of ports shows the first ones and how many follow; the side panel lists them all.

### Health names the server's own line, and Diagnose counts packets

- **One card instead of one per connection.** When packets are lost between this server and its provider, every connection looked weak and no card said why. Health now pings the provider's gateway in each round and, when that step loses packets, shows **This server's line** with the measured loss and speed, the connections it affects and what to do. **Needs attention** on the Overview has one item for it too. See [This server's line](HEALTH-AND-MAINTENANCE.md#this-servers-line).
- **Diagnose agrees with Health.** It also counts lost packets to the destinations and to the gateway, and adds the last hour's loss and jitter. Before, one answered check was enough for "everything is fine".
- **A lost opening packet counts as loss.** TCP checks used to report it as a ping of a second or more, which looked like jitter and could mark a healthy path as slow.
- Loss is now lost packets divided by sent packets, not the average of each check's percentage.

## v1.8.0 — One entrance with several exits, GRE options, DNS suggestions and encryption, Health and Traffic by kind

### Ping colors, a chart behind every speed, a busy-server warning and your own dashboard

- **The ping has a color**: green is good, amber is slow (the path's grade is fair or weak, or its answer is above the slow limit) and red is no answer. The quality bars and the number share it, and the state is also in words for screen readers.
- **Selecting a live speed opens its chart.** The capsule on a connection, its speed in the table and in the Traffic list open the last minute of that connection: both directions now, average and peak, and a button to its usage. A small window on a computer, a bottom sheet on a phone.
- **Idle connections step back.** Below 1 kbit/s the capsule and its line lose their color and weight, so connections with traffic stand out.
- **The server warns when it stays busy.** When the average CPU, memory or disk use over five minutes reaches 90 percent, **Needs attention** lists it and one notification goes out; another follows when it is back to normal. A short spike says nothing. The three limits and the time are in **Health → Settings**, 0 turns one off, and the check needs health monitoring. **Health → Server** also shows memory and disk use.
- **Arrange the dashboard**: the new button beside **Auto-refresh** (also in Ctrl K) moves sections by dragging or with arrows and hides the ones you do not need, with the page changing behind the window. **Needs attention** can be moved but not hidden. The choice is kept in the browser.
- An open page asks for the firewall report every five minutes instead of every minute, and at once after a change.
- **Go 1.27.5:** the build toolchain moves from 1.27.4 to fix four issues in the standard library that the vulnerability check reported for the panel (among them GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http`).
- Documentation: panel removal and retiring old installations are one page, and releases before v1.6.0 moved to their own file.

### A new route line, engines page and phone layout

- **The route of a connection is redrawn** as two stops on a line: entrance and destination. On phones the two addresses stand under the connection's name, joined by a vertical line; the received and sent speed hang from it in one capsule, with the ping and its quality bars beside it. Dots move only with measured traffic, in its real direction and faster with more of it; a blocked path is a cut, dashed line. The same line is on the cards, the table, the Overview and the side panel.
- **The Overview is rearranged**: server activity (CPU, memory, network) moves up beside the network map, and directly under the figures on phones, with rings, peaks and trends. What needs attention follows it. The four figures have small drawings: the state of every service, the last 24 hours and the list of problems.
- **Live readings update every second** by default (2 seconds before). The pace and a pause button are on the server activity and live traffic cards, and shared between them. "Last minute" covers a minute at each pace.
- **Live speeds look the same everywhere**: one capsule with received and sent, on connections, the side panel, exit servers, the map on phones and the Traffic page.
- **Several destinations** show one dot each, colored by its own health check, and open a list with every address, its state, answer time and share. One that failover took out reads *Set aside*.
- **Connection cards on phones** have the switch at the top and named **Edit** and **Details** buttons at the bottom. Search, one filter button and one menu replace the row of controls.
- **Tunnel engines** are in two groups, ready and installable, with one **Install** button each and **Install all**.
- **Every phone fits**, from 280 px wide: sizes follow the screen's width smoothly instead of in steps, also on phones whose system display size is enlarged. **Tablets** choose columns by the space left beside the menu, so the network map, tunnel cards and settings tabs are no longer cut.
- The short connection form has even spacing between its sections. Latin names that do not fit in Persian lose their end, not their start.
- Network map dots now follow the traffic: what users send leaves this server for the far one.
- Small colored text (the bell's count, step numbers, chips) reads at WCAG AA in all five presets, light and dark.

### Traffic over time, a short connection form and a side panel

- **Traffic usage opens with what moves now**: both speeds, the peak of the last minute and one chart that fills its card from the first seconds; pointing at it reads the exact speeds of a moment. **Busiest now** ranks five connections with both directions and their share of everything.
- **Traffic over time**: one chart for the last hour, 24 hours, 7 days or 30 days, colored by connection and compared with the period before. Choosing a connection in the legend shows it alone, in the chart and in the list. The same numbers are available as a table. An unusual jump in one connection is pointed out under the chart.
- **Quotas say when they fill.** Every quota stands on one card, the fullest first, with its daily pace and the expected day. Notifications go out at 80, 95 and 100 percent of a quota, once each per cycle.
- **Customers** tab: connections with the same customer label added up, with a copyable report. An optional price per GiB shows the cost beside totals.
- **A calmer usage list**: name, speed now, usage this cycle and quota in one line each; one bar splits received and sent. Columns sort by name, usage or quota.
- **Short connection form**: a new connection asks for ports and destination; everything else keeps recommended values until **All settings** is opened. The form checks while you type whether the ports are free and who has them, tries the destination when you leave its field, and warns before a forward takes the SSH port. **Test before saving** repeats everything and lists the answers; it never blocks the save. Reverse tunnel forms check their ports the same way.
- **Connection side panel**: selecting a connection opens speed, health, usage and firewall beside the list, with arrows to the next one. Phones show it as a bottom sheet.
- **Connections by exit server**: the list can stand under the server each connection leaves for, directly or through a GRE tunnel, with the live speed of each server.
- **New sign-in page** with the server's name, a show-password button, a Caps Lock note and a calm network backdrop.
- Motion throughout uses the browser's own animation engine, with no added library, and stops under reduced motion.

### Live network map, a clearer Health page and one-click setup

- **Network map** on the Overview: this server, every server it reaches and each path between them (direct, GRE tunnel, reverse tunnel), colored by state, with ping, quality and live speed. Packets on the lines move only with real traffic, and faster with more of it. Phones show the same map as cards on a rail.
- **Health opens with one sentence** ("5 of 6 healthy; Reality pool is slow or partly down"), when the last check ran and the average quality. **Fix these first** follows: each problem with its likely cause and a button that opens the place to fix it.
- **Likely causes** tell apart a missing engine, a stopped service, this server's firewall, a tunnel under the forward, a closed port, a far server that is down and a **blocked path**: a server that a Node reports online but that does not answer from here.
- **One time axis** for every path, over 24 hours or 30 days, so a problem that hit several at once stands in one column.
- **Quality**: ping, jitter and packet loss as one grade (Excellent, Good, Fair, Weak). Pings send a small burst per check. An opened row also shows **Busy hours**: when in the day the path is slower, from its last week.
- **Reverse tunnels are measured end to end.** The monitor reads the tunnel's own TCP connection from the kernel: whether the other server is connected, from which address, and its round trip. QUIC, KCP and UDP transports have no such connection and show only their service state.
- **Recommended features in one click** on the Overview: health checks, traffic usage and daily backups. What is already on keeps its settings. `install.sh --features recommended` (also a question in the installer) does the same at install time.
- The **Get started** card becomes a thin strip once more than half is done.
- **Needs attention** also lists failing health checks and connections the firewall blocks, and the Overview's connection list now shows the same state colors as the Connections page.
- The browser's **Back** button closes the open window (a form, a sheet or the phone menu) instead of leaving the page. Unsaved changes are confirmed first.

### Backup and restore in one step

- A restore now **brings the server back up**: it installs the engines that are missing, then starts GRE tunnels, reverse tunnels and forwards in that order, checks each one and continues traffic collection. Items that were off stay off. It is on by default; switch it off to restore everything turned off, as before.
- **Live progress** per stage and per item, with the reason of each failure. One failure never stops the rest, **Try failed items again** repeats only those, and closing the page does not stop the work.
- **New server, new address:** the review finds the old server's own addresses and interfaces that do not exist here and fills in a suggestion. Peer and destination addresses are separate.
- Backups also hold the on/off state and the **panel settings**: health monitoring, alert channels, maintenance plans, the snapshot schedule and the list order. Older backup files still open; releases before v1.8.0 cannot read new ones.
- Restore directly from a **snapshot on the server**, without downloading it or typing a password.
- `gtm backup [FILE]`, `gtm restore FILE` and `install.sh --restore FILE`: a new server goes from empty to running with one command. The password comes from a hidden prompt or an environment variable.
- **Fixed: HAProxy forwards did not start after a server reboot.** Their socket directory in `/run` was only created when a forward was saved, so after a reboot they kept failing until the next change. The boot service now creates it; updating the panel installs the fix. Present since v1.3.0.
- Fixed: garbled arrows in the backup's item summaries, and installing more than six engines in one request being refused although there are eight.

### DNS

- **Suggestion for this server** (Optimization → DNS): the role comes from the GRE tunnels (or you choose Iran / abroad); **Test and suggest** tests every preset from the server and selects providers with correct answers. Abroad: the two fastest international ones, encrypted. In Iran: an international one for complete answers with an Iranian backup for when international links are cut, unencrypted because port 853 is often blocked. You review it, then apply.
- **Answer check** beside the speed test: each resolver must return the fixed root-server addresses and *does not exist* for a random name; providers that change answers are marked and never suggested, and *Fastest* only goes to correct ones.
- **Backup provider:** a second preset after the first, two servers each (one per family with IPv6).
- **Encrypted DNS (DNS-over-TLS)** on systemd-resolved: *Off*, *When available* or *Required* (each server with its certificate name, from the preset or typed as `ADDRESS#name`). After apply a lookup must succeed, or the previous DNS is restored. *Off* now writes `DNSOverTLS=no` explicitly.
- **Domain destinations follow the TTL:** the default refresh is now when the answer expires (its TTL, read with `dig`/`kdig` when installed, kept within 1–15 minutes; 5 while unknown). A fixed 1–60 minute interval still overrides it; the form shows the current TTL interval. TTLs live in a new `dns-ttl.tsv`; `dns-cache.tsv` is unchanged.

### Servers, hub and one-line enrollment

- The HTTP badge is gone from the sidebar of every page. The server menu shows the connection on demand with a **Set up HTTPS** link; the warning stays where it matters: sign-in, Settings → Security, the Get started checklist and dialogs that show a secret.
- **Add server** and **Hub → Add servers** give one line to paste on the other server: it installs the Agent and enrolls it with the code inside. The code travels in `GTM_ENROLL_CODE` (never a process argument) and the line starts with a space to stay out of the shell history. Options choose `--operations` (on by default; always on for hub exits) and `--traffic`; **Enter the code by hand instead** keeps the old prompt, which older releases still use.
- Numbered setup steps on the Nodes tab (until another server joins), in the Nodes guide and on the Hub tab (until the first exit is connected); each step checks off by itself.
- The Nodes tabs look like the tabs on other pages. Persian copy on these pages is rewritten and uses one set of terms (ایجنت, کد اتصال, سرور); GRE roles read «خارج / سمت A» and «ایران / سمت B» in Persian, and GRE cards show the role label instead of the raw value.

### Auto-refresh, route view and link quality

- One **Auto-refresh** control on the Overview, Traffic usage and Health pages: live rates every 1, 2, 5 or 15 seconds; usage and health *Auto* (the server cadence) or every 5 or 15 minutes; *Off* and *Refresh now*. The choice is kept in the browser and shared between pages, and a page never asks faster than the server produces data.
- **Group by → Route** in Health and Traffic usage lists each GRE tunnel with the forwards that ride on it, then the direct items.
- GRE tunnel cards show **link quality** from Health: latency, recent checks, 24-hour uptime and one bar per hour.

### Persian text and phone sizes

- Persian help and labels no longer scramble addresses and commands: every Latin run (an IP such as `10.0.ID.0`, `/30`, a path, a command) is isolated automatically, and copying it still gives clean text for a shell.
- Values in Persian cards line up under their labels (GRE inner network, interface, paths, route maps, IP moves); an unset MTU reads *Default* instead of a dash.
- Phones get a calmer scale: headings that shrink smoothly, a tighter page frame, and *Traffic* as the bottom-bar label. Wide desktops use up to 1600 px.
- Persian wording is consistent: one spelling for the ezafe (هٔ) and *آی‌پی* for addresses.

### Scenario options for GRE

- **Return route for the client IP** (engine `gre-options`, opt-in per tunnel): replies from the tunnel's inner addresses go back through the tunnel (policy rule and table 5200+ID, IPv4 and IPv6), so a kernel forward with **Preserve client IP** on the other server works and services see the real client address. Docker services with published ports are not covered.
- **GRE over UDP (FOU)**, opt-in per tunnel: the tunnel travels inside UDP on one port for paths that block or slow protocol 47. IPv4 only, MTU up to 1464, one port per tunnel, the same port on both servers. Plain GRE stays the default and existing tunnels are unchanged.
- Both options are written into the tunnel's own unit, shown on its card, kept by restore points, portable backups and recovery (a new `O` row), and refused with a clear reason (IPv6, MTU, a port another tunnel uses). The forward form explains the return route when **Preserve client IP** is chosen.
- **Optimization → Relay abroad:** a fourth goal for an entrance in Iran that relays many users abroad, combining the Many users queues and port range with the Low latency extras.

### Health and Traffic by kind

- Health and Traffic usage list forwards, GRE tunnels and reverse tunnels in their own sections instead of one mixed list. Each section has an icon, a count, a one-line explanation and its own summary: how many are up on Health, the cycle total on Traffic.
- GRE tunnels say on the page that forwards ride on them, so their traffic is not added to the totals. Usage kept for removed connections moves behind **Show removed** at the end of the list.
- Traffic filters by kind (all, forwards, GRE tunnels, reverse tunnels) with counts instead of by engine; long sections show 20 rows and a **Show all** button instead of pages.
- The Health status list is one surface per kind with dividers, a colored edge on rows that need attention and slimmer hour bars. The weekly report groups its rows under kind headings, and the dashboard's health list marks each row's kind with an icon.
- The connections-up tile splits its count by kind (for example "Forwards 3/4 · GRE tunnels 1/1"). Tiles that need attention tint their icon and value instead of glowing a frame. On phones, a health row's name gets the room its mini chart used.

### Interface refresh

- Page titles show what the page is for in a lead line under the title on tablets and computers.
- Health monitoring beside a connection's status is a small pulse icon instead of a second colored dot, which read as a conflicting status.
- Quieter table headings, a tinted current page in the sidebar, primary buttons with depth, a faint accent wash behind the page and a slimmer demo note. Every color still comes from the selected preset.
- Live trends draw their full track from the first samples instead of a short stray line, and destinations on the overview no longer wrap inside their chip at common widths.
- Settings tabs stay on one line on computers, and a broken class name in the shared tab style was fixed.

### Hub: one entrance, several exits

- **Nodes → Hub** shows this server with the other Nodes as exits and the GRE tunnel state of each (both ends, one end, none), MTU, far-side latency and Agent version.
- **One invitation for several servers:** `POST /api/nodes/invitations` accepts `uses` (1–16, valid 30 minutes). Servers enrolled with it are numbered until their first report names them after their hostname.
- **Connect several exits at once** (`POST /api/nodes/batch`): one paired GRE job per exit, with IDs free on both servers. The jobs wait in a new `queued` state while their servers are busy, run one after another and confirm themselves once both ends exist. A queued job is cancelled if a server is unavailable when its turn comes or after two hours.
- **MTU on both ends** (`POST /api/nodes/mtu`): a new paired task kind `gre-mtu` and broker operations `pair-check-mtu` / `pair-apply-mtu`. It changes the MTU live on both ends, proves each step with a unit digest and rolls back to the old MTU. Needs v1.8.0 Agents.
- **Forward through exits:** a kernel forward from this server to the chosen exits' inner addresses with health failover, in one dialog.
- A full pair journal now drops its oldest finished jobs instead of refusing new ones. The demo panel includes simulated exit servers.

### GRE tunnels can be managed after creation

- **Edit tunnel:** display name, either public IP and MTU (engine `gre-update`). The unit is rewritten line by line, so tunnels from older releases keep everything else; a new MTU is applied live with `ip link set`, new IPs restart the tunnel, and a tunnel that does not come back is put back as it was.
- **Turn off / Turn on:** `systemctl disable --now` / `enable --now`, so a turned-off tunnel stays off after a reboot. Cards show the boot state (`UnitFileState`).
- **Restore points for GRE:** before an edit, delete, IP change or restore, the unit is saved under `backups/gre/` with its display name (newest 60). The GRE page lists them (`gre-history`, `GET /api/gre/history`) and **Restore** (`gre-restore`) recreates a deleted tunnel or replaces a changed one after saving it.
- **Custom inner network:** an optional private /30 instead of `10.0.ID.0/30`, checked against other tunnels and this server's addresses. Diagnosis, the delete guard, tunnel probes, portable backups and recovery read the inner network from the unit. Paired creation through Nodes keeps the default, because older Agents would ignore it.
- **Add several:** up to 32 tunnels in one operation (`gre-create-many`), every row checked before the first is created, each reported as done or failed.
- **Dependent forwards** are counted on each card and listed before turning a tunnel off or deleting it; a delete the engine would refuse is disabled in the dialog.
- **Use tested MTU:** the Health MTU test offers to set the measured path MTU on the tunnel.
- **Fixed:** an IP change (`address-replace`, paired `readdress`) dropped the tunnel's display name, which was bound to the old unit; names now move with the rewritten unit. The create form suggests the next free tunnel ID.

### Reverse tunnels for paths that cut upload from Iran

- **Backhaul is a new reverse engine** (pinned 0.7.2, official binary, checksum-verified for amd64 and arm64). Reverse tunnels → Backhaul has three presets — *Fastest (TCP)*, *Many connections (TCP mux)*, *Looks like HTTPS (WSS mux)* — and every transport under **Transport**: TCP, TCP mux, WebSocket, WS mux, WSS, WSS mux and UDP. The form offers only the protocols a transport carries (TCP + UDP on `tcp`, UDP on `udp`, TCP on the rest) and sets the destination service on the entrance. Configs always write `skip_optz = true`, `sniffer = false` and `web_port = 0`, so Backhaul never changes host sysctls or opens a status port. A WSS entrance creates its own certificate (mode 600). Install, version check and update, listener inventory, configuration view with the token masked, IP moves, encrypted backup and restore (paused, as for other reverse tunnels) and removal of failed units all include it. Measured Germany → Iran through the tunnel: TCP 237 Mbit/s, TCP mux 212, WSS mux 140, WebSocket 102.
- **GOST is a new reverse engine** (pinned 3.3.3, MIT, checksum-verified for amd64 and arm64). The entrance runs a relay that accepts BIND only with the shared token; the destination binds the public port through it and forwards to its target. Presets *Fastest (TCP)*, *Looks like HTTPS (WSS mux)* and *Looks like an API (gRPC)*; every transport — TCP, TLS, mTLS, WebSocket, WS mux, WSS, WSS mux, gRPC, HTTP/2, KCP and QUIC — carries TCP, UDP or both. For TCP services the relay refuses CONNECT to anything but its public address, so it is not an open proxy. No API, metrics or profiling listener is written. Install, version check and update, listener inventory, configuration view with the token masked, IP moves, encrypted backup and restore and removal of failed units include it. Measured Germany → Iran: TCP 243 Mbit/s, WSS mux 318, mTLS 168, gRPC 149; on that path QUIC did not connect and KCP was very slow although UDP passed. Limitation: the token is per entrance, not per port, so a holder could bind other free ports there.
- **rathole: plain WebSocket transport** where the installed build has it (the official x86_64 build; the ARM build has Noise and plain TCP only, and the form refuses WebSocket there). Measured Netherlands → Iran: WebSocket 161 Mbit/s, plain TCP 128.
- **Every reverse engine from the hub.** **Nodes → Connect two servers** now builds Backhaul, GOST, rathole and FRP tunnels as well as GRE: choose the method on cards, the two servers, a measured preset or any transport, and the ports; the hub writes both ends. It makes every secret itself (a fresh token; rathole's Noise key pair, the private half only on the entrance) and runs the same prepare, apply, confirm and rollback stages as paired GRE (`pair-check-reverse` and `pair-apply-reverse`; FRP keeps its own operations). A server without the engine installs the pinned, checksum-verified release during apply; the read-only check only confirms it can (architecture, `curl`). Reverse pairs need Agent 1.8.0 or newer on both servers; older Agents are marked on the form. The review step shows the route with both servers, every value and what will be installed.
- **Several exits with a reverse engine.** **Nodes → Hub → Connect N servers** now offers Backhaul, GOST, rathole and FRP beside GRE, with the same method cards and transports as Connect two servers. Each exit takes its own control and public port on this server, counted up from the first ones; jobs still run one after another and confirm themselves.
- **Tunnel Lab page.** **Nodes → Lab** (also **Find the best method** on the Hub and *Tunnel Lab* in the command palette) tests methods between this server and up to four exits for real. Choose a set (*Quick*, *Looks like web*, *UDP-based*, *Everything*) or single methods; a live route shows which exit and method is under test, with progress, time left and **Stop**. Every result has a score out of 100 in a ring, a word and a color for its grade (*Excellent*, *Good*, *Fair*, *Weak*, or *Stalls* and *No connection*), and its upload and download by name; a trophy marks the best method of each server. On phones the table becomes one card per method. Results rank by what matters to you — balanced, speed, low latency, stability or light on CPU — per server or across all of them, with the speed curve and every measured value one tap away. **Build** creates the recommended tunnel on the tested exits with its transport and ports filled in; **Set up by hand** opens Connect two servers with the same values.
- **Tunnel Lab engine.** `POST /api/nodes/lab` tries any of the 28 methods (direct, GRE and each engine transport) between this server and one to four exits. Each trial is a paired job that is never confirmed: measured, then rolled back, and removed by its lease if the panel stops. It measures first response, round trip, jitter, upload and download with stall detection, stability, UDP loss and the engine's CPU on both ends. The Agent's responder and faster polling ride on the work channel (Agent 1.8.0+).
- **rathole TLS and WSS through the hub** (official x86_64 build only; ARM servers are refused before anything changes). The controller makes a self-signed ECDSA P-256 certificate for a DNS name derived from the tunnel name (not an IP, so an IP move keeps it valid) and sends the certificate to both ends and the key only to the entrance. The entrance stores `ID.crt`, `ID.key` and `ID.p12` (mode 600, PKCS#12 with AES-256 and a SHA-256 MAC, password = the token); the destination trusts only that certificate. Backups, restore, configuration view (the PKCS#12 password masked) and removal include the files. These transports are offered only for two-server setups, because the certificate must reach the other server.
- **The guide can set up both servers.** When two or more hub servers are online, **Set up both servers** in the New tunnel guide opens Connect two servers with the suggested method, preset and protocol already chosen.
- **New tunnel guide.** **Guide me** on the GRE and Reverse tunnels pages (and *New tunnel guide* in the command palette) asks for the situation — link two servers, GRE is blocked, upload from Iran stalls, plain TCP is filtered, many short connections, UDP traffic, real client IP needed — and suggests the method that fits, best measured first, with alternatives. It opens the two-server GRE setup or a reverse form already filled in; it changes nothing by itself.
- **A new reverse tunnel form.** Four titled sections: engine cards with what each is good at and a one-click install when it is missing; the measured presets first, every transport under *All transports* and the protocol the transport can carry; this server's role, ports and a token generated in advance; and the service where the engine sets it here. Presets and transports stay in step, and a protocol chosen by the operator is kept unless the preset is defined by it (rathole). The review adds **On the other server** with the opposite role and every shared value, ready to copy. The dialog title is translated, the token's copy button says *Copy token*, and reverse cards show the engine name and the role in the reader's language.
- **Motion and phone polish across the panel.** Motion now uses shared durations and one easing; tabs and segmented switches slide their highlight, re-ranked lists move to their new place, and details open smoothly. All of it stops under reduced motion. On phones every button keeps a 36 px touch height even when it has a tooltip or menu (those had shrunk to about 26 px), the main action of a page fills the row, long tile captions wrap instead of being cut, and *Connections* fits the bottom bar. Cut server and connection names now lose their end, not their start, in Persian.
- **One card picker.** MTU presets, engines, presets, transports, roles and the guide share `OptionCards`, so every choice looks and behaves the same, with columns that follow the available width.
- **FRP: TCP + UDP on one public port.** The destination writes a TCP proxy and a UDP proxy (`NAME-udp`); only the TCP one joins a destination group and its checks. Backups and restores recognize the pair.
- **rathole: plain TCP transport.** Reverse tunnels → rathole now offers *Noise NK · encrypted* (the default, unchanged) and *Plain TCP · faster*. Plain TCP needs no key exchange and, measured between Iran and Germany, carried about twice the traffic per CPU of Noise (16 streams: about 2.2 Gbit/s each way with 9 MB of RAM on the entrance). It does not encrypt the tunnel, so the form says to choose it only for traffic that is already encrypted. Both servers must use the same transport. Existing instances, backups and older callers that send `tcp` or `-` keep Noise; restore, listener inventory and configuration projection recognize the plain form, and a plain UDP-only service is no longer counted as TCP and UDP.
- **Measured guidance** in [Performance](PERFORMANCE.md#measured-on-iran-to-europe-paths) and [Scenarios](SCENARIOS.md#upload-from-iran-is-cut-on-direct-tunnels): on the tested routes every *direct* TCP relay from Iran (Realm, GOST, chisel, wstunnel; plain, TLS, WebSocket or gRPC, port 443 included) stalled after 40–100 KB of upload, UDP transports (QUIC, KCP, Hysteria 2, FOU, VXLAN) lost most packets and IPIP was blocked, while GRE and *reverse* tunnels (the foreign server dials Iran) were unaffected.

### GRE MTU chosen from measurements

- **One MTU field in every form.** Create tunnel, Add several, Edit tunnel, the two-server wizard, server pairing, hub Connect and hub Set MTU share the same control:
  - four measured choices as cards: *Recommended 1430*, *Safe 1400*, *Maximum* and *Compatibility 1280*;
  - a custom value in bytes;
  - a scale that marks the best measured band (1400–1460) and where the value sits;
  - a note that warns below or above the band.
- **Limits follow the link.** *Maximum* follows the link: 1472 for keyed GRE over IPv4, 1452 for IPv6, 1464 once GRE over UDP is on. Edit dialogs mark the tunnel's *Current* MTU. Hub Set MTU offers the Health test's measured value as a one-click choice.
- **Defaults.** New tunnels from every form now start at 1430; Add several, hub Connect and Edit used to start at 1400.
- **Create tunnel.** The GRE form no longer shows a separate profile select; the built-in GRE presets were renamed to match (Recommended, Safe, Compatibility).
- **Measurements.** The numbers come from a nine-size sweep between Iran and Germany, now in [Performance](PERFORMANCE.md#gre-mtu):
  - 1280 was about 15% slower than 1400–1460;
  - sizes inside that band were within run-to-run noise;
  - 1472 gained nothing.

  The earlier "1476" result was keyed GRE limited to 1472.

### Fixes

- Removing a GOST reverse tunnel checked for a `.toml` configuration and refused with *not found*; it now looks for the `.yaml` file GOST uses.
- Removing the last network-card setting in **Optimization** stops and disables `gre-manager-optimize.service` before deleting its file, so systemd no longer keeps a *not-found active* unit.
- `gre-manager-forwarding.service` is written atomically with mode 644 like the other units; the engine's umask 077 made it 600.
- A tunnel, forward, reverse connection or extra address whose service had failed before it was removed no longer stays listed as *not-found failed*, which marked the whole server degraded in `systemctl status`. After each removal the engine clears that state for the manager's own unit names only; running units and units that still have a file are untouched. An older leftover clears on the next removal, or now with `systemctl reset-failed gtm-F000009.service` (the name `systemctl --failed` shows).

### Documentation

- **Scenarios** ([English](SCENARIOS.md), [فارسی](fa/SCENARIOS.md)): which setup fits, from one foreign server to a hub, blocked GRE, the real client IP, reverse tunnels and domain destinations, each with the panel steps.
- Four short pages joined the guides they belong to: kernel and userspace into [Performance](PERFORMANCE.md#where-packets-are-processed), engine maintenance into [Engines](ENGINE-CAPABILITIES.md#checking-and-updating-engine-versions), Realm profiles into [Setup presets](CONNECTION-PROFILES.md#realm-extended-profiles) and remote summaries into [Traffic accounting](TRAFFIC-ACCOUNTING.md#remote-summaries-from-agents). Mentions of the terminal menus removed in v1.6.0 are gone.
- The review archive (`docs/archive`: phase reviews and old plans) is removed; it remains in the Git history.

### Forwards no longer reset live connections on lossy links

Prepared as v1.7.2, which was not published separately.

- **Kernel forwards drop INVALID TCP segments instead of resetting the connection.** On a lossy or reordering path (a long international link, a GRE underlay) connection tracking marks retransmitted segments that fall outside its expected window as `INVALID`. Those segments are not NATed, so they reached the server's own stack, which had no socket for them and answered with a reset. The reset closed the destination's side of a live flow while the client kept it open: videos played on from their buffer, but new requests (comments, messages) hung until the client reconnected. Seen on a production Iran server with seven GRE tunnels: about 63,000 invalid segments in 4.5 hours and roughly one self-made reset every two seconds into the tunnels. Every forward now drops these segments before the local stack: nftables in a new `gtm_invalid` chain (prerouting, priority -150), iptables in a new mangle chain `GTM_INV`. One rule per TCP listener and one per destination, both limited to `ct state invalid` of owned flows; UDP is unchanged. `tests/linux_namespace.sh` sniffs a held connection's sequence number, injects a segment beyond the receiver's window (always `INVALID`; one below the window is only ignored) and checks both sides: with the drop there is no reset and the connection still answers; without it the server resets and the held connection breaks, which is the field fault.
- **Optimization → Connection tracking adds `nf_conntrack_tcp_be_liberal = 1`** ("Accept reordered TCP"), so most of those segments stay valid and pass instead of being dropped and retransmitted. Opt-in like the rest of the group, journaled with its original value and undone with it. Servers that already applied the group see the new key as a pending change.
- **Updates reapply forwarding rules with the new engine.** The boot reconciler (`apply.sh`) is a snapshot of the engine that last saved a change, so rule fixes in a release used to wait for the next connection change, and a reboot brought the old rules back. `gtm update` (panel and Agent) now runs the engine's `kernel-refresh` after the new release starts, on hosts that have saved forwards; `kernel-refresh` rewrites the reconciler when its engine version differs (`gtm_runner_current`). A failed refresh is reported and keeps the update; established connections are kept.
- **Debian 12 servers get their full connection-tracking limit.** The optimizer read memory with `awk printf "%d"`, which mawk 1.3.4-20200120 caps at 2^31-1, so every server with more than 2 GiB was sized as a 2 GiB one (half the flow limit and buckets on a 4 GiB server). It now prints with `%.0f`.

Releases before v1.8.0 are in [Older releases](CHANGELOG-ARCHIVE.md).
