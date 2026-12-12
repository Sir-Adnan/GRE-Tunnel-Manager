# Changelog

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

## v1.7.1 — A live dashboard, password change in the panel, layout fixes

- **Dashboard redesign: a live command center.** The header shows the server with its OS, uptime, load and main address (one tap copies; **+n** lists every address with a copy button). Four figures open their pages: **Live traffic** (combined rate with a one-minute line, GRE left out of the total), **Connections** (running of enabled), **Health · 24 h** (uptime, how many are up) and **Needs attention**; a figure whose feature is off says so. Below, in two columns on wide screens: your connections with live speed, the server's live load, **Needs attention** and a new **Tunnel health** card (worst first, 24 hourly bars, uptime). One live poll and one health read serve the page.
- **Dashboard routes stack like the connection cards.** Each dashboard row is a size container: one row from 40 rem, two below, and the route stacks (listener, arrow, destination) below 26 rem instead of running on one cramped line.
- **A destination list no longer opens a help tooltip on top of itself.** Opening a connection's destinations focused the list's first control, the weight help, whose tooltip then covered the list; the list now takes focus itself, and the duplicate hover preview is gone.
- **Change the panel password in the panel.** **Settings → Security → Sign-in → Change password** asks for the current password, the new one twice and, with two-factor sign-in on, a code or recovery code. The new broker action `panel-password` checks them and writes the bcrypt hash to `config.json` atomically; the panel switches without a restart, keeps the browser that made the change signed in and signs out every other session. Five wrong passwords or codes in ten minutes pause changes for that session, and a refused new password never spends a recovery code. `sudo gtm password` stays the recovery path.
- **Health page.** The Status tab filters by **All**, **Problems** and **Healthy** (with counts), searches once there are more than five rows and always lists problems first. Rows line up: every column but the name and the hour bars has a fixed width, so a shorter latency or "100%" no longer shifts one row's bars against the next.
- **Compact density works.** The compact values were set on the root element, but every theme scope declared the comfortable values again, so Compact changed nothing. They now reach the page, and table cells and the page frame follow density too.
- **Nettinx draws charts and status colors.** The imported Nettinx palette has no success, warning or info colors, and charts, live rates, health bars and status words that read them directly rendered blank. Nettinx now adds those status colors (and readable `primary-text`/`destructive-text` shades) beside its exact palette, checked for WCAG AA.
- **Restore and import file pickers match their forms.** A shared `FileField` replaces the browser's "Choose File / No file chosen": the same label row and height as the password field beside it, a localized button, the chosen name, and drag and drop. Choosing another recovery file no longer clears the password you typed.
- **Change history is aligned.** A Latin connection name in a Persian row sat at the far side of the row; it now starts beside its icon. Changes sit in a quiet inset list with hairlines instead of a box inside a box, and the connection id is a small chip.
- **Live speed in the connections table** stacks download above upload, so on wide screens it no longer runs under the on/off switch.
- **Every copied command uses the current installer form.** The two-server wizard, Nodes guide, **Add server** dialog and Node traffic setup now show `sudo bash -c "$(curl -fsSL …/install.sh)" @ --agent …` (and `sudo gtm controller enable` for the Controller) instead of `curl … | sudo bash` or the `node-install.sh` shim; the Connect-two-servers card shows the `--operations` Agent command when no second server is ready. Old panel texts that still mentioned terminal menus are gone. `docs/NODES.md` no longer pins its commands and package names to v1.3.7.

## v1.7.0 — Live speed per connection, a new Traffic page, phone polish

- **Live speed of every connection.** Usage collection already keeps a kernel counter per connection (nftables named counters, GRE interface statistics). The new read-only broker action `metrics-live` (`GET /api/metrics/live`) turns them into bytes per second on demand: one `nft -j list table` and a few sysfs reads, shared by every viewer for a second. It never writes the ledger or rebuilds the inventory (the GRE interfaces are remembered at the last reconciliation), and a counter that went backwards starts a new reading instead of a spike. Pages ask every 2 seconds while visible and every 30 seconds while collection is off, which answers without touching the kernel. Code: `control/metrics_live.go`, `features/traffic/live.tsx` and `use-live.ts`.
- **Traffic page redesign.** With collection off, the first tab is one card that explains collection and turns it on for every supported connection with a week of history. With collection on, it opens with **Live throughput** (combined received and sent speed and a one-minute chart), **Busiest now** (the five fastest connections with a bar, a trend line and a link to their details) and this cycle's received, sent, total and top user, with a note when a quota is at 80% or more. The usage list shows each row's live speed and its share of usage. GRE tunnels are listed but never added to a total, because forwards over a tunnel already count the same bytes.
- **Connection cards and rows show live speed** (down and up) next to the name, and in the table under the status.
- **Routes never split an address.** An IPv4 address and a port each stay whole; the only break is between them. In a card narrower than 26 rem the route stacks: listener, a short wire pointing down, destination, so the address has the card's full width. Multi-destination routes keep the count and chevron beside the address instead of squeezing it.
- **Copy instead of select.** A long press on a connection card no longer starts selection mode (**Select** in the toolbar does), so names and addresses can be selected and copied like any text. Tapping a destination copies it; with several, the list copies one or all. Destination rows in the connection form drag only from their handle, so a long press selects their text. `hooks/use-long-press.ts` is gone.
- **Forms no longer raise the phone keyboard on open.** On touch-first devices dialogs and sheets focus themselves instead of their first field, and fields that had `autoFocus` (the ports field, the two-server wizard) only take focus with a mouse or keyboard. `lib/focus.ts`.
- **Proportional sizing on small phones.** Below 26 rem (and 22.5 rem) wide, the root size steps down to 15 (14.5) px, so spacing, icons, the header and the bottom bar tighten together. Phones with enlarged system text or display size, which narrows the page, get the same. Small text keeps a floor of 12 and 13.5 px; inputs stay 16 px and touch targets 44 px.
- **IP addresses page.** Rows have room: the address is larger and copyable, its interface and labels sit on their own line, and its use has an icon line. **Main IP** marks only the server's own main address; before, every address on the main interface was labelled main, including a hand-added extra. Additional IP rows use the same layout.
- **DNS page.** Each provider shows its name and latency on one line, every server address whole on the next, and **Fastest** and **In use** on their own line, so a tag can no longer cover the latency. The latency meter is a short bar beside the number.
- The demo starts with usage collection on and two days of sample history, so the Traffic page and live speeds can be tried.


## v1.6.1 — Installer progress, temporary IPs, phone layout, bilingual guides

- **The installer no longer stalls before its first screen.** Under `curl … | sudo bash`, sudo's `use_pty` (the default on current Ubuntu and Debian) runs the script on a pseudo-terminal of its own. Because sudo's input is the pipe, it passes no keystrokes to that terminal. v1.6.0 asked this terminal for its background color before printing anything; no answer could come, so it waited with nothing on screen, and the reply could later show up as `^[[?1;2;4c`. A question there could not be answered either.
  - The terminal is no longer queried. Colors assume a dark background; `GTM_THEME=light` or the `COLORFGBG` hint select the light palette, and `NO_COLOR` still turns colors off.
  - `install.sh` now finds the terminal sudo was started from (through `/proc`) and runs the setup there, so `curl … | sudo bash` answers questions again. As root, or without `use_pty`, nothing changes.
- **Realm, FRP and rathole install on Ubuntu and Debian.** Each download was unpacked and its `--version` run under `/run/gre-manager`. These systems mount `/run` noexec, so the check failed. Downloads now stage in the root-only `/usr/local/lib/gre-manager/downloads/`. rathole's `unzip` is installed with apt when it is missing.
- **Visible progress.** `install.sh` shows its steps and a download progress bar, then hands over with "Starting setup". Long setup steps show a live line with a spinner, the elapsed time, a bar with the step count and the latest line of the command they run (apt, engine downloads, the certificate order). Finished steps stay as checked lines with their duration. Command output appears in full only under a step that fails, as its last 15 lines. In logs and pipes, and with `GTM_ACCESSIBLE=1`, the same steps are plain lines. A command that needs the operator (Agent enrollment, the update hand-over) gets the terminal itself. Package: `internal/tui/progress.go`.
- **Faster engine installation.** `--engines` (and `--api install` with several engines) refreshes the package lists once and installs iptables, nftables, HAProxy and socat in one `apt-get` run, instead of one refresh per engine. Recommended packages are skipped. Every `apt-get` the installer or the engine runs sets `DEBIAN_FRONTEND=noninteractive` and `NEEDRESTART_MODE=a`, so neither debconf nor Ubuntu's needrestart can wait on an unseen question.
- **One-line install that keeps the keyboard.** The documented command is now `sudo bash -c "$(curl -fsSL …/install.sh)"`, with options after `@`. Standard input stays the terminal, so sudo does not move the setup into the background. `curl … | sudo bash` still works.
- **Temporary IPs.** **IP addresses → This server's addresses** marks an IPv4 address on the main interface **Temporary** when nothing re-creates it at boot: not a DHCP lease, not named in netplan, ifupdown, systemd-networkd or NetworkManager configuration, and not kept by a `gtm-addr-N` unit. The usual case is an address added with `ip address add`, which a restart removes along with the connections that use it. **Keep after restart** stores it as the next `gtm-addr-N` unit. New public broker action `address-extra-keep` and engine operation `extra-keep ADDRESS/PREFIX IFACE`, which requires the address to be on that interface with that prefix and not kept already. See [IP addresses](IP-ADDRESSES.md#temporary-addresses).
- **Phones and narrow screens.**
  - A connection's route stays on one line: the wire takes only the space that is left, and a destination that does not fit wraps between address and port, never inside an address.
  - On phones, the connection list is no longer framed inside another card.
  - The Connections header shows its secondary actions as icons.
  - The top bar moves Refresh and the language switch into the **More** sheet, so the page title fits.
  - Destination rows in the editor drop the drag handle and chevron on narrow widths; ordering stays in the row menu.
  - Form sections use tighter padding.
  - The Optimization page no longer scrolls sideways.
  - Checked at 320, 340, 360 and 412 px wide.
- **Documentation.**
  - One installation guide, [Install, update and remove](INSTALL.md), with recipes for installing without questions: HTTP with your own port, username and password; HTTPS for a domain; Cloudflare; self-signed.
  - New [Troubleshooting](TROUBLESHOOTING.md) guide.
  - A shorter README in both languages.
  - Persian guides for installation, everyday use, troubleshooting, HTTPS and the firewall in [`docs/fa`](fa/README.md).
  - Web panel and Command line now link to the installation guide instead of repeating it.

## v1.6.0 — Panel-only management, installer and `gtm`, trusted HTTPS, two-server wizard

- **Tunnel to a foreign server** wizard (Connections → **Two servers**, the command palette, or the first step of the Overview checklist). Three steps on the entrance server: the foreign server's IP (this server's address, the lowest free tunnel ID and MTU 1430 are filled in), the public ports and protocol, then a review with the route and the values to enter on the foreign server, each copyable. Create runs `gre-create` (this server as Side B) and then a kernel forward to the far inner address `10.0.ID.1` with the same port numbers. If the forward fails, the tunnel is kept and **Try again** retries only the forward; the failure is explained in place. Checks before anything runs: address and family, a used tunnel ID, MTU bounds, malformed ports and ports another connection already uses for the same protocol, and the engine's name rule. See [User guide](USER-GUIDE.md#tunnel-to-a-foreign-server).
- **Latency history** for each monitored connection under Health: average round trip with its peak band and failed checks, for the last hour, 24 hours, 7 days or 30 days, with the range's average, peak, jitter and loss. It reads the data the monitor already keeps (recent checks and hourly rollups); nothing extra is probed or stored. New read action `health-latency` (`GET /api/health/latency?owner=…&range=1h|24h|7d|30d`). See [Health and maintenance](HEALTH-AND-MAINTENANCE.md#latency-history).
- **Node offline notifications.** The Controller notices when an online Node has not reported for three minutes, and when it reports again, and the notification center records both (`node-offline`, `node-online`) with the silence or outage length; Telegram and webhook deliver them when selected. Fresh installations select both; existing installations keep their saved choice and can turn them on under Notifications. The watcher reads in-memory reports every 30 seconds, adds no network traffic, and stays quiet for a Node that was already down when the panel started. The unprivileged panel reports through a new light broker action, `notifications-node`, that validates the Node ID, name and duration; no browser route reaches it and the read-only Agent broker refuses it. See [Monitoring](MONITORING.md#node-offline-notifications).
- **Server messages in the interface language.** The panel's own answers (sign-in, two-factor, sessions, certificates, updates, busy or expired requests) are shown in Persian or English through one catalogue (`lib/server-messages.ts`); engine reports stay as they are with their explanation. A test fails when a catalogued sentence no longer exists in the Go sources. About 60 places that showed raw errors use the same translator.
- **Go 1.27.4:** the build toolchain moves from 1.27.3 to fix GO-2026-6859 in the standard library's `net/http`, which the CI vulnerability check reported for the panel's HTTP server and clients.
- **Typography and touch.** The document root now carries the interface language and direction, so English pages use the Latin line height and heading spacing (Persian rules applied to both before), screen readers announce the right language and dialogs follow the direction. Addresses, ports, table cells and other live figures use tabular digits. On phones, segmented controls and small buttons get larger touch targets. The sidebar's update notice fits on one line in Persian.
- **Panel administration in the browser.** See [Web panel](WEB-PANEL.md#certificates-from-the-browser).
  - **Certificates:** Settings → Security requests a Let's Encrypt certificate over port 80 for a domain or public IP (optional email and staging test), renews a managed one now, or switches to self-signed. An HTTP panel restarts on HTTPS and the page opens the new address. The broker runs fixed `gtm-panel certificate` commands with validated arguments; Cloudflare DNS stays in the terminal so its token never passes through the public process.
  - **Updates:** a new Settings → Updates tab shows the installed and latest release (from the daily check) with release notes and **Check now**; the sidebar names a newer release. **Update to vX** starts `gtm update` for exactly that version in a transient `gre-manager-panel-update.service`, so the restart it causes cannot cut it off; the page waits and reloads into the new release, or shows why it failed while the previous release keeps running. The result is kept in the root-only `update-run.json`, and `gtm logs update` includes the unit.
  - **Two-factor sign-in (TOTP)** with any authenticator app: QR code or key, one verified code before it turns on, ten single-use recovery codes shown once, codes not reusable within their window. Turning it off needs the password and a code; `sudo gtm 2fa off` is the recovery path. Settings live in `/etc/gre-manager-panel/two-factor.json`, outside `config.json`, so a rollback to an older release still loads its configuration; damaged settings keep the panel down rather than accept the password alone. `gtm status` shows it.
  - **Signed-in browsers:** browser, system, address and last activity per session, with sign-out of one or all others.
  - **Get started** checklist on the Overview until each step is done: trusted HTTPS, two-factor sign-in, a first connection, health monitoring, scheduled backups, alerts. It reads the server's real state and can be hidden.
  - New dependency: `rsc.io/qr` (BSD) for the QR code; the page draws its modules, no image or markup crosses the API.

- **New installer and the `gtm` command.** `curl -fsSL …/install.sh | sudo bash` downloads the release, verifies its SHA-256 checksum and starts a short setup: address, connection security, port, login and engines, with arrow keys and live validation; Esc cancels before anything changes. Every answer is also an option (`--domain`, `--port`, `--user`, `--password-env`, `--password`, `--https`/`--self-signed`/`--http`, `--email`, `--cloudflare-token-file`, `--engines`, `--yes` …), so a one-liner installs without questions. The default is trusted Let's Encrypt HTTPS for the detected public IP with a self-signed fallback, a random port and a generated password shown once. See [Command line](COMMAND-LINE.md).
  - `sudo gtm` shows services, address, certificate, Nodes and updates above a menu. Commands: `status [--json]`, `update [--check]`, `https` (issue, renew, self-signed, install), `port`, `password`, `logs`, `agent install|remove`, `controller enable`, `remove`.
  - `gtm update` downloads and verifies the newer release, then runs its own installer. The current release is copied aside first and restored when the new one does not start. A daily timer (`gre-manager-panel-update-check`) only records whether a newer release exists; nothing installs itself. `--no-update-check` turns it off.
  - `gtm port` and `gtm password` change the listener or login, restart only the public panel and restore the previous settings if it does not come back.
  - Agents install with `install.sh --agent` and can now be removed (`gtm agent remove`, refused while a paired operation is pending).
  - Passwords and Cloudflare tokens come from hidden prompts, environment variables or root-only files; `gtm` never puts them in a command line it runs.
  - Installation, update, removal and the Agent moved from Bash to tested Go packages (`internal/install`, `internal/gtm`, `internal/tui`, `internal/release`). `panel-install.sh` and `node-install.sh` remain as shims that translate the earlier options (`--quick` keeps its self-signed default). `gre.sh` without arguments opens `gtm`. A recognized old `igre` copy becomes a script that opens `gtm`.
  - New dependencies (terminal interface only): Charm's Huh, Bubble Tea, Bubbles and Lip Gloss with their MIT/BSD dependencies; licenses ship in `LICENSES/GoDependencies.txt`, generated by `tools/go_licenses.py`.
- **Trusted HTTPS built in.** `sudo gtm https issue` (or `gtm-panel certificate issue`) gets a Let's Encrypt certificate for the panel's domain or public IP and renews it automatically; new installations request one by default. A failed order never fails the installation or replaces the loaded certificate. See [HTTPS and certificates](HTTPS.md).
  - IP addresses use Let's Encrypt's six-day `shortlived` profile; domains get the standard 90-day certificate.
  - Validation over TCP port 80, opened only for the seconds an order takes, or over Cloudflare DNS for domains (token from a root-only file or `CLOUDFLARE_API_TOKEN`, never an argument). Failures name the cause and the next step.
  - New `gre-manager-panel-certificate.timer` runs `certificate renew` every six hours and renews in the last third of the lifetime (about 30 days before expiry for domains, about two days for IP certificates).
  - New commands `certificate issue`, `renew [--force]` and `self-signed`; `certificate install` (Certbot, acme.sh) now turns built-in renewal off so two clients never compete; `certificate status` adds the renewal record.
  - **Settings → Panel connection security** shows the source and next renewal, a notice after a failed renewal, and the issue command first in its guide. Panel-renewed certificates warn about expiry only when renewal is overdue.
  - New files: `/etc/gre-manager-panel/certificate.json` (public status, no secrets) and the root-only `/etc/gre-manager-panel/acme/` (account key, renewal recipe, DNS token). Panel removal deletes them with the timer.
  - Uses the ACME client in `golang.org/x/crypto`, already a dependency.

- **Terminal menus removed.** Tunnels, forwards and server settings are managed in the web panel; `gre.sh` is its engine. Run without arguments it opens `gtm` (or installs the panel); earlier installer options such as `--quick` still work. `--api` and the read-only `--validate`, `--plan`, `--doctor`, `--catalog` and `--haproxy-status` stay; `--demo`, `--preview` and `--panel` are gone. Saved state, units and peer contracts are unchanged, so existing tunnels keep running. About 1,500 lines of menu, form and header code were removed. See [Command line](COMMAND-LINE.md).
  - The engine never prompts: the caller has already reviewed the change, so `gtm_confirm` succeeds and the per-operation overrides are gone.
  - Retiring a v13.x installation is now two engine operations: `legacy-scan` (read only; one row per item with `ready`, `blocked` and its reason, or `absent`, plus every generated forward group) and `legacy-retire forwards|simple|tuning` or `legacy-retire group TOOL PORT DESTINATION`. See [Retiring old installations](REMOVAL.md#retire-old-installations).
  - The `igre` shortcut is no longer a menu; the installer replaces a recognized old copy with a script that opens `gtm`.
  - The [User guide](USER-GUIDE.md) now describes the panel pages; the terminal guide is replaced by [Command line](COMMAND-LINE.md).
- **IP addresses page (Network → IP addresses):** this server's addresses, uplink first, with the saved settings that use each. See [IP addresses](IP-ADDRESSES.md).
  - **IP changed** on one screen: whose address changed (this server or another), old → new with the likely new address suggested, a checklist of every GRE end, connection listen address or destination and reverse-tunnel address that uses the old one, and one Apply. Each item is checked and restored if it does not start; the result is shown per item.
  - When the other end of the GRE tunnels is an online Node with an Agent of v1.6.0 or later, both ends move in one paired job that waits for **Tunnel works — keep** and otherwise returns both sides to the old address. Other peers get the command to run there.
  - A local address that saved settings use but the server no longer has is listed first under **Needs attention** on the Overview, with a link that opens the fix.
  - **Additional IPs:** add an address with its prefix on an interface, optionally with its own gateway (a source rule and table for its replies), and see whether it came up. Each lives in an owned `gtm-addr-N.service` and survives reboots. Removal is refused while something still uses the address.
  - In the command palette: **IP changed** and **Add IP**.
- Broker: `addresses` (read, `GET /api/addresses`), `address-replace`, `address-extra-add`, `address-extra-delete`. Engine: `address-uses`, `address-replace OLD NEW USE ITEM…|all`, `readdress-check`, `readdress-apply`, `extra-list`, `extra-add`, `extra-delete`. Controller: `POST /api/nodes/readdress`; Node task kind `readdress`, gated by Agent version so older Agents and Controllers stay compatible.
- Inventory reports both public ends of each GRE tunnel (`bind`, `remote`).

- **Firewall page (Network → Firewall):**
  - Lists what blocks traffic now, each with a fix: a dropping iptables backend without the owned accept, unloaded rules, closed relay ports under UFW, firewalld.
  - Shows UFW, both iptables backends with their `FORWARD` policy, other nftables tables, the uplink and SSH ports.
  - Per connection: **Open in UFW** adds a rule tagged with the connection ID. It follows port changes, closes with the connection, and is never added when another rule already opens the port.
  - **Access rules** per connection: allow or deny lists of addresses and networks, concurrent connections per source, and new connections per second per source, with drop counters.
  - **Abuse protection:** drops new uplink traffic to private ranges, with exceptions; the gateway, resolvers and destinations are excepted automatically. A separate switch blocks outgoing port 25.
  - Changes can revert themselves unless confirmed (60 s–5 min) through a transient systemd timer on the server.
  - The rules live in the owned table `inet gtm_guard` and settings in `firewall.tsv`, and are reapplied with every kernel apply and at boot. See [Firewall](FIREWALL.md).
- Broker: `firewall` (read), `firewall-apply`, `firewall-confirm`, `firewall-revert`, `firewall-repair`. Engine: `firewall-status`, `firewall-apply SECONDS`, `firewall-confirm`, `firewall-revert`; runner flag `--firewall-revert`.
- **Forwards behind UFW on iptables-legacy:** UFW can keep its `FORWARD DROP` in iptables-legacy while `iptables` is the nf_tables variant. Packets pass both, so the v1.5.3 accept (installed in iptables-nft only) did not help. The owned `GTM_FWD` accept now goes into every backend whose `FORWARD` policy drops. Legacy tables are detected through `/proc/net/ip_tables_names`, so probing never loads legacy modules. The other backend receives the filter accept only; NAT and MSS stay in the default backend.
- **Self-repair after a firewall reload:** `ufw reload` and similar flush `FORWARD`. While a dropping backend exists the refresh timer stays enabled, notices the missing accept and reapplies kernel forwards.
- **Diagnosis:** the forward-policy check names each dropping backend and whether the owned accept is installed there.
- **Server DNS on systemd-resolved:** the engine runs with umask 077, so a `/etc/systemd/resolved.conf.d` it created was mode 0700. resolved reads drop-ins unprivileged, ignored the directory and reported global DNS `none`. The directory is now created world-readable. An unreadable one holding only the manager's drop-ins is repaired; any other is reported, not changed. The boot unit for plain `resolv.conf` hosts is written mode 0644.
- **Phone layout:** the connection editor's step bar stacks each number above its label with a progress line, so no label wraps. Tab lists that may not fit (Traffic, Health, Backups, Maintenance, server details, configuration and advanced connection options) use equal columns on phones, so a tab no longer drops to a second row.
- **Connection check:** a connection's details have a **Check** tab, and saving an enabled connection opens it at once.
  - **Live packet path:** clients → firewall → this server → each destination. It reads the owned rule counters for kernel forwards (new connections, packets and bits per second each way, firewall drops) and open sockets for relays.
  - A verdict names where traffic stops: waiting for traffic, dropped by this server's firewall (with **Fix now**), arriving but not leaving, a destination that does not answer, or only some destinations answering.
  - The guided checks follow below the path.
- **Connection badges:** each card and row shows the address the destination sees (server IP or client IP). Firewall effects link to the Firewall page: forward blocked, closed in UFW, allow or block list, limited.
- **Templates:** a new connection can start from *VPN to a foreign server*, *HTTPS / TLS relay*, *A range of ports*, *Several foreign servers* or, with a GRE tunnel, *Through a GRE tunnel*. They are offered in the editor and in the command palette.
- **Errors that say what to do:** a failed operation shows a plain cause, what to do and, where a page fixes it, a button to that page. Examples: a port in use, changed settings, server DNS, the firewall, a missing engine, an unresolved name, an entrance IP that left the server, a failed configuration check. The engine's message stays under *Technical details*. A failed save is explained inside the editor instead of in a second dialog.
- The Connections page loads on demand like the other pages, which keeps the initial bundle below its v1.5.3 size.
- Broker: `connection-path` (read, `GET /api/connection/path?id=`). Engine: `connection-path ID`, which is read-only.
- **Design system:**
  - A five-step type scale (12, 14, 16, 20 and 28 px) with taller Persian line heights and tabular figures where numbers are compared.
  - Layered surfaces: cards, KPI tiles and list cards share one hairline, soft shadow and, in dark mode, a faint top edge, derived from each preset so preset colors stay exact.
  - **Density** (Comfortable or Compact) in the appearance menu, Settings and the command palette.
  - Latin connection names inside Persian pages keep their own direction.
- **Connection list:** each row starts with a status icon and shows its route on one line (entrance → wire → destinations). The icon and wire share one state: running, needs a look, stopped or blocked, off, or changing. The overview's recent connections use the same row.
- **Live trends:** the overview's CPU, memory, receive and send readings draw a trend line of about the last minute, kept in memory only.
- **Phones:**
  - Dialogs open as bottom sheets with a handle; drag it down or flick to close. The command palette stays at the top so its field is never under the keyboard.
  - Row menus (connections, GRE and reverse tunnels) become an action sheet with large rows.
  - Swipe a connection card for **Turn off/on** and **Edit**, or the other way for **More**. Touch only; delete is never a swipe.
  - The bottom bar's **More** is a sheet with every other page and two quick actions. Overview and Connections show a dot when something needs attention, and the bar slides away while scrolling down.
  - The on-screen keyboard resizes the page, so focused fields in sheets stay visible.
- **Command palette:** a saved connection opens its actions: details, check, edit, turn on or off, duplicate, configuration and delete (with the usual confirmation). Backspace or Escape goes back. Configuration and delete dialogs are now part of the page address.
- **Connections list:**
  - Cards no longer carry a drag handle or an always-visible checkbox, so the header is the status, name and engine only.
  - **Select** (or a long press on a card) turns on selection mode: tap cards to select, **Select all** and Esc in the floating bar.
  - **Reorder** turns the list into compact, numbered rows: drag by the handle, press and hold a row on a touch screen (a short vibration confirms), use the arrow keys on the handle, or the row's ⋯ menu (move to top, up, down, to bottom). Numbers follow the drag live and moved rows are marked. Nothing is saved until **Save order** in the floating bar; **Cancel** puts the list back and the saved toast offers **Undo**. The desktop table lost its handle column.
  - A sort menu (custom order, name, status, engine) is kept in the address; sorting never changes the saved custom order.
- Drag and drop is gone from the overview, GRE and reverse tunnels and Servers, which now keep a fixed order.
- **Connection form:** each step is a few titled cards (Method, Entrance, Name and start; Destinations, Traffic spread, Advanced; Protection, Review). The method is chosen from cards with one line each, templates are one row of chips (a sideways row on phones) with the chosen template explained under it, and an engine with one protocol shows it as fixed instead of a one-button toggle. Fields side by side line up (every label row has one height), **Name** is marked *Optional* in a quieter weight, and **Next** names the next step. A field that fails shows its reason under it; with two or more, a summary at the top links to each. The route map and summary bar say *No port yet* instead of a dash.
- **Connection form, destinations:** with two or more, each destination is a compact numbered row (address and port, share, domain check) that opens to edit; a row that is not complete stays open. With primary + backup the first row is marked **Primary** and the rest **Backup**. The order changes by the handle or the row's ⋯ menu, which also removes it.
- Fixed: the reorder list's sticky header covered its first row, so one connection seemed missing; on phones a row's ⋯ button inside the connection form submitted the step.
- The connection table no longer renders drag-and-drop helper elements inside `<table>` (a React warning in the console).
- Local evidence:
  - Python unit suite, including mode checks on ext4, the firewall engine with UFW, nft and systemd stubs, and the packet path parsing nft, iptables-save and `ss` output.
  - Go race tests, ShellCheck, and web build, lint and tests.
  - `tests/linux_namespace.sh` in WSL:
    - a real iptables-legacy `FORWARD DROP` next to iptables-nft;
    - allow/deny lists and private-range blocking with real TCP traffic through `inet gtm_guard` (nft 1.1);
    - the packet path reading real nftables, iptables and guard counters after real traffic.
  - In the demo, in both locales at phone and desktop widths:
    - the Firewall page;
    - the Check tab;
    - templates;
    - badges;
    - the explained port-conflict error;
    - the status icons, route chain, density and live trends in light and dark mode, with no horizontal overflow at 375 px and named controls on every page;
    - bottom sheets with drag-to-close, the action sheet, card swipes in both directions (RTL and LTR, with synthetic touch input), the More sheet, the hiding bottom bar and the palette's connection step, plus unchanged desktop menus and centred dialogs. Real phones (iOS Safari, Android Chrome) remain to be checked by hand.
  - Deployment checks still needed: real UFW hosts, `ct count` limits under load, a real systemd-resolved restart, and relay socket counts under real clients.

Releases before v1.6.0 are in [Older releases](CHANGELOG-ARCHIVE.md).
