# User guide

**English** · [فارسی](fa/USER-GUIDE.md)

Tunnels and forwards are managed in the web panel. Install it as described in [Install, update and remove](INSTALL.md); [Scenarios](SCENARIOS.md) helps choose a setup. Since v1.6.0 there are no terminal menus: `gre.sh` is the panel's engine, and run without arguments it installs or updates the panel.

## Where things are

| Panel page | Purpose |
| --- | --- |
| Overview | Live dashboard: server status, live traffic, a map of every path with its state and speed, tunnel health and the items that need attention |
| Connections | iptables/nftables forwards, HAProxy and Realm relays: create, edit, balance, enable/disable |
| Traffic usage · Health | Optional per-connection accounting: live speed, usage over time, customers and quotas; uptime and outage history. Both pages list forwards, GRE tunnels and reverse tunnels in separate sections, or each GRE tunnel with the forwards that ride on it; Traffic usage can also group by status, customer or exit server |
| Nodes | Other servers, coordinated GRE or reverse-tunnel setup between two servers |
| GRE tunnels · Reverse tunnels | Server links and FRP/rathole/Backhaul/GOST reverse connections on this server |
| Firewall · IP addresses | Host firewall and access rules; what uses each address, IP changes and additional IPs |
| Maintenance · Optimization | Scheduled refresh/restart, conntrack pressure; opt-in kernel and network-card settings |
| Tunnel engines | Install and update iptables/nftables, HAProxy, Realm, FRP, rathole, Backhaul and GOST |
| Change history · Backup & restore | Restore points for managed forwards; encrypted portable backups |
| Settings | Language, appearance, HTTPS certificate, password, two-factor sign-in and sessions, notifications, metrics export and updates |

### Engine details and safe updates

**In use** shows engines with configured kernel forwards or running services. **Needs review** groups update offers, incomplete checks and compatibility warnings. Review active names and ports on the confirmation screen.

Open **Tunnel engines → Check versions**. Select a card to see features, linked connections and versions. The check is manual and cached for five minutes. A newer official release may be ahead of the system repository or the release verified by this panel. Review linked services and back up before changing either end. A binary update preserves running processes. Coordinate the peer version, restart affected services at a suitable time and verify traffic. **Restore previous version** checks local files and applies only to a recorded binary upgrade. System packages follow the OS recovery process.

In **Reverse tunnels → Set up by hand**, FRP defaults to the engine's own wire protocol (V1 in 0.72.1). On the destination, select V2 only after matching the entrance version. The optional metrics port exposes statistics to local processes on 127.0.0.1. Use a separate free port for each instance or leave it empty. See [Engine maintenance](ENGINE-CAPABILITIES.md).

For HAProxy 3.x with source hashing, advanced routing settings can use server IP or IP and port as the server identity. Choose IP and port if one IP has several services. Switching away from the existing ID can change the placement of new connections.

If the internal GRE peer blocks ping, open **Health → Settings → GRE peer checks**. Select TCP and the port of a service listening on the displayed inner address. The service unit check stays on. Choose ICMP to restore the default.

### Search and commands

Press **Ctrl+K** or **Cmd+K**. On a phone, use the magnifier or **More → Search and commands**. Choose **Connections**, **Pages** or **Actions** to narrow the list. Search for **Pulse**, **Destination groups** (when supported), **Notifications** or **Updates** to jump directly there.

- Try `DE tcp 4902`. Words can be in any order. Search covers name, ID, engine, protocol, destination group, listener and destination ports, ranges, destination names and resolved addresses. Persian, Arabic and Latin digits work. Exact names and IDs rank first. A matching destination can appear below the listener.
- Use the arrow keys and **Enter**. Page Up, Page Down or the footer buttons reach results beyond the first 12. Select a connection, then **Destinations** to inspect it. **Esc** or Backspace with an empty action search restores the previous search. **Turn on/off** changes the connection immediately. Delete still asks for confirmation.
- Search in this window uses the loaded inventory. Closing it clears the query. The Connections page keeps its own filters in the URL. Use the clear button or Escape in its search box to remove the text.

**Auto-refresh** on the Overview, Traffic usage and Health pages sets how often the page fetches new data, separately for live rates (1, 2, 5 or 15 seconds; also on the live cards themselves, where the button reads **Live 1s**), usage counters and health checks (*Auto* follows the server: the usage interval or the monitor interval; 5 or 15 minutes wait longer). *Off* freezes live rates and loads the others only when the page opens or you press **Refresh now**. The choice is kept in this browser and is shared between the pages; the server keeps collecting either way.

The browser's **Back** button closes an open form or menu first. If the form has unsaved changes, it asks before closing.

## First setup in one click

On a new panel, **Overview → Get started → Recommended features, in one click** turns on health checks, traffic usage and daily backups. Each can be changed or turned off on its own page. `install.sh --features recommended` does the same during installation.

## Your own dashboard

The button beside **Auto-refresh** on the Overview opens **Arrange the dashboard**. Drag a section by its handle or use the arrows, and switch off what you do not need; the page changes behind the window. **Needs attention** appears only when something is wrong and cannot be hidden. Every device shows the same layout, backups keep it, and **Back to default** undoes it.

## A warning when the server is busy

With health checks on, the panel tells you when CPU, memory or disk stays above 90 percent for five minutes: in **Needs attention**, in the bell and, when you have set one up, on Telegram or a webhook. Change the limits or the time in **Health → Settings**. If you installed an earlier version, turn on **CPU, memory or disk use stays high** once in **Settings → Notification channels**.

## Reading the Health page

1. The sentence at the top says how many paths are healthy and names the one with a problem.
2. **Fix these first** gives the likely cause of each problem and a button to fix it. For example, *The path is probably blocked, not the server* means the other server is online but does not answer from here: try another port, IP or tunnel method. *This server's line* means packets are lost between this server and its provider; that one card stands for all the connections it lists, and **What can I do?** says what helps.
3. The list below shows every path on one time axis. Problems in the same column happened at the same time and usually share a cause.
4. **Excellent, Good, Fair** and **Weak** come from ping, jitter and packet loss. Open a row for the history and **Busy hours**, the part of the day when the path is slower.

### Pulse

Open **Health → Pulse** with monitoring on. Search by name, address or group. Select a group to restrict the list and select it again to clear the filter. The two counts show how many members have a known probe state and how many monitored paths are up. A destination used by two listeners can appear twice. A healthy check can still be waiting for its return delay.

Open a path to see its own latency, peak, jitter and loss over 1 hour, 24 hours, 7 days or 30 days, subject to retention. For TCP the failure percentage counts failed connection checks. For UDP-only paths the server probes the address with ICMP. A successful check does not verify a VPN handshake.

Pulse flags 3 outages on one path in 30 minutes, two consecutive conntrack readings of at least 75%, and sustained jumps or drops in sampled server traffic. For automatic port checks, select **Health → Settings → Watch SNAT ports** and choose one enabled masqueraded forward. The option starts off. Checks can briefly increase CPU usage every 5 minutes on a busy server. The displayed peak includes other listeners using the same translation. Select the new event types under **Settings → Notification channels** to send them externally. See [thresholds and limits](HEALTH-AND-MAINTENANCE.md#pulse).

## Reading the Connections page

1. The icon beside the name is the state: green *nothing known blocks it*, amber *needs a look*, red *stopped or blocked*.
2. The line under it is the route: where users connect, then where their traffic goes. Beside or under the port is the address it listens on; **All IPs** means every address of this server. Dots move along it only while there is traffic; a cut, dashed line means the path is stopped or blocked.
3. **Received** and **Sent** are the speed now and **Ping** is the last answer time of the destination (health checks must be on). The bars beside the ping show how good the path was in the last hour. Its color says the rest: green is good, amber is slow, red is no answer. Select the speed to see its last minute as a chart; a faded speed means the connection is idle. Phones show the speed on the line between the two addresses, green arrow for received and blue for sent; the table shows the ping above the line and the speed beside the state.
4. Select a destination to copy it. Several destinations show one dot each; select them to see every address with its state and answer time.
5. The switch turns the connection on or off. Select the name for speed, health, usage and firewall in one panel.

On a phone, search, filters and order are in the row above the cards; **Select** and **Reorder** are in its ⋯ menu.

The order you save with **Reorder** is used on every page and device, and backups keep it. GRE tunnels, reverse tunnels and Nodes have the same button on their own pages.

## Reading the Traffic page

- **Live throughput** and **Busiest now** show what moves at this moment. Point at the chart to read an earlier second.
- **Traffic over time** shows an hour, a day, a week or a month. Select a connection under the chart to see only its traffic; select it again to see all.
- **Quota outlook** shows how full each quota is and when it fills at the current pace. Set a quota and a customer name in a row's menu, **Customer & quota**.
- **Customers** adds up everything one customer uses; **Copy report** gives you text to send. Set a price per GiB in **Traffic collection** to see the cost too.
- **All connections** lists everything that is counted. Filter by on, off or removed, group by kind, status, customer, exit server or GRE tunnel, and sort by usage or quota. **Reorder** saves the same order as the Connections page.
- **Details & history** shows one connection: this cycle, its quota, a chart of received and sent, and its finished cycles. A removed connection stays here until you choose **Forget archived usage**.

## Tunnel to a foreign server

The common setup: users connect to an entrance server, and their traffic travels through a GRE tunnel to a foreign server where the service runs. Install the panel on the entrance server and open **Connections → Two servers** (also in Ctrl K as **Tunnel to a foreign server** and in the Overview's **Get started** list):

1. **Tunnel:** the foreign server's public IP. This server's address, the lowest free tunnel ID and MTU 1430 are filled in; change them if needed. Both addresses must be the same IP version.
2. **Ports:** the public ports on this server (`443`, `443,8443` or `2000-2100`) and the protocol. The foreign server receives the same port numbers. Turn **Forward ports through the tunnel** off to create only the tunnel.
3. **Review:** the route (users → this server → GRE → foreign server, with the inner addresses) and the values to enter on the foreign server, each with a copy button.

**Create** adds the GRE tunnel with this server as Side B (`10.0.ID.2`) and then a kernel forward to the foreign end `10.0.ID.1`. If the forward fails, the tunnel is kept, the reason is explained, and **Try again** retries only the forward. On the foreign server, install the panel and add the same tunnel under **GRE tunnels** with role Kharej / Side A, this server's IP as the other server and its own IP as the listen address. Allow IP protocol 47 between the servers, including any provider firewall. **Open Health** afterwards shows when the tunnel comes up.

When both servers are Nodes, **Nodes → Tunnels between servers** creates both GRE ends from one form instead; see [Tunnels between servers](PAIRED-CONNECTIONS.md).

## Servers and the tunnels between them

Install the panel on one server, in Iran or abroad, and manage the others from it. They need only the Agent; no panel and no manual entry. **Nodes** has three tabs: the servers, the **tunnels between them** and the Lab.

1. On the panel's server, turn on the Controller once (**Nodes → Help** shows the command).
2. **Nodes → Add server**: a name and how many servers. Paste the one-line command shown, which already contains the code, on each server as root. Each appears within a minute; several servers take their hostnames.
3. **Tunnels between servers → New tunnel**: the entrance (the server users connect to), one or more exits, and the method. GRE uses a free ID and the MTU you choose; a reverse engine (Backhaul, GOST, rathole, FRP) uses a transport and free ports on the entrance, one pair per exit. The tunnels are made one after another on both servers and confirmed automatically; the progress shows above the list.
4. **Tools → Forward through exits** forwards ports on this server to the same ports on the chosen GRE exits. **Keep each client on one exit** or **Spread connections evenly**; health failover skips an exit that stops answering.

Every tunnel is one row with both servers, the answer time and the speed. From there:

- **Edit** changes both servers together: the addresses and MTU of a GRE tunnel, or the engine, transport, ports and service of a reverse one, and the name both show. You see only what changes before saving. If one server refuses, both go back to the current settings.
- The **switch** turns the tunnel off or on on both servers.
- **Missing on …** means that only one server has the tunnel. **Complete** makes the other end again.
- **Delete** removes both ends. Each server keeps a copy under **Restore points** of its tunnel page.

Editing needs Agent 1.8.1 or newer on both servers. A server's row shows its load, its tunnels and what it needs: an old Agent, or **Reports only** when it was installed without `--operations`. Its menu renames it, shows the command that updates the Agent, and cuts it off from the panel.

**Nodes → Add server** also asks whether this panel may create tunnels there (`--operations`, on by default) and whether it sends traffic summaries (`--traffic`), and run the one-line command on that server. With no other server yet, the first tab shows these steps. The command starts with a space so the code stays out of the shell history; **Enter the code by hand instead** keeps the older two-part way (command, then the code at a hidden prompt). See [Tunnels between servers](PAIRED-CONNECTIONS.md).

## Find the best tunnel (Lab)

Not sure which method suits your servers? **Nodes → Lab** (or **Tools → Find the best method** beside the tunnels) tries them for you.

1. Choose the **entrance** (the server in Iran; it may be this panel's server or a joined one), one to four exits abroad and a set of methods. **Quick** is a good first test; **Looks like web** suits networks that cut unknown traffic. Each test takes about half a minute, longer the first time an engine is installed.
2. If the entrance has a firewall, open the test port shown on the form. Reverse methods are tested the way they work: the server abroad dials into Iran.
3. Press **Start**. Each method is built as a temporary tunnel, measured and removed. Your own tunnels are not touched; speed tests use the full link for about 10 seconds each, so prefer a quiet moment.
4. Choose what matters most (speed, low latency, stability, light on CPU) and read the recommendation. The number in each ring is a score out of 100, green for *Excellent*, blue *Good*, amber *Fair*, orange *Weak*; red means the path stalls and gray that it did not connect. A trophy marks the best method of each server. Choose a cell, then open a row for its speed curve, jitter, UDP loss and engine CPU.
5. **Build** opens the connect form with the recommended method filled in; check the ports and press **Connect**.

*Stalls* means the connection opened but data stopped, which is how throttled paths from Iran usually look. Results are a short sample: test again at a busy hour before you decide. They stay until the panel restarts. How scores work: [Tunnel Lab](PAIRED-CONNECTIONS.md#tunnel-lab).

## GRE between two servers

Choose **GRE tunnels → Quick connect** for both ends. This opens the same form as **Nodes → Tunnels → New tunnel**, limited to GRE. Pick the entrance and one or more exits. Native GRE requires IP protocol 47 in both directions. Port forwarding over the new link is a separate step in **Connections**.

For independent panels, choose **Set up by hand** on each server with opposite roles, Kharej on one side and Iran on the other. These labels work in any country. Quick connect explains whether the Controller, an invitation, a current Agent report or permission to create tunnels is missing. A separate panel on the peer does not enroll it.

Use the same ID from 1–250 at both ends. ID 10 gives `10.0.10.1` on the Kharej side and `10.0.10.2` on the Iran side. Key/address compatibility with v13.7 and later is preserved. The form suggests the next free ID.

**MTU.** Every form with a GRE MTU offers the same four measured choices, a custom value and a scale that marks the best measured band (1400–1460):

| Choice | MTU | When |
| --- | --- | --- |
| Recommended | 1430 | The default. Inside the best band, with room for one extra layer such as PPPoE. |
| Safe | 1400 | Unknown paths or extra encapsulation; the steadiest jitter. |
| Maximum | 1472 (IPv6 1452, GRE over UDP 1464) | Only after Health → MTU test confirms the full size; it measured no faster. |
| Compatibility | 1280 | Last resort for paths smaller than 1500 bytes; about 15% slower. |

Use the same value on both servers. The numbers come from [Performance](PERFORMANCE.md#gre-mtu).

**Inner network** (optional) replaces the default `10.0.ID.0/30` with another private /30, for example `172.16.5.0` when `10.0.x` is already used by Docker or a VPN on the server. Enter the same network on both servers; it is refused when another tunnel or an address on this server already uses it. Paired creation through Nodes keeps the default.

To forward over GRE, use the other endpoint's internal address as the destination. GRE does not encrypt traffic and needs IP protocol 47 between the servers. Each card shows the path, inner network, MTU and how many forwards use the tunnel.

### Managing tunnels

- **Edit tunnel** changes the display name, either public IP and the MTU. A new MTU applies at once without a disconnect; new IPs restart the tunnel for a moment. The ID and role stay; change the other server the same way.
- **Turn off** stops the tunnel and keeps it off after a reboot; **Turn on** starts it again. The confirmation lists the forwards that lose their path meanwhile.
- **Delete** is refused while forwards use the tunnel, including turned-off ones; the dialog lists them. Manually created routes/rules require separate inspection.
- **Add several** creates one tunnel per listed server (up to 32) from this server's IP with one role and MTU, using the next free IDs. Every row is checked before the first is created; a tunnel that fails is reported and the others are kept.
- **Restore points** keep each tunnel as it was before an edit, delete, IP change or restore (the newest 60). **Restore** puts it back, recreating a deleted tunnel with its display name, and saves the current one first.
- **Health → MTU test** offers **Use MTU N here** when the path carries less than the interface MTU. Set the same value on the other server.
- Select a tunnel's name for its **details**: speed, link quality over 24 hours, usage and the connections that use it; **Tests** has the quality, path MTU and fault checks; **Other server** lists what to enter on the other side.
- The list can be searched, filtered by state, sorted and reordered like Connections. The wire between the two servers shows the current latency while Health monitoring is on.
- **Address missing here** marks a tunnel whose own address is no longer on this server. Edit it, or use **IP addresses → IP changed**.

### Tunnel options

**Edit tunnel → Options** has two optional switches. Both are off by default; plain GRE (protocol 47) stays the normal tunnel and existing tunnels are unchanged.

- **Return route for the client IP.** For a forward that keeps the client's address (**Advanced → Source address → Preserve client IP**), the destination must send its replies back through the tunnel. Turn this on for the tunnel on the destination server: replies from its inner addresses (for example `10.0.ID.1`) leave through the tunnel instead of the server's normal route, so the service sees and logs the real client IP. Services that listen on the host or use Docker host networking are covered; services in Docker with published ports (bridge networking) are not.
- **GRE over UDP** wraps the tunnel in UDP on one port (FOU), for paths that block or slow protocol 47. Turn it on at both ends with the same port (suggested 5500 + ID) and allow that UDP port in both servers' and providers' firewalls. IPv4 only; the MTU must be 1464 or less. Turning it off returns to plain GRE.

## Creating a forward or relay

Open **Connections → New connection**. Three steps hold every setting: entrance, destinations, protection and review.

1. Choose the engine and enter local ports, for example `443,8443` or `8000-8003`.
2. Tap a server under **Quick pick** (your GRE tunnels, joined servers and earlier destinations), or enter the destination IP and port. Combined `203.0.113.20:443` and `[2001:db8::1]:443` are accepted.
3. Choose TCP, UDP or both for Realm or kernel forwarding. HAProxy is TCP-only.
4. Read the notes under the fields: whether the ports are free and whether the destination answers. **Test before saving** checks both again. A destination that does not answer can still be saved.
5. Review the mapping and apply. Names are automatic unless you set one; advanced settings are optional.

Up to 32 ports or ranges are accepted in one setup. For iptables/nftables a range such as `2000-2999` (up to 4096 ports) stays one record and one rule; HAProxy and Realm get one record per port. Ports map to the entered destination port, keep their local numbers, or (nftables) map in order to other ports such as `3000-3999`. The destination can be a domain name: it is checked when entered and looked up again when its DNS answer expires (1–15 minutes), or on a fixed interval you choose. See [Port ranges, domains and DNS](PORTS-AND-DNS.md), which also covers the server's own resolvers.

### Changing the engine of a connection

**Edit** a connection and choose another engine in the first step, for example HAProxy to nftables. Ports and all destinations stay with their shares, and so do its history, quota and access rules. A card lists what the new engine does differently; read it before saving. Open connections drop once.

- HAProxy carries TCP only.
- **Primary + backup** exists only in HAProxy. nftables and iptables use **Automatic failover** in the last step; Realm does not check destinations.
- A port range moved to HAProxy or Realm becomes one connection per port (up to 32).
- To try an engine without touching the running connection, use **Duplicate** and change the engine of the copy.

## Listen addresses and source policy

HAProxy and Realm default to all local IPv4 addresses. Kernel forwarding also defaults to all local addresses of the destination family: `0.0.0.0`, or `::` for an IPv6 destination. **Advanced → Listen IP** limits a connection to one assigned address; the panel suggests this server's addresses. An all-addresses forward reserves its port and protocol on every IP, so the port must be free on all of them. Additional IPs on a separate interface or gateway may also need policy routing for replies; see [IP addresses](IP-ADDRESSES.md). A cloud-NAT address may be private; review the address before applying.

The usual source policy is `masquerade`. On a server whose uplink interface holds several IPv4 addresses (an additional IP, or an old address after an IP change), the manager uses the route's preferred source address instead, so the destination always answers an address that reaches this server; see [Operations](OPERATIONS.md). On hosts with Docker or UFW, nftables forwards also get an owned iptables accept so their `FORWARD` DROP policy does not block them. Preserving the client IP for a kernel forward requires a valid destination return route; over GRE, turn on the tunnel's [return route](#tunnel-options) on the destination server. HAProxy/Realm create a new outgoing connection. HAProxy PROXY metadata requires compatible configuration in the receiving application and does not change the outgoing packet's network source address.

## Load balancing

Add more than one destination to a connection. Weights are relative shares, not priorities: a higher value directs more new connections toward that destination when the algorithm uses weights. They default to one.

| Engine | Supported behavior |
| --- | --- |
| nftables | Weighted random or round robin with optional timed memory, source IP affinity or stable weighted affinity. Optional backup destinations and automatic failover for TCP and UDP. |
| iptables | Weighted random for TCP and UDP. Optional automatic failover in the panel. |
| Realm | TCP/UDP round robin or source hash; no active health checks in this adapter |
| HAProxy | TCP round robin, leastconn, source or primary/backup, with TCP checks |
| FRP | TCP destination groups and connection checks |
| rathole, Backhaul, GOST | One destination per instance; no balancing in these adapters |

### Keeping the same exit

With **Weighted random** or **Round robin**, two apps using one VPN can open separate connections through different exits. In the nftables editor, **Use source IP affinity** changes the draft. Review the selection before saving.

With **Source IP affinity**, the same source IP seen at the entrance selects the same destination even after reconnecting days later. Clients sharing a public IP share the choice. Changing the active destinations, order or weights can send new connections elsewhere. Older sessions can still be using their original exit.

### Keeping an exit stable during maintenance

For a VPN pool, select **nftables → Destinations → Load balancing → Stable source IP affinity**. Existing forwards retain their method until you save a change. Switching methods can move a large share of new connections. Use the preview and consider a quiet maintenance window.

- The entrance hashes the public source IP it sees. Reconnecting with that IP uses the same exit while membership and weights stay the same. TCP and UDP use the same assignment. A different public IP can choose a different destination. A shared public IP groups clients together.
- Reordering the list or saving unchanged settings moves no assignments. Removing one of eight equally weighted destinations typically redirects about one eighth of the hash space. Adding a ninth takes about one ninth. Restoring the original IP, ports, weights and active set restores the original mapping in any order. For several ports on one IP, the highest configured port weight in the selected role sets the share of that IP. Its eligible ports split that share by their own weights. With weights 4 and 1, they receive about 80% and 20% of that IP’s share. Losing either port keeps the IP as long as the other remains eligible. Removing the highest-weight port from the configuration can change the IP weight.
- **Upgrade notice.** Stable affinity now selects the IP before the port. The first rule rebuild after an upgrade can change the exit for new connections, including pools with one port per IP. Plan a quiet window. Established NAT entries retain their existing translation.
- IPv6 uses the full address by default. **Stable IPv6 affinity (/64)** groups addresses sharing the first 64 bits. Use it only if that prefix identifies the intended group.
- **View each destination’s share** shows how 4096 buckets divide between active destinations, assuming they are healthy. The comparison covers saved and proposed settings for literal addresses and a single port mapping. DNS results and temporary health exclusions can change the actual spread. A very low weight may receive zero buckets. Increase it or reduce the other weights. Percentages describe hash space, not measured users, bandwidth or existing sessions.

For a pool of literal IPs, open **⋯** on a destination and save the edit. **Drain** stops assigning new flows while existing mappings continue. Keep the backend running until the remaining sessions end. **Block destination traffic** also blocks traffic on existing mappings and requires single destination ports. A pause does not delete those mappings, so a client may need to reconnect. **Return to service** makes the destination eligible again. Keep one active destination. These choices survive reboot and take precedence over automatic failover. Monitoring skips destinations under maintenance.

In Health, expand a failed ping in the destination report to see whether another TCP check on that IP answered within a minute of the sample. This clue uses existing measurements. A responding port may belong to another application. The server card also flags recent tracking errors alongside high table usage.

### Redistributing clients and resetting flows

In **Connections**, open **⋯** on an enabled listener. Open the destination list or the **Destinations** tab for **⋯** on a specific endpoint. Actions open a review before applying. Shared destination lists are maintained in **Destination groups**. Each member retains its own hash and flow state.

- **Redistribute clients** applies to nftables source affinity with multiple eligible literal targets. **New seed** saves a new assignment across refresh and reboot. With 8 equal exits the expected change is about 87.5%. Some clients may keep the same exit. Existing connections keep their translations by default, so a client can temporarily use multiple exits. Match the same seed and pool when comparing saved assignments.
- **Rotate list** is available for ordinary source affinity with independent, equal-weight, distinct primary IPs all in service. It moves the first destination to the end. All assignments change when every destination is eligible. Temporary health exclusions invalidate that guarantee.
- **Partial rotation** is for stable affinity including IPv6 /64. The slider is an absolute setting. It exchanges pairs of buckets while retaining each endpoint’s share. Zero undoes the exchanges for the current seed. The preview reports the fraction of mappings that actually differ, including an IP-only comparison when ports share an address. The denominator is hash space. Public IP sharing and traffic skew affect real users.
- **Reset flows** removes matching conntrack records for the current literal destination list, optionally limited to one destination and TCP or UDP. Direct reset requires a single listening port on nftables or iptables. On nftables, **Estimate affected records** counts all matching states on demand, including closing TCP connections. Allow 30 seconds between scans, shared with active counts and port checks. An unavailable count is unknown. Identical translations cannot be distinguished by ingress interface.
- A reset preserves the hash and timed memory. Clients may reconnect to the same destination. To forget timed choices, clear memory separately. **Also reset existing flows** saves redistribution first and then requests a reset under the new revision. If this second step fails, inspect the saved state and retry only the reset. Deletions cannot be undone. TCP may stall before reconnecting. Choose a quiet period to avoid a burst of retries.

For an independent nftables pool, use **Drain** to leave existing flows open. Manual return is the default. A single timed return per listener is available for TCP or TCP+UDP with one port on that destination. After 15 minutes, one hour or two hours, the local broker needs three successful TCP connections at least 15 seconds apart. A failure keeps the drain in place and retries after a minute. This checks TCP reachability only. Use manual return for application or UDP verification. A disabled listener waits until enabled. Restarting the broker preserves the deadline and restarts the success count. **Return to service** cancels the timer and restores normal eligibility immediately. For group windows use the existing group schedule.

In **Destinations**, request an active count twice to compare draining with the first sample in that view. Closing the view resets this baseline. Long-running sessions can persist indefinitely. Draining never forces a disconnect at zero or on a deadline.

### Remembering an exit for a limited time

Choose **Weighted random** or **Round robin** under **Destinations**, then turn on **Remember each source IP**. Choose a preset or enter 5–604800 seconds. The switch starts at 30 minutes. Use at least two literal IP destinations, each with one port. For IPv6 use the same port on all destinations.

For example, with 30 minutes selected, a new flow at 10:20 extends a choice made at 10:00 until 10:50. With no more new flows, a reconnect at 11:00 triggers another selection. It can choose the same exit. Existing sessions keep their NAT mapping on expiry. Traffic over an open session does not extend the timer. The entrance cannot detect the VPN switch.

- All new flows with the same visible source IP share the choice for one rule, including TCP and UDP on a combined listener. Separate rules, a different public IP or the exit server's own routes can give different results. Clients behind one public IP share the choice.
- Saving unchanged settings, renaming or reordering preserves memory. Failover and maintenance forget only assignments to destinations leaving rotation. A recovered peer can receive new choices. Sources already moved to a healthy peer stay there until their timer expires. When a primary returns, backups leave rotation and their timed assignments are removed. Editing the configured endpoint list, weights, listener, method or timer starts fresh. Disabling the rule or restarting the server clears memory. Capacity defaults to 131072 source IPs per rule. Under **Remembered IPs** you can choose 8192, 32768, 65536, 131072 or 262144. A different capacity starts an empty map. Larger maps can use more kernel memory. If a new entry cannot be stored, forwarding continues without guaranteed affinity for that source.
- For long-lived VPN sessions where a stable exit matters most, prefer **Stable source IP affinity**. It has no per-source timer.

### Primary and backup destinations

Open **⋯ → Make backup** on one or more literal nftables destinations. Keep at least one primary. Dragging preserves roles. Weights apply within the selected group. For example, with six primaries and two backups, losing one primary leaves five sharing new flows. When the last primary leaves rotation, the available backups share new flows. The first returning primary takes new flows after its recovery hold. Existing connections do not migrate.

Enable monitoring and **Automatic failover** to respond to probe failures. With automatic failover off, draining or pausing all primaries still activates backups. If every active destination fails its probes, the existing all-down fallback retries the primary group, or the backups when all primaries are under maintenance. Save **Make all primary** to remove the tier.

### Destination groups

When two nftables listeners such as 4901 and 4902 should point to the same eight destinations, a group lets you change the set once. Keep separate lists for different locations or server pools. Hover or focus the question mark for an example, or tap it on a phone. Both choices replace the selected lists and switch single-target members to stable source IP balancing. Detaching a member later keeps its current destinations and method.

Open **Connections → Destination groups** on the server that owns the listeners. Use **New group** for a shared list or **Apply once** to copy destinations without linking the connections.

1. Give the group a unique name, for example `DE-Reality`. Use 1–32 Latin letters or digits, with dots, underscores and dashes allowed after the first character. Select the listeners that should receive the same ordered destinations. The selection includes disabled connections. Filtering the main page has no effect on this list.
2. Check every address and port. Under **Templates and bulk editing** copy a saved pool, apply one port to all, equalize weights, or make the last destination the only backup. These commands change the draft. The destination menus also allow manual drain, stop, resume, and primary or backup selection.
3. Optionally enable **Schedule a drain**. Choose an active destination, start and return time in the browser's time zone. Schedule one period per group, starting within 365 days and lasting 1 minute to 7 days. Keep at least one other active destination. The broker stops sending new connections to the selected destination during the interval. Established flows can continue. The destination becomes eligible again at the end, subject to health and backup policies.
4. Open each row in **Review changes**. Verify additions, removals, roles, affinity and memory impact. A single-target listener switches to stable affinity. Protocol, entrance, SNAT, existing multi-target balancing method, timed memory settings and health settings stay local to each member. A shared group does not share the kernel memory map between listeners.
5. Apply after review. Optionally choose a 2, 5, 10 or 30 minute confirmation period. Use **Keep changes** after testing traffic, or **Revert now**. A failed apply attempts to restore all changed members. An identical save skips the reload.

**Example.** To share eight servers on port 43582 between two compatible entrances, select both listeners, copy the connection with the eight destinations as the template, and verify both reviews. Changing one destination weight in this group subsequently changes both listeners. Sharing redirects all new flows according to the new list. Confirm that every backend supports the selected protocols.

Only nftables connections on the same server are supported. Each group contains 2–32 distinct literal IP and port pairs of the correct family. A transaction covers at most 128 listeners including detached members. An existing connection can belong to one group. Deselect it to keep a private copy. **Ungroup** keeps the last list for every member and cancels the scheduled drain. Removing the last connection also removes its group. To change a scheduled list, cancel the schedule first. During a drain, cancelling releases only that scheduled destination.

The broker must be running for scheduled transitions. A busy server or pending Safe Apply can delay them. An entirely missed window will not start after its end. The group card summarizes known checks from enabled members. No reports means no inferred health. Group names and times travel with backups. Ungroup before downgrading to an engine without v7 support.

### Simulate destination failures

Open **Connections → connection name → Destinations → Simulate destination failures** for an nftables listener with 2–32 fixed IP destinations. The simulation starts with the saved configuration. It neither tests reachability nor changes forwarding.

1. Select one or more addresses to mark them unavailable. When monitoring reports exclusions, **Use reported exclusions** copies that selection once. **Simulate loss of all primaries** shows backup takeover if backups are available. Drained and stopped targets stay out.
2. **View impact** returns to the comparison. With eight equal destinations, excluding the third changes 32.14% of the ordinary source hash space. The stable result depends on the endpoint addresses, ports and weights. Its numerator counts displaced buckets out of 4096. When some changes affect only a port, the preview shows a separate percentage for exit IP changes. Each method is compared with itself before the outage. These are not measured user percentages or the impact of switching methods.
3. The rows compare baseline and simulated shares for the configured policy. For random, round-robin and timed policies, shares describe fresh choices. A failed target can still be selected if automatic failover is off. When no usable target remains, the engine may keep fallback rules. A dash means no usable share can be predicted.
4. Select a failed target again to simulate recovery or choose **Restore all**. With the same ordered pool and weights, the original hash assignments return after full recovery. This does not migrate open connections. Checks, hold times and session expiry can delay what clients see. Closing the preview clears the scenario.

### Checking exit load

Open **Connections → connection name → Destinations**. The first snapshot loads on opening the tab. It works with health monitoring off. The health badge and outage history depend on monitoring.

- **Start live rates** reads counters every 10 seconds, or 15 seconds at the slower live refresh setting. Enable live refresh first if paused globally. Only the visible view polls. After two readings, expand **Details** for a 1, 5 or 60 minute chart. Drag or use the arrow keys to inspect samples. The browser keeps up to 360 intervals in this view. Leaving it, a counter reset or a gap over 35 seconds starts a new series. The last five available outages and recoveries come from Health.
- **Target flow share** uses weights after maintenance, reported exclusions and primary selection. With eight equally weighted active destinations each target is 12.5%. The marker applies to new flows. A large transfer can dominate bytes. A weight hint is advisory. Check sustained imbalance, shared public IPs and available capacity before editing weights.
- **Count active connections** takes a manual snapshot of established TCP and tracked UDP, including idle UDP. It matches the original listener address and port, protocol and translated destination. Interface and VPN account identity are unavailable. This check shares the 30-second cooldown with **Check ports**. Both need the `conntrack` utility.
- For timed memory, **Count IPs** shows occupancy with warnings at 80% and 90%. This separate manual check can run once every 30 seconds. **Clear memory** requests confirmation for this listener. It forgets its choices immediately. Open connections keep their NAT mappings and new flows can create entries at once. Clearing memory cannot be undone.
- Review edits for additions, removals, role, maintenance, weight and listener changes. The memory preview assumes unchanged runtime eligibility. Saving an identical row preserves counters and skips rule apply, backup and the automatic revert timer. Health changes still save separately. Use the explicit maintenance refresh to repair runtime drift.

1. For enabled nftables forwards, switch between new flows and bytes. **To destination** and **From destination** count bytes separately. Totals cover the current rules, so an apply or failover can reset them. Draining can still show bytes from earlier flows. A paused destination has no accept counters and shows a dash.
2. With masquerade on nftables or iptables, **Check ports** estimates SNAT pressure using the `conntrack` utility. It groups tracked translations by outgoing server IP, destination IP and port, and protocol. Multiple listeners can compete for the same ports. It shows up to 12 busiest groups. A scan can run once per server every 30 seconds.
3. The reading uses 64,512 high ports (1024–65535) as a reference. An early notice appears at 70%, a warning at 80% and high pressure at 90%. These are manual snapshot warnings. Available capacity depends on allocation and competing traffic. Check again during peak hours before changing routes. For sustained pressure, consider another listening port on the destination or a separate exit.
4. **Nodes → Compare server load** compares the currently filtered servers. Select a measure to sort by CPU, memory, connection table usage or worst reported GRE loss. Remote observations older than three minutes or from offline nodes are left out of the ranking. Select a name to inspect the server.

### Planning source capacity

In **Connections → Destinations → Plan SNAT capacity**, enter simultaneous flows for a single protocol. Count the connections reaching this listener, since one VPN user can have several. For nftables with fixed destination addresses and single destination ports, the panel estimates the busiest group now and after losing each eligible destination in turn. It reports the worst case and the total number of source addresses for an 80% planning limit. With eight equal destinations and one million TCP flows, the estimate is three source IPs both normally and with seven remaining. A lone primary can fall back to backups. Without an alternate the panel says so.

This is a browser calculation using configured roles, maintenance and weights. It creates no traffic. Live exclusions, sticky clients behind shared addresses, other listeners, provider limits, packet rate and the separate host conntrack ceiling can change the result. Check actual pressure during busy periods.

For sustained port pressure, open **Edit → Destinations → Advanced**. Keep masquerade and enable **SNAT address pool**. Choose 2–16 distinct local IPv4 addresses assigned to the outgoing interface used by every destination. Include only addresses routed by your provider and accepted by all backends. The panel never assigns an address or changes provider routing. Saving an enabled pool requires all addresses. At boot, during refresh or on failover, the engine skips the affected listener and warns with its ID. Other listeners continue. Restore the address on the correct interface and use **Maintenance** to refresh rules or wait for the address check. For boot errors, check the journal of gre-manager-forwarding. Correct the list before removing an address.

The kernel rotates sources independently per destination rule and protocol for new flows. Existing flows keep their translations. A pool changes what the backend sees, while the VPN exit and source affinity are selected separately. Disable the pool to return to automatic source selection. Older engines cannot load pool records, so disable the pool and save before downgrading.

### Reading the protection step

With **Automatic failover** enabled, the review shows the destination check interval and consecutive failures and successes needed to remove and restore a destination. For example, a 5-second check can run alongside 30-second general monitoring. The counts are thresholds, not a guarantee of reconnection time. By default TCP and combined TCP/UDP forwards check TCP reachability. UDP-only forwards use ping. Neither verifies a complete VPN session.

**Health check method** controls scheduled checks. Keep Automatic for existing behavior. Choose TCP to check an optional dedicated service port when a UDP destination ignores ping. Only do this if that service reflects the UDP application. All ports sharing the same IP and check port share the result. Ping also groups ports by IP. For web services choose HTTP or HTTPS (HEAD /, 200–399), or TLS handshake for certificate verification. Enter the server name if the certificate requires it. The panel always connects to the configured IP. The manual test and Diagnostics keep their standard checks.

For nftables, **Traffic only** observes counters without destination probes or automatic failover. Silence and one-way traffic remain unknown. **Automatic + traffic** adds direction to the normal health result. Traffic direction never determines routing. The first full round sets a baseline. See [scheduled checks](HEALTH-AND-MAINTENANCE.md#scheduled-method-per-forward) and [Ping replies](FIREWALL.md#ping-replies).

The panel excludes failed destinations while at least one alternative remains. A client may need to reconnect. Without the optional `conntrack` command, new connections can still use a healthy destination but the panel cannot clear stale mappings for the failed one.

### Keeping an unstable destination out of rotation

In **Health → Settings**, choose the kernel forwards that use automatic failover. **Delay return to service** is off by default. Enable it to require another 1–900 seconds of successful checks after the recovery threshold. The form starts at 60 seconds. With 2-second checks, a 3-second timeout on another destination does not restart this timer. A failed check restarts the wait. A recovered destination can return immediately if no healthy alternative remains.

**Extend the wait for repeated outages** doubles the delay for each confirmed outage within 10 minutes of the previous one, up to 15 minutes. A 60-second delay becomes 1, 2, 4, 8 and then 15 minutes. These settings apply to all selected forwards on this server. Expand a row under **Health → Status** to see the earliest return time and the outcome of the last flow cleanup.

Editing weights, reordering endpoints or adding another destination keeps the failed IP and port excluded. A replacement at a different IP or port is a new endpoint. Source IP affinity can still redistribute new connections when the active list changes.

## Editing and deleting

Lists can be filtered and sorted, and several entries can be selected for bulk enable, disable or delete. A filtered selection never becomes the complete state being saved. Edits preserve enabled state, source policy and supported advanced options; a concurrent change to the same record makes the stale edit fail. A connection's actions include its service status, recent logs and restart.

HAProxy options (timeouts, health checks, limits, the VPN preset, PROXY metadata and logging) are under the connection's advanced settings. Compatible changes use worker reload with readiness checks; service/file-descriptor changes may require restart. See [HAProxy](HAPROXY.md).

## Reverse tunnels

Not sure which method fits? **Guide me** (on the GRE and Reverse tunnels pages, or *New tunnel guide* in the command palette) asks for your situation — GRE is blocked, upload from Iran stalls, plain TCP is filtered, many short connections, UDP traffic or the real client IP is needed — and suggests the method that fits best, measured where we have numbers, with alternatives. It then opens the two-server GRE setup or a reverse tunnel form already filled in; nothing changes until you review and save.

The reverse form asks four things: the **engine** (cards show what each is good at; an engine that is not installed can be installed right there), **how the servers talk** (the measured presets first, every transport under *All transports*, then the protocol), **this server** (its role, the entrance address, the ports and a shared token that is already generated) and, where the engine sets it on this server, the **service**. After saving, the tunnel's details open at **Other server**: the opposite role and every value both ends share, with one **Copy the code** button for the other panel.

**Quick connect** on the Reverse tunnels page makes both ends for joined servers. Choose an entrance and one or more destinations, the engine and the ports. Each destination dials the entrance. Review missing engines before confirming. The panel generates the token and keys, installs a missing engine and shows each tunnel's progress ([Tunnels between servers](PAIRED-CONNECTIONS.md#new-tunnel)).

Without a joined server, choose **Set up by hand**. After saving you get a **settings code**: on the other server's panel open **Set up by hand → I have the other server's code**, paste it, and that end's form fills itself with the opposite role. The code contains the shared token, so keep it private. With rathole's Noise it also carries the entrance's public key, so set up the entrance first. The code stays in the tunnel's details under **Other server**. Or enter the values yourself:

### Managing reverse tunnels

- **Edit** changes the engine, transport, protocol, addresses, ports, service and token. An empty token field keeps the saved one. The review lists each change. The tunnel stops for a few seconds; if the new settings do not start, the previous ones come back by themselves. The technical name and this server's role stay.
- When both servers hold a changed value, the other server needs the same change and the tunnel is down until then. Its new code opens after saving: paste it into **Edit → I have the other server's code** on that server.
- Another engine is a new service: its health and usage history start again.
- **Duplicate** opens a new form with the same settings, a new token and an empty name. Choose free ports.
- **Restore points** keep each tunnel with its keys from before an edit, delete, IP change or restore (the newest 60). Restore the same moment on both servers if you changed both.
- The switch turns a tunnel off, also after a reboot. A tunnel made from **Nodes** keeps its TLS certificate through edits; TLS and WSS of rathole cannot be chosen for other tunnels here.

### Engines and transports

Open **Reverse tunnels** on each server: the public entrance and the destination. Match service name, control/public ports and shared token. FRP supports TCP, WS, WSS and QUIC transports, and *TCP + UDP* on one public port. TCP Mux here means stream multiplexing, not HTTP CONNECT tcpmux. WSS requires existing certificate/key files at the entrance and trust configuration at the destination.

rathole offers *Noise NK · encrypted* (default), *Plain TCP · faster* and *WebSocket*; both servers must use the same one. WebSocket is not encrypted either and needs the x86_64 rathole build on both servers. Plain TCP needs no key and uses much less CPU, but does not encrypt the tunnel, so choose it only for traffic that is already encrypted. With Noise, the destination needs only the entrance's public key, which the settings code carries. *TLS* and *WSS* (encrypted, WSS looks like HTTPS) are offered only where both servers are set up together (**Nodes → Tunnels between servers**), which makes the certificate and copies it to both servers; both need the x86_64 build. Private keys and tokens remain in restricted configuration files. UDP uses a TCP-based transport in this adapter, which can add delay on lossy paths. Removing one endpoint does not remove its peer.

Backhaul sets the destination service on the **entrance**: its IP (IPv4) and port, as seen from the destination server; the destination only needs the entrance address, control port and token. Pick a preset: *Fastest (TCP)* (TCP and UDP), *Many connections (TCP mux)* for many short connections, or *Looks like HTTPS (WSS mux)* where plain TCP is filtered. WebSocket, WS mux, WSS and UDP are under **Transport**; both servers must use the same one. WSS uses a certificate the entrance creates, so the destination does not verify it: the token is the authentication. Backhaul never changes host-wide network settings from this panel; use **Optimization** for that.

GOST sets the target on the **destination**, like FRP and rathole. Pick a preset: *Fastest (TCP)*, *Looks like HTTPS (WSS mux)* or *Looks like an API (gRPC)*; TLS, WebSocket, HTTP/2, KCP and QUIC are under **Transport**, and every transport carries TCP, UDP or both. The shared token is the only login to the entrance relay, so keep it secret: anyone with it could open other ports on the entrance. QUIC and KCP need a path that passes UDP; between Iran and Germany QUIC was blocked and KCP was very slow.

## Restore and cleanup

**Change history** restores managed forwarding/relay restore points. GRE tunnels have their own **Restore points** on the GRE page; neither restores FRP/rathole instances, certificates or global host settings; **Backup & restore** creates an encrypted portable backup of the server's configuration.

To move to a new server, install the panel there, open **Backup & restore → Restore backup** and choose the file. The panel suggests this server's address in place of the old one, installs missing engines, then starts GRE tunnels, reverse tunnels and forwards in order and shows the result of each. Failed items can be tried again on their own. One command does the same over SSH: `install.sh --restore FILE`. Turn off the old server first, and update the address on the servers at the other end ([Backup and restore](BACKUP-RESTORE.md)).

Servers set up with the v13.x scripts can retire their old forwarding script, Simple GRE and tuning files; see [Retiring old installations](REMOVAL.md#retire-old-installations).

## Read-only checks

```bash
bash gre.sh --version
sudo bash gre.sh --validate
sudo bash gre.sh --plan
sudo bash gre.sh --doctor
sudo bash gre.sh --haproxy-status F000001
```

Omit `sudo` when root; replace the example connection ID. On a panel server the engine is also installed as `/usr/local/lib/gre-manager/manager.sh`. Checks do not prove end-to-end health or capacity. Plan output contains addresses. See [Command line](COMMAND-LINE.md) and [Operations](OPERATIONS.md).
