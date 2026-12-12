# User guide

**English** · [فارسی](fa/USER-GUIDE.md)

Tunnels and forwards are managed in the web panel. Install it as described in [Install, update and remove](INSTALL.md); [Scenarios](SCENARIOS.md) helps choose a setup. Since v1.6.0 there are no terminal menus: `gre.sh` is the panel's engine, and run without arguments it installs or updates the panel.

## Where things are

| Panel page | Purpose |
| --- | --- |
| Overview | Live dashboard: server status, live traffic, a map of every path with its state and speed, tunnel health and the items that need attention |
| Connections | iptables/nftables forwards, HAProxy and Realm relays: create, edit, balance, enable/disable |
| Traffic usage · Health | Optional per-connection accounting: live speed, usage over time, customers and quotas; uptime and outage history. Both pages list forwards, GRE tunnels and reverse tunnels in separate sections, or, with **Group by → Route**, each GRE tunnel with the forwards that ride on it |
| Nodes | Other servers, coordinated GRE or reverse-tunnel setup between two servers |
| GRE tunnels · Reverse tunnels | Server links and FRP/rathole/Backhaul/GOST reverse connections on this server |
| Firewall · IP addresses | Host firewall and access rules; what uses each address, IP changes and additional IPs |
| Maintenance · Optimization | Scheduled refresh/restart, conntrack pressure; opt-in kernel and network-card settings |
| Tunnel engines | Install and update iptables/nftables, HAProxy, Realm, FRP, rathole, Backhaul and GOST |
| Change history · Backup & restore | Restore points for managed forwards; encrypted portable backups |
| Settings | Language, appearance, HTTPS certificate, password, two-factor sign-in and sessions, notifications, metrics export and updates |

**Ctrl K** (or the search button on phones) jumps to any page, connection or creation form.

**Auto-refresh** on the Overview, Traffic usage and Health pages sets how often the page fetches new data, separately for live rates (1, 2, 5 or 15 seconds; also on the live cards themselves, where the button reads **Live 1s**), usage counters and health checks (*Auto* follows the server: the usage interval or the monitor interval; 5 or 15 minutes wait longer). *Off* freezes live rates and loads the others only when the page opens or you press **Refresh now**. The choice is kept in this browser and is shared between the pages; the server keeps collecting either way.

The browser's **Back** button closes an open form or menu first. If the form has unsaved changes, it asks before closing.

## First setup in one click

On a new panel, **Overview → Get started → Recommended features, in one click** turns on health checks, traffic usage and daily backups. Each can be changed or turned off on its own page. `install.sh --features recommended` does the same during installation.

## Your own dashboard

The button beside **Auto-refresh** on the Overview opens **Arrange the dashboard**. Drag a section by its handle or use the arrows, and switch off what you do not need; the page changes behind the window. **Needs attention** appears only when something is wrong and cannot be hidden. The order is kept in this browser, and **Back to default** undoes it.

## A warning when the server is busy

With health checks on, the panel tells you when CPU, memory or disk stays above 90 percent for five minutes: in **Needs attention**, in the bell and, when you have set one up, on Telegram or a webhook. Change the limits or the time in **Health → Settings**. If you installed an earlier version, turn on **CPU, memory or disk use stays high** once in **Settings → Notification channels**.

## Reading the Health page

1. The sentence at the top says how many paths are healthy and names the one with a problem.
2. **Fix these first** gives the likely cause of each problem and a button to fix it. For example, *The path is probably blocked, not the server* means the other server is online but does not answer from here: try another port, IP or tunnel method.
3. The list below shows every path on one time axis. Problems in the same column happened at the same time and usually share a cause.
4. **Excellent, Good, Fair** and **Weak** come from ping, jitter and packet loss. Open a row for the history and **Busy hours**, the part of the day when the path is slower.

## Reading the Connections page

1. The icon beside the name is the state: green *nothing known blocks it*, amber *needs a look*, red *stopped or blocked*.
2. The line under it is the route: where users connect, then where their traffic goes. Dots move along it only while there is traffic; a cut, dashed line means the path is stopped or blocked.
3. **Received** and **Sent** are the speed now and **Ping** is the last answer time of the destination (health checks must be on). The bars beside the ping show how good the path was in the last hour. Its color says the rest: green is good, amber is slow, red is no answer. Select the speed to see its last minute as a chart; a faded speed means the connection is idle. Phones show the speed on the line between the two addresses, green arrow for received and blue for sent; the table shows the ping above the line and the speed beside the state.
4. Select a destination to copy it. Several destinations show one dot each; select them to see every address with its state and answer time.
5. The switch turns the connection on or off. Select the name for speed, health, usage and firewall in one panel.

On a phone, search, filters and order are in the row above the cards; **Select** and **Reorder** are in its ⋯ menu.

## Reading the Traffic page

- **Live throughput** and **Busiest now** show what moves at this moment. Point at the chart to read an earlier second.
- **Traffic over time** shows an hour, a day, a week or a month. Select a connection under the chart to see only its traffic; select it again to see all.
- **Quota outlook** shows how full each quota is and when it fills at the current pace. Set a quota and a customer name in a row's menu, **Customer & quota**.
- **Customers** adds up everything one customer uses; **Copy report** gives you text to send. Set a price per GiB in **Traffic collection** to see the cost too.

## Tunnel to a foreign server

The common setup: users connect to an entrance server, and their traffic travels through a GRE tunnel to a foreign server where the service runs. Install the panel on the entrance server and open **Connections → Two servers** (also in Ctrl K as **Tunnel to a foreign server** and in the Overview's **Get started** list):

1. **Tunnel:** the foreign server's public IP. This server's address, the lowest free tunnel ID and MTU 1430 are filled in; change them if needed. Both addresses must be the same IP version.
2. **Ports:** the public ports on this server (`443`, `443,8443` or `2000-2100`) and the protocol. The foreign server receives the same port numbers. Turn **Forward ports through the tunnel** off to create only the tunnel.
3. **Review:** the route (users → this server → GRE → foreign server, with the inner addresses) and the values to enter on the foreign server, each with a copy button.

**Create** adds the GRE tunnel with this server as Side B (`10.0.ID.2`) and then a kernel forward to the foreign end `10.0.ID.1`. If the forward fails, the tunnel is kept, the reason is explained, and **Try again** retries only the forward. On the foreign server, install the panel and add the same tunnel under **GRE tunnels** with role Kharej / Side A, this server's IP as the other server and its own IP as the listen address. Allow IP protocol 47 between the servers, including any provider firewall. **Open Health** afterwards shows when the tunnel comes up.

When both servers are Nodes, **Nodes → Connect two servers** creates both GRE ends from one form instead; see [Connect two servers through Nodes](PAIRED-CONNECTIONS.md).

## One entrance, several exits (Hub)

When users connect to one server and their traffic leaves through several foreign servers, manage everything from the entrance panel. The foreign servers need only the Agent; they need no panel or manual entry.

Until the first exit is connected, the Hub tab shows these steps and checks each one off.

1. On the entrance, turn on the Controller once (**Nodes → Help** shows the command).
2. **Nodes → Hub → Add servers**: choose how many servers. Paste the one-line command shown, which already contains the code, on each foreign server as root. Each appears under its hostname.
3. **Connect N servers**: one tunnel to each, created on both servers. Choose GRE (free IDs and the MTU you choose) or a reverse engine (Backhaul, GOST, rathole, FRP) with its transport; reverse tunnels take consecutive ports on this server from the first control and public ports, one pair per exit. The tunnels are made one after another and confirmed automatically; progress shows on each card.
4. **Set MTU on both ends** changes the MTU on this server and the exit together, for example after an MTU test.
5. **Forward through exits** forwards ports on this server to the same ports on the chosen exits. **Keep each client on one exit** or **Spread connections evenly**; health failover skips an exit that stops answering.

A server installed without `--operations` is listed but cannot be connected from here; run the install command again with that option.

To add a single server, use **Nodes → Add server**: give it a name, choose whether this panel may create tunnels there (`--operations`, on by default) and whether it sends traffic summaries (`--traffic`), and run the one-line command on that server. With no other server yet, the Nodes tab shows the same steps. The command starts with a space so the code stays out of the shell history; **Enter the code by hand instead** keeps the older two-part way (command, then the code at a hidden prompt). See [Paired connections](PAIRED-CONNECTIONS.md#hub-one-entrance-several-exits).

## Find the best tunnel (Lab)

Not sure which method suits your servers? **Nodes → Lab** (or **Find the best method** on the Hub) tries them for you.

1. Choose one to four exit servers and a set of methods. **Quick** is a good first test; **Looks like web** suits networks that cut unknown traffic. Each test takes about half a minute, longer the first time an engine is installed.
2. If this server has a firewall, open the test port shown on the form.
3. Press **Start**. Each method is built as a temporary tunnel, measured and removed. Your own tunnels are not touched; speed tests use the full link for about 10 seconds each, so prefer a quiet moment.
4. Choose what matters most (speed, low latency, stability, light on CPU) and read the recommendation. The number in each ring is a score out of 100, green for *Excellent*, blue *Good*, amber *Fair*, orange *Weak*; red means the path stalls and gray that it did not connect. A trophy marks the best method of each server. Choose a cell, then open a row for its speed curve, jitter, UDP loss and engine CPU.
5. **Build** creates the recommended tunnel on the tested servers. **Set up by hand** opens the two-server form with the same choices.

*Stalls* means the connection opened but data stopped, which is how throttled paths from Iran usually look. Results are a short sample: test again at a busy hour before you decide. They stay until the panel restarts. How scores work: [Tunnel Lab](PAIRED-CONNECTIONS.md#tunnel-lab).

## GRE between two servers

Open **GRE tunnels** on each server and create the tunnel with opposite roles: Kharej on one side, Iran on the other. The labels only name complementary roles; the servers need not be in those countries. With Nodes, **Nodes → Connect two servers** sets up both ends from one form.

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
- With Health monitoring on, each tunnel card shows its **link quality**: current latency, the last checks as a line, uptime over 24 hours and one bar per hour.

### Tunnel options

**Edit tunnel → Tunnel options** has two optional switches. Both are off by default; plain GRE (protocol 47) stays the normal tunnel and existing tunnels are unchanged.

- **Return route for the client IP.** For a forward that keeps the client's address (**Advanced → Source address → Preserve client IP**), the destination must send its replies back through the tunnel. Turn this on for the tunnel on the destination server: replies from its inner addresses (for example `10.0.ID.1`) leave through the tunnel instead of the server's normal route, so the service sees and logs the real client IP. Services that listen on the host or use Docker host networking are covered; services in Docker with published ports (bridge networking) are not.
- **GRE over UDP** wraps the tunnel in UDP on one port (FOU), for paths that block or slow protocol 47. Turn it on at both ends with the same port (suggested 5500 + ID) and allow that UDP port in both servers' and providers' firewalls. IPv4 only; the MTU must be 1464 or less. Turning it off returns to plain GRE.

## Creating a forward or relay

Open **Connections → New connection**. The short form asks for ports and destination; **All settings** adds the method, name, limits and monitoring.

1. Enter local ports, for example `443,8443` or `8000-8003`.
2. Enter the destination IP and port. Combined `203.0.113.20:443` and `[2001:db8::1]:443` are accepted.
3. Choose TCP, UDP or both for Realm or kernel forwarding. HAProxy is TCP-only.
4. Read the notes under the fields: whether the ports are free and whether the destination answers. **Test before saving** checks both again. A destination that does not answer can still be saved.
5. Review the mapping and apply. Names are automatic unless you set one; advanced settings are optional.

Up to 32 ports or ranges are accepted in one setup. For iptables/nftables a range such as `2000-2999` (up to 4096 ports) stays one record and one rule; HAProxy and Realm get one record per port. Ports map to the entered destination port, keep their local numbers, or (nftables) map in order to other ports such as `3000-3999`. The destination can be a domain name: it is checked when entered and looked up again when its DNS answer expires (1–15 minutes), or on a fixed interval you choose. See [Port ranges, domains and DNS](PORTS-AND-DNS.md), which also covers the server's own resolvers.

## Listen addresses and source policy

HAProxy and Realm default to all local IPv4 addresses. Kernel forwarding also defaults to all local addresses of the destination family: `0.0.0.0`, or `::` for an IPv6 destination. **Advanced → Listen IP** limits a connection to one assigned address; the panel suggests this server's addresses. An all-addresses forward reserves its port and protocol on every IP, so the port must be free on all of them. Additional IPs on a separate interface or gateway may also need policy routing for replies; see [IP addresses](IP-ADDRESSES.md). A cloud-NAT address may be private; review the address before applying.

The usual source policy is `masquerade`. On a server whose uplink interface holds several IPv4 addresses (an additional IP, or an old address after an IP change), the manager uses the route's preferred source address instead, so the destination always answers an address that reaches this server; see [Operations](OPERATIONS.md). On hosts with Docker or UFW, nftables forwards also get an owned iptables accept so their `FORWARD` DROP policy does not block them. Preserving the client IP for a kernel forward requires a valid destination return route; over GRE, turn on the tunnel's [return route](#tunnel-options) on the destination server. HAProxy/Realm create a new outgoing connection. HAProxy PROXY metadata requires compatible configuration in the receiving application and does not change the outgoing packet's network source address.

## Load balancing

Add more than one destination to a connection. Weights are relative shares, not priorities: a higher value directs more new connections toward that destination when the algorithm uses weights. They default to one.

| Engine | Supported behavior |
| --- | --- |
| Kernel forwarding | TCP/UDP weighted distribution; no destination health checks |
| Realm | TCP/UDP round robin or source hash; no active health checks in this adapter |
| HAProxy | TCP round robin, leastconn, source or primary/backup, with TCP checks |
| FRP | TCP destination groups and connection checks |
| rathole, Backhaul, GOST | One destination per instance; no balancing in these adapters |

Balancing selects destinations for new connections; moving an existing connection without interruption is not guaranteed. A successful TCP check does not prove the complete VPN/application is healthy.

## Editing and deleting

Lists can be filtered and sorted, and several entries can be selected for bulk enable, disable or delete. A filtered selection never becomes the complete state being saved. Edits preserve enabled state, source policy and supported advanced options; a concurrent change to the same record makes the stale edit fail. A connection's actions include its service status, recent logs and restart.

HAProxy options (timeouts, health checks, limits, the VPN preset, PROXY metadata and logging) are under the connection's advanced settings. Compatible changes use worker reload with readiness checks; service/file-descriptor changes may require restart. See [HAProxy](HAPROXY.md).

## Reverse tunnels

Not sure which method fits? **Guide me** (on the GRE and Reverse tunnels pages, or *New tunnel guide* in the command palette) asks for your situation — GRE is blocked, upload from Iran stalls, plain TCP is filtered, many short connections, UDP traffic or the real client IP is needed — and suggests the method that fits best, measured where we have numbers, with alternatives. It then opens the two-server GRE setup or a reverse tunnel form already filled in; nothing changes until you review and save.

The reverse form asks four things: the **engine** (cards show what each is good at; an engine that is not installed can be installed right there), **how the servers talk** (the measured presets first, every transport under *All transports*, then the protocol), **this server** (its role, the entrance address, the ports and a shared token that is already generated) and, where the engine sets it on this server, the **service**. The review shows **On the other server**: the opposite role and every value both ends share, with one *Copy settings* button.

When both servers are Nodes, **Nodes → Connect two servers** builds both ends of any reverse engine from one form: it generates the token and keys, installs a missing engine and shows the route before it starts ([Connect two servers](PAIRED-CONNECTIONS.md#guided-setup)). Otherwise:

Open **Reverse tunnels** on each server: the public entrance and the destination. Match service name, control/public ports and shared token. FRP supports TCP, WS, WSS and QUIC transports, and *TCP + UDP* on one public port. TCP Mux here means stream multiplexing, not HTTP CONNECT tcpmux. WSS requires existing certificate/key files at the entrance and trust configuration at the destination.

rathole offers *Noise NK · encrypted* (default), *Plain TCP · faster* and *WebSocket*; both servers must use the same one. WebSocket is not encrypted either and needs the x86_64 rathole build on both servers. Plain TCP needs no key and uses much less CPU, but does not encrypt the tunnel, so choose it only for traffic that is already encrypted. With Noise, copy only the entrance public key to the destination through a trusted channel. *TLS* and *WSS* (encrypted, WSS looks like HTTPS) are offered only in **Nodes → Connect two servers**, which makes the certificate and copies it to both servers; both need the x86_64 build. Private keys and tokens remain in restricted configuration files. UDP uses a TCP-based transport in this adapter, which can add delay on lossy paths. Removing one endpoint does not remove its peer.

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
