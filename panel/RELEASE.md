# GRE Tunnel Manager v1.8.0

One entrance with several exits, GRE tunnels you can manage after creation, DNS that suggests and encrypts, and Health and Traffic pages grouped by kind.

## Install

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)"
```

Every recipe and option: [Install, update and remove](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/INSTALL.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/INSTALL.md)). Not sure which setup you need? See [Scenarios](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/SCENARIOS.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/SCENARIOS.md)).

## New

- **Hub: one entrance, several exits.** **Nodes → Hub** adds foreign servers with one pasted line each, connects a GRE or reverse tunnel to every exit, changes the MTU on both ends together and forwards ports through the exits with failover.
- **GRE tunnels after creation:** edit the name, IPs and MTU, turn a tunnel off and on, restore points, a custom inner network, several tunnels at once, and the tested MTU from Health in one click.
- **GRE options, off by default:** *Return route for the client IP*, so a forward with *Preserve client IP* shows services the real address, and *GRE over UDP* (FOU) for paths that block protocol 47.
- **Backup and restore:** one step brings a server back: the panel suggests the new server's address, installs missing engines, starts GRE, reverse tunnels and forwards in order and reports each item. Monitoring, alerts and plans are included. `install.sh --restore FILE` and `gtm restore FILE` do it over SSH. Backups made by this release need v1.8.0 or later to restore.
- **Optimization:** a *Relay abroad* goal for an entrance in Iran with many users. **Optimization → DNS** tests the presets from the server, checks that answers are genuine, suggests resolvers for this server's role, adds a backup provider and offers DNS-over-TLS on systemd-resolved, with automatic rollback when lookups fail.
- **Domain destinations follow the DNS TTL** (1–15 minutes) unless a fixed interval is chosen.
- **Health and Traffic by kind:** forwards, GRE tunnels and reverse tunnels in their own sections, **Group by → Route**, link quality on GRE cards and one auto-refresh control.
- **Steadier forwards on lossy links:** kernel forwards drop out-of-window TCP segments instead of answering them with a reset that closed live connections (new requests hanging while video kept playing). **Optimization → Connection tracking** adds *Accept reordered TCP*, an update reapplies forwarding rules with the new engine, and Debian 12 servers with more than 2 GiB get their full connection-tracking limit.
- **Backhaul reverse tunnels:** a new engine with three presets (Fastest TCP, Many connections TCP mux, Looks like HTTPS WSS mux) and every transport (TCP, TCP mux, WebSocket, WS mux, WSS, WSS mux, UDP). It never touches host-wide network settings; install it from **Tunnel engines** or with `--engines`.
- **GOST reverse tunnels:** a new engine with three presets (Fastest TCP, Looks like HTTPS WSS mux, Looks like an API gRPC) and eleven transports, each carrying TCP, UDP or both. The relay is locked to the shared token and refuses proxy use for TCP services.
- **New tunnel guide and reverse form:** describe the situation and get the method that fits it, then a form with engine and transport cards, one-click engine install and the values for the other server ready to copy.
- **Reverse tunnels on both servers at once:** **Nodes → Connect two servers** builds Backhaul, GOST, rathole and FRP tunnels as well as GRE. The hub makes the token and keys, installs a missing engine and shows the route before it starts; the New tunnel guide opens it with its suggestion chosen.
- **Tunnel Lab:** **Nodes → Lab** builds each method between this server and up to four exits for real, measures speed, latency, jitter, stability, UDP loss and CPU, removes it, and ranks the results by what matters to you. One click builds the winner.
- **More reverse modes:** rathole WebSocket, and TLS/WSS with a hub-made certificate (x86_64 servers), and FRP TCP + UDP on one public port.
- **rathole: plain TCP transport** beside the encrypted Noise default, for traffic that is already encrypted: no key exchange and about twice the throughput per CPU. Existing instances keep Noise. The guides now explain, with measurements between Iran and Europe, why direct relays from Iran stall on upload and why GRE or a reverse tunnel works.
- **GRE MTU from measurements:** every form that sets a GRE MTU offers the same four measured choices (Recommended 1430, Safe 1400, Maximum, Compatibility 1280). Each form also has a custom value and a scale that marks the best measured band; Maximum follows IPv4, IPv6 or GRE over UDP.
- **See the traffic move:** a network map on the Overview and a redrawn route on every connection show each path with its live speed and answer time; dots move only with measured traffic.
- **Read a connection at a glance:** the ping is green, amber or red, idle connections fade, and selecting a live speed opens its last minute as a chart.
- **Your own dashboard:** move its sections or hide the ones you do not need; the layout stays in the browser.
- **A warning when the server stays busy:** CPU, memory or disk above a limit (90 percent on average over five minutes by default) shows on the Overview and goes to your alert channels. It needs health monitoring.
- **Traffic over time**, quota forecasts with alerts at 80, 95 and 100 percent, and totals per customer with an optional price.
- **Shorter work:** a connection form that asks only for ports and destination and tests both before saving, a side panel beside the list, a Health page that starts with what to fix, and recommended features in one click.
- **Persian and phones:** addresses and commands stay intact inside Persian text, values line up in RTL cards, and sizes follow the screen from 280 px phones to wide desktops. The HTTP badge left the sidebar; HTTPS setup is one click from the server menu.

## Upgrade

`sudo gtm update`, or **Settings → Updates**. Saved tunnels, forwards and settings are kept; the new GRE options stay off until you turn them on. A domain destination with a saved refresh interval keeps it; the others now follow the TTL. Changing the MTU on both ends and two-server Backhaul, GOST and rathole tunnels need v1.8.0 Agents (`sudo gtm update` on each Node), and hub exits need an Agent installed with `--operations`. Existing installations keep their chosen notification kinds: turn on *CPU, memory or disk use stays high* under **Settings → Notification channels** to receive it outside the panel. Verify `SHA256SUMS`.

Local checks cover the Python and Go suites (race detector included), frontend build/lint/tests, ShellCheck and browser flows in both languages at phone and desktop sizes. Real-server checks for FOU, the return route and DNS-over-TLS on a public provider network remain deployment checks.
