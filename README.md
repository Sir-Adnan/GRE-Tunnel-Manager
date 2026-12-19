<div align="center">

# GRE Tunnel Manager

### Tunnels, port forwards and relays for your servers — from one clean web panel.

[![Release](https://img.shields.io/github/v/release/Sir-Adnan/GRE-Tunnel-Manager?style=flat-square)](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/releases/latest)
[![Checks](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/actions/workflows/checks.yml/badge.svg)](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/actions/workflows/checks.yml)

**English** · [فارسی](README.fa.md)

[Install](#install-in-one-minute) · [Features](#why-gre-tunnel-manager) · [Docs](docs/README.md) · [Changelog](docs/CHANGELOG.md)

</div>

**New in v1.9.0** · Preview how an outage affects a pool, drain one destination while existing flows finish, or redistribute new connections. [Release notes](panel/RELEASE.md) · [Upgrade and rollback](docs/INSTALL.md#upgrading-to-v190)

## Install in one minute

On Debian or Ubuntu:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)"
```

The installer shows each step with a progress bar, asks five short questions (address, HTTPS or HTTP, port, login, engines) and prints your panel address. Open that port in your firewall and sign in.

**No questions — pick a recipe:**

```bash
URL=https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh

# Trusted HTTPS for the server's IP, random port, generated password
sudo bash -c "$(curl -fsSL $URL)" @ --yes

# HTTP with your own port, username and password
sudo bash -c "$(curl -fsSL $URL)" @ --http --port 8080 --user admin --password 'my-long-password' --yes

# HTTPS for your domain
sudo bash -c "$(curl -fsSL $URL)" @ --domain panel.example.com --port 2053 --yes
```

All options, updates and removal: **[Installation guide](docs/INSTALL.md)**.

## Why GRE Tunnel Manager

- **Two servers in one form.** Enter the foreign server's IP and your ports: the panel builds the GRE tunnel and the forward through it, and lists what to enter on the other side.
- **Every method in one place.** iptables and nftables in the kernel, GRE/ip6gre, HAProxy, Realm, FRP, rathole, Backhaul and GOST, on one **Connections** page.
- **[Tunnel engines](docs/ENGINE-CAPABILITIES.md).** See which connections use an engine, check compatibility and compare upstream releases with available updates. Restore the previous local binary after a recorded upgrade.
- **Control [ping replies](docs/FIREWALL.md#ping-replies)** by IP family and choose a [scheduled health check](docs/HEALTH-AND-MAINTENANCE.md#scheduled-method-per-forward) for each forward.
- **See problems before users do.** Health checks with uptime and latency history, a packet-path **Check** for each connection, firewall diagnosis with one-click fixes, alerts by Telegram or webhook.
- **Safe by design.** Trusted HTTPS that renews itself, two-factor sign-in, automatic revert for risky firewall changes, encrypted backups, and verified updates that roll back on failure.
- **[Share destinations](docs/USER-GUIDE.md#destination-groups).** Edit one nftables list across several listeners, schedule a drain or copy the list once. Review each affected route before applying.
- **Check [Health → Pulse](docs/USER-GUIDE.md#reading-the-health-page).** Compare paths within a shared group, open individual charts and review sustained traffic changes, repeated outages and port pressure.
- **[Simulate destination failures](docs/USER-GUIDE.md#simulate-destination-failures).** Compare source affinity methods and check backup takeover without changing live nftables rules.
- **Find busy exits.** Compare server load, check nftables traffic by destination and inspect [SNAT port pressure](docs/USER-GUIDE.md#checking-exit-load). Plan for one failed destination and optionally distribute new flows across local IPv4 addresses.
- **Light on the server.** One prebuilt Go binary and a Bash engine. Traffic stays in the kernel; the panel can stop without touching a tunnel.
- **Persian and English** on desktop and mobile. The panel loads the selected language on entry. Use [Search and commands](docs/USER-GUIDE.md#search-and-commands) with **Ctrl/Cmd+K** or the magnifier to find a connection by group, protocol, address or port.

| Method | Best for |
| --- | --- |
| **iptables / nftables** | Kernel TCP/UDP forwarding, port ranges and [load balancing](docs/USER-GUIDE.md#load-balancing). nftables also supports stable or timed source affinity, drain, backup destinations and [per-destination rates and memory controls](docs/USER-GUIDE.md#checking-exit-load). |
| **GRE / ip6gre** | A private link between two servers (needs IP protocol 47) |
| **HAProxy** | TCP relays with health checks, failover and IP affinity |
| **Realm** | TCP/UDP relays with several destinations |
| **FRP / rathole / Backhaul / GOST** | Reverse tunnels when the destination cannot accept connections |

GRE does not encrypt. For WireGuard or other UDP traffic, choose a UDP-capable method.

## After installing

```bash
sudo gtm            # status and a menu: update, HTTPS, port, password, logs, remove
sudo gtm update     # verified update; the previous release returns if anything fails
```

More servers can join as outbound **Nodes**; no third server is needed. [Nodes and Agents →](docs/NODES.md)

## Documentation

**Start:** [Install](docs/INSTALL.md) · [Scenarios](docs/SCENARIOS.md) · [User guide](docs/USER-GUIDE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [HTTPS](docs/HTTPS.md) · [Firewall](docs/FIREWALL.md)
**More:** [All guides](docs/README.md) · [Changelog](docs/CHANGELOG.md)

Test a spare port before you replace a live service, and open the needed ports and protocols first.
