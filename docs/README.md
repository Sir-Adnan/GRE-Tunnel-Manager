# Documentation

**English** · [فارسی](fa/README.md) — the install, user, scenario, troubleshooting, HTTPS and firewall guides are also in Persian.

## Start here

| Guide | What it covers |
| --- | --- |
| [Install, update and remove](INSTALL.md) | One-line install, recipes without questions (HTTP, HTTPS, domain), every option, `gtm`, upgrades |
| [Scenarios](SCENARIOS.md) | Which setup fits: one or several foreign servers, many users, blocked GRE, the real client IP, reverse tunnels, domains |
| [User guide](USER-GUIDE.md) | Choosing a method, creating connections and everyday actions |
| [Troubleshooting](TROUBLESHOOTING.md) | The panel does not open, certificates, a stuck installer, lost passwords, temporary IPs |

## Setup and daily use

| Guide | What it covers |
| --- | --- |
| [Web panel](WEB-PANEL.md) | What each part of the panel does: security, updates, connections, health, notifications |
| [HTTPS and certificates](HTTPS.md) | Built-in Let's Encrypt for a domain or IP (port 80 or Cloudflare DNS), automatic renewal, Certbot/acme.sh hooks, self-signed |
| [Nodes and Agents](NODES.md) | Local-only operation, Controller setup and enrollment |
| [Tunnels between servers](PAIRED-CONNECTIONS.md) | Making, editing and removing GRE and reverse tunnels (Backhaul, GOST, rathole, FRP) on two servers at once, the Lab and failure recovery |
| [Operations](OPERATIONS.md) | Validation, backups, restoration and deployment checks |
| [Backup and restore](BACKUP-RESTORE.md) | Encrypted portable recovery, fresh-server migration and optional accounting |
| [Removal](REMOVAL.md) | Reference: what panel removal checks, removes and keeps (the short version is in [Install](INSTALL.md#remove)), and retiring v13.x forwards, Simple GRE and old tuning files |

## Connections and traffic

| Guide | What it covers |
| --- | --- |
| [Setup presets](CONNECTION-PROFILES.md) | Three starting presets per engine and their tradeoffs; Realm WS, MPTCP and IPv6-only options |
| [Engines](ENGINE-CAPABILITIES.md) | Supported versions, adapter scope and validation; manual version checks, verified updates and binary recovery |
| [HAProxy](HAPROXY.md) | TCP settings, affinity, checks, TLS/SNI/HTTP |
| [Configuration editor](CONFIGURATION-EDITOR.md) | Inspection, supported edits and review/apply |
| [Traffic accounting](TRAFFIC-ACCOUNTING.md) | Collection, resets, quotas, history and Node reports |
| [Health and maintenance](HEALTH-AND-MAINTENANCE.md) | Uptime, outages, weekly reports, conntrack pressure and scheduled refresh/restart/reboot |
| [Performance](PERFORMANCE.md) · [Server optimization](OPTIMIZATION.md) | Capacity limits, where packets are processed, and opt-in, reversible kernel settings |
| [Port ranges, domains and DNS](PORTS-AND-DNS.md) | Kernel port ranges and mapping, domain destinations with refresh, the server's DNS, and importing from Port Forward Manager |
| [Firewall](FIREWALL.md) | Host firewall status, UFW ports, per-connection access rules, abuse protection and automatic revert |
| [IP addresses](IP-ADDRESSES.md) | What uses each address, moving everything after an IP change (both tunnel ends through Nodes) and additional IPs with their own gateway |
| [Monitoring](MONITORING.md) | Notifications (webhook, Telegram) including a busy server, diagnosis, GRE quality and speed tests, far-side checks and Prometheus metrics |

## Development and reference

[Architecture](ARCHITECTURE.md) · [Server artifacts](ARTIFACTS.md) · [Development](DEVELOPMENT.md) · [Interface conventions](INTERFACE.md) · [Command line](COMMAND-LINE.md) · [Releasing](RELEASING.md)

[Changelog](CHANGELOG.md) records shipped changes ([older releases](CHANGELOG-ARCHIVE.md)). [Roadmap](ROADMAP.md) separates current scope from proposed work.
