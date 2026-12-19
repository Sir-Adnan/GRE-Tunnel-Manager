# Roadmap

This is a direction for future work, not a promise. The [changelog](CHANGELOG.md) records what shipped, and the [capability matrix](ENGINE-CAPABILITIES.md) describes what each engine adapter supports today.

## Available in v1.9.0

- **Destination management** includes stable and timed affinity, shared groups, standby targets, drain windows, failure previews, redistribution and scoped connection resets.
- **Operations** includes Pulse, per-forward health methods, optional ICMP echo policy, SNAT pools, pressure diagnostics and engine recovery points.

- **Setup and administration:** a one-line installer with a short guided setup, the `gtm` command for status, updates, HTTPS, port, password, logs and removal, built-in Let's Encrypt for a domain or IP with automatic renewal, and one-click updates, certificates, two-factor sign-in and a session list in the panel.
- **Connections:** kernel forwards (nftables, iptables) with port ranges and mapping, HAProxy and Realm relays, GRE tunnels and reverse tunnels (Backhaul, GOST, rathole, FRP) with their protocols and transports in one bilingual panel. One form holds every setting, picks known destinations in one tap, tests ports and destinations before saving and moves a saved connection to another engine with all its destinations. A two-server wizard creates a GRE tunnel and the forward through it in one flow. GRE tunnels can be edited, turned off, restored and carried over UDP (FOU) where protocol 47 is blocked, with an optional return route that lets forwards keep the client IP. Configuration inspection and editing, reviewed imports, safe apply and drag-and-drop ordering.
- **Live view:** a live dashboard with a network map that you can rearrange, live speed per connection with a one-minute chart, traffic over time with quota forecasts and customer totals, one auto-refresh control, Health and Traffic grouped by kind or by route, and link quality on each GRE tunnel.
- **Health and monitoring:** optional checks with uptime, outages, latency history per connection (one hour to 30 days), weekly reports, failover for balanced kernel forwards, a GRE quality and MTU test, a connection check with the live packet path, guided diagnosis and an opt-in Prometheus endpoint. Notifications go to webhook and Telegram, including Nodes going offline and coming back and a server that stays busy.
- **Server care:** firewall status with fixes, per-connection access rules and abuse protection, an IP addresses page that moves everything after an IP change, server optimization with profiles (including *Relay abroad*) and automatic undo, server DNS with a tested suggestion, a backup provider and DNS-over-TLS, maintenance plans, change history with restore, and scheduled encrypted backups.
- **More than one server:** optional Nodes with outbound Agents enrolled by one pasted line, one list of the tunnels between servers that creates, edits, switches and deletes GRE and reverse tunnels on both ends, one entrance with several exits and failover between them, a lab that tries methods between real servers and ranks them, MTU changes on both ends, readdressing both GRE ends, far-side checks, speed tests and read-only traffic summaries.

## Next

| Priority | Proposed work | Acceptance before shipping |
| --- | --- | --- |
| 1 | Real-server rollout coverage | Two disposable VPSs: reboot, service ordering, provider firewall, a real Let's Encrypt order and renewal, and interrupted-operation recovery under TCP/UDP traffic |
| 2 | Both ends from the two-server wizard | When the foreign server is an online Node, create its GRE end through the paired operation instead of showing values to enter; same rollback and confirmation as paired creation |
| 3 | Off-server backup copies | Scheduled encrypted backups sent to Telegram or a webhook, size-bounded, with secrets never logged and a restore tested from the copy |
| 4 | Sign-in address allowlist | Addresses and networks allowed to sign in, a check that the current browser stays allowed, and `gtm` as the recovery path |
| 5 | Bandwidth limits for kernel forwards | Per-connection rate limits in the owned nftables table, measured under load; existing forwards unchanged until opted in |
| 6 | Scheduled local traffic cycles | Explicit timezone and retention policy, restart-safe scheduling and confirmed reset semantics |

Quota pauses stay sampled and opt-in. Byte-exact kernel quota objects, remote quota edits, customer accounts, unrestricted HAProxy ACLs and Realm native TLS/WSS are not planned features.

## Candidate methods

Consider WireGuard server links first, then a separate AmneziaWG adapter when there is a concrete deployment need. GOST chains may address specific routing or filtering cases (GRE over UDP shipped in v1.8.0). Each needs a versioned contract, an ownership model, peer and MTU validation and recovery tests before it enters the catalog. Forwarding traffic to an existing WireGuard service is already supported and is distinct from provisioning that link.

Keep the data path independent of the panel. Add background work only as an explicit option, and do not infer throughput, latency or memory guarantees from a language or transport choice.

Earlier phased plans and completed reviews remain in the Git history (the review archive was removed in v1.8.0).
