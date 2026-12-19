# Server Artifacts

Portable `.gtm-backup` files are encrypted downloads stored by the operator, not persistent server-side archives. Recovery stages known files in a private `/run/gre-manager/recovery.*` directory and publishes only manager-owned state/configuration/unit paths. It neither copies imported executable units nor enables services; a restore that turns items on does so afterwards through the normal service actions and writes no files of its own. `gtm backup` writes one new file (mode 600) where the operator asks. Staging files are removed after a checked return; a machine interruption can leave private staging files for inspection. See [Backup and restore](BACKUP-RESTORE.md).

## v1 managed resources

| Path | Owner / lifecycle |
| --- | --- |
| `/etc/gre-manager/connections.tsv` | Validated v1–v7 connection records. v7 embeds a group and optional drain window directly in each member. Atomic replacement. v5 carries nftables maintenance states. v6 stores optional roles, timed memory, hash settings and a single independent drain deadline. No new service, lease file or timer unit is required. |
| `inet gre_manager` maps named `mem_F…` | Volatile source IP assignments, 131072 entries by default (8192–262144 selectable) per timed rule with a sliding 5–604800 second timeout. Removed on rule disable, removal, configured pool replacement, resize or reboot. A confirmed `memory-clear` empties the selected map without deleting its rules. A `clean_F…` chain marks completed selective expiry on failover. Excluded from backups. Use `nft -t list table inet gre_manager` to omit client addresses when collecting diagnostics. |
| `/etc/gre-manager/preferences.tsv` | Historical appearance preferences; ignored by v1.2.2+, retained if already present |
| `/etc/gre-manager/manager.lock` | Exclusive mutation lock |
| `/etc/gre-manager/id-counter` | Monotonic connection ID allocation, retained across deletion/restore |
| `/etc/gre-manager/restore-counter` | Locked monotonic nanosecond sequence for new restore-point names, including same-second changes and backward clock adjustments; local ordering metadata |
| `/etc/gre-manager/backups/*.tsv` | Forwarding restore points; sensitive topology data. The newest `GTM_RESTORE_POINTS` (default 100) automatic `YYYYMMDDTHHMMSS-PID-N.tsv` files are kept; other names are never pruned |
| `/etc/gre-manager/backups/legacy-*.sh` | Raw backup before legacy group deletion; executable root data, not a modern restore point |
| `/etc/gre-manager/generated/F*.conf` | Per-connection Realm/HAProxy config |
| `/run/gre-manager/haproxy/F*.sock` | HAProxy read-only Unix stats sockets, mode 600 inside mode-700 directory |
| `/etc/gre-manager/optimize/journal.tsv`, `optimize/steps/*.tsv`, `optimize/profile` | Optimization journal (key, original, applied, group), the newest 20 undo steps and the profile applied last; mode 600 |
| `/etc/sysctl.d/zz-gre-manager-optimize.conf` | Applied optimization values; sorts after other drop-ins so they win at boot; removed by Reset |
| `/etc/modules-load.d/gre-manager-optimize.conf` | `nf_conntrack` / `tcp_bbr` loaded before sysctl at boot while those keys are managed |
| `/usr/local/lib/gre-manager/optimize-links.sh`, `/etc/systemd/system/gre-manager-optimize.service` | Network-card optimization (transmit queue, packet steering) replayed at boot; present only while link keys are applied, removed by restore/reset |
| `/var/lib/gre-manager-panel/notifications.json` | Notification events (newest 300) and channel settings including webhook URL/secret and bot token; mode 600 |
| `/var/lib/gre-manager-panel/snapshots.json`, `snapshots/gtm-*.json` | Backup schedule and scheduled recovery snapshots (include reverse-tunnel secrets); directory 700, files 600, newest N kept |
| `/var/lib/gre-manager-panel/prometheus.json` | Metrics export switch and SHA-256 of its bearer token |
| `/var/lib/gre-manager-panel/optimize-watch.json` | The active or last automatic-undo watch of an optimization step |
| `/run/gre-manager/excluded.tsv` | Runtime failover exclusions by forward, resolved destinations and positions. Edits remap positions by endpoint. Runtime exclusions cannot reactivate manually drained or paused destinations. A private temporary rollback copy protects apply. Cleared at boot. |
| `/etc/gre-manager/backups/{cleanup,retired-tuning,tuning-import}-*/` | Private pre-operation artifacts for scoped deletion, historical retirement or the v1.3.7 tuning import |
| `/etc/systemd/system/gtm-F*.service` | Opt-in per-connection relay service; removed when disabled/deleted |
| `/usr/local/lib/gre-manager/apply.sh` | Generated self-contained boot reconciler; root-only executable |
| `/usr/local/lib/gre-manager/downloads/` | Root-only (700) staging for a Realm, FRP, rathole, Backhaul or GOST download while its checksum and version are checked; each download's directory is removed afterwards. Not under `/run`, which Ubuntu and Debian mount noexec |
| `/etc/systemd/system/gre-manager-forwarding.service` | Oneshot kernel reconcile, not a manager daemon |
| `/etc/gre-manager/gtm-frp-*.toml` | FRP entrance/destination config, including secret token |
| `/etc/systemd/system/gtm-frp-*.service` | Optional FRP services |
| `/etc/gre-manager/gtm-rathole-{entrance,destination}-NAME.toml` | Optional reverse config; secret token and entrance private key / destination public key |
| `/etc/gre-manager/gtm-rathole-{entrance,destination}-NAME.{crt,key,p12}` | rathole TLS/WSS only (made by the hub): the tunnel certificate on both ends; the entrance also keeps its key and a PKCS#12 bundle (password = token). Mode 600, removed with the instance |
| `/etc/systemd/system/gtm-rathole-{entrance,destination}-NAME.service` | Optional rathole services, removed only for the selected local instance |
| `/etc/gre-manager/gtm-backhaul-{entrance,destination}-NAME.toml` | Optional Backhaul reverse config (mode 600); secret token. `skip_optz`, `sniffer = false` and `web_port = 0` are always written |
| `/etc/gre-manager/gtm-backhaul-entrance-NAME.{crt,key}` | Self-signed P-256 certificate and key (mode 600) for a WSS/WSS mux entrance, created and removed with it |
| `/etc/systemd/system/gtm-backhaul-{entrance,destination}-NAME.service` | Optional Backhaul services, removed only for the selected local instance |
| `/etc/gre-manager/gtm-gost-{entrance,destination}-NAME.yaml` | Optional GOST reverse config (mode 600); secret token. Starts with `# public:` and `# protocol:` comments that GOST ignores and the manager reads; no API, metrics or profiling section is ever written |
| `/etc/systemd/system/gtm-gost-{entrance,destination}-NAME.service` | Optional GOST services, removed only for the selected local instance |
| `/etc/gre-manager/gtm-gateway-*.conf` | WSS HAProxy gateway config; references operator-owned certificate |
| `/etc/systemd/system/gtm-gateway-*.service` | WSS TLS gateway tied to entrance lifecycle |
| `/usr/local/bin/{realm,frpc,frps,rathole,backhaul,gost}` | Optional pinned downloads, SHA-256 verified; retained after connection removal |
| `/etc/gre-manager/engine-backups/<engine>.latest` | Private local receipt for a complete engine upgrade. Names an owned update directory and records prior/current SHA-256 fingerprints, version and time. Replaced on the next complete upgrade and consumed on rollback. Not exported. |
| `/etc/gre-manager/engine-backups/update.*` | Private previous-binary copies retained by explicit engine installation/maintenance; not a live tunnel config or portable panel backup |

Config/state is root-owned with mode 600, containing directory 700. Temporary generation/download files use `/run/gre-manager` and private permissions. The manager does not delete operator certificates, unrelated services or optional binaries when deleting a connection. Backups are retained until the operator removes them.

Kernel resources: iptables `GTM_PRE`, `GTM_POST`, `GTM_FWD`, `GTM_MSS`, `GTM_RTM` and `GTM_INV` (both mangle `PREROUTING`) and their parent jumps (`GTM_FWD` and its `FORWARD` jump also in the other iptables backend, legacy or nft, while its `FORWARD` policy is `DROP`); nftables `table inet gre_manager` including per-target branch chains and the `rtmark` chain; nftables `table inet gtm_guard` (Firewall page: `echo_input`, `access`, `egress_fwd` and `egress_out` chains with their sets; removed when no setting asks for a rule); IPv4/IPv6 `ip rule` entries at preferences 31001-31015 that match `fwmark 0x?000000/0xf000000`. Connection-mark bits `0xf000000` are set only on flows that enter through an address with its own routing table. Disabling/deleting the final record empties owned chains/table rather than flushing host rules. Existing conntrack flows may live until their normal expiration; the manager does not flush the host conntrack table.

The nftables table also owns a forward-hook MSS chain at priority -150, scoped to original-direction managed TCP DNAT flows, and a prerouting-hook `gtm_invalid` chain at priority -150 that drops conntrack-INVALID TCP segments to owned listeners and from owned destinations. FRP/rathole/Backhaul/GOST secrets remain outside TSV snapshots; the encrypted portable recovery file includes recognized reverse definitions and keys. Their local deletion does not contact or delete the peer on another server.

IPv4 forwarding is enabled when required and re-enabled by the boot runner. IPv6 forwarding must be deliberately configured by the operator, including RA behavior where relevant. Global forwarding settings are not automatically reverted on deletion.

## Legacy resources

The v13.x scripts created the artifacts below. Current versions create only `gre-tun-$TID.service` (through the shared GRE engine); the others are retired with the `legacy-retire` engine operation when recognized, without guessed runtime rollback; see [Retiring old installations](REMOVAL.md#retire-old-installations).

## Files & services

| Path | Created by | Purpose | Removed by |
| --- | --- | --- | --- |
| `/etc/systemd/system/gre-tun-$TID.service` | GRE create (panel or engine API) | builds tunnel device at boot (oneshot, RemainAfterExit); edits rewrite only its tunnel and MTU lines. Optional lines from `gre-options`: a return route (`ip rule from INNER lookup 5200+ID pref 5200+ID` and a default route in that table, IPv4 and IPv6, removed at stop) and GRE over UDP (`ip fou add port P ipproto 47`, `encap fou` on the device, `ip fou del` at stop) | GRE delete; refused while forwards use it |
| `/etc/systemd/system/gre-keepalive-$TID.service` | v13.x setup | watchdog loop (PartOf gre-tun-$TID) | GRE delete |
| `/etc/sysctl.d/99-gre-tuning.conf` | v13.x; no longer created | old ip_forward, BBR+fq, 16 MB TCP buffers | recognized historical retirement; customized files kept |
| `/usr/local/bin/gre_firewall.sh` | v13.x fix_firewall | idempotent shared rules: GRE INPUT, MSS clamp, ESTABLISHED accept (v4+v6) | manual only |
| `/etc/systemd/system/gre-firewall.service` | v13.x fix_firewall | replays gre_firewall.sh at boot | manual only |
| `/opt/simple_gre_script.sh` | v13.x Simple GRE | tunnel + DNAT lines for Simple mode (single instance) | `legacy-retire simple` |
| `/etc/systemd/system/simple-gre.service` | v13.x Simple GRE | replays the above at boot | `legacy-retire simple` |
| `/usr/local/bin/gre_custom_rules.sh` (FW_SCRIPT) | v13.x forwarding menu | literal generated iptables lines; old files can contain untracked sysctls | `legacy-retire group …` / `legacy-retire forwards` |
| `/etc/systemd/system/gre-custom-rules.service` | v13.x forwarding menu | replays FW_SCRIPT at boot | same as above |
| `/etc/sysctl.d/98-gre-highload.conf` | historical performance profile | old unjournaled sizing, ports, timeouts, backlogs | recognized historical retirement |
| `/etc/modules-load.d/gre-conntrack.conf` | historical performance profile | old module-load persistence | recognized historical retirement |
| `/usr/local/bin/gre_perf.sh` | historical performance profile | old untracked RPS + GRE NOTRACK | fingerprint-checked retirement; runtime values retained |
| `/etc/systemd/system/gre-perf.service` | historical performance profile | old oneshot helper at boot | content-checked retirement |
| `/etc/realm/config.toml` (+ `.bak`) | v13.x Realm menu | old Realm endpoints (TOML) | manual only |
| `/etc/systemd/system/realm.service` | v13.x Realm menu | old Realm daemon | manual only |
| `/usr/local/bin/realm` | engine install (panel, `--engines`); v13.x Realm menu | Realm binary; a managed install is pinned and checksum-verified | manual only |
| `/usr/local/bin/igre` | v13.x scripts and the Tools menu until v1.5 | copy of gre.sh; since v1.6.0 the installer replaces a recognized copy with a three-line script that opens `gtm` | panel removal (installer's script only); otherwise manual |
| `/run/gre-manager/{v4,v6}.cache` | detect_local_ips | public IP cache, 60 min TTL | menu 6, reboot (tmpfs) |
| `/run/gre-manager/{v4,v6}.miss` | detect_local_ips | negative cache, 10 min TTL | menu 6, reboot |
| `/etc/gre-manager/dns-cache.tsv`, `dns-ttl.tsv`, `dns-policy.tsv` | domain destinations | last addresses per name/family; the answer TTL per name/family; refresh interval (0 = follow the TTL) and mode per name (mode 600) | names no record uses are dropped at the next refresh |
| `/etc/gre-manager/dns-pending` | domain destinations | private retry marker for a DNS/policy reconciliation interrupted or not successfully applied | removed only after successful reconciliation |
| `/etc/systemd/system/gre-manager-dns.{service,timer}` | a domain, pinned source, SNAT pool or dropping FORWARD policy | minute timer running `apply.sh --dns-refresh`; also reapplies kernel rules on source or pool availability changes | removed when none of these checks are needed |
| `/run/gre-manager/snat-sources.tsv` | kernel apply | IPv4 destinations whose SNAT source is pinned on a multi-address uplink, and that source, plus per-pool ready/missing markers | every apply; reboot (tmpfs) |
| `/etc/systemd/resolved.conf.d/zz-gre-manager.conf` | Server DNS on systemd-resolved | global `DNS=` with `Domains=~.`; sorts after other drop-ins. A managed `90-gre-manager.conf` from before v1.5.3 is removed on the next apply/restore. A missing `resolved.conf.d` is created mode 0755 (resolved reads it unprivileged); an unreadable one holding only these drop-ins is set to 0755, any other is reported | Server DNS → Restore original |
| `/etc/gre-manager/firewall.tsv` | Firewall page | echo policies, access rules, abuse protection and UFW openings (mode 600); entries of deleted connections are dropped at the next change | Clear the settings on the Firewall page |
| `/etc/gre-manager/firewall.tsv.revert`, `firewall.revert-at` | Firewall change with automatic revert | last confirmed settings and the revert deadline | Keep (confirm) or revert |
| transient `gre-manager-firewall-revert.{timer,service}` | Firewall change with automatic revert | runs `apply.sh --firewall-revert` at the deadline | Keep, revert or reboot |
| `/etc/gre-manager/ufw-opened.tsv` | Open in UFW | UFW rules this manager added (`ID proto port`); only these are ever deleted | rules close with their connection |
| UFW rules commented `gtm-F000001` | Open in UFW | `allow proto P to any port N`; never added when another rule already opens the port | switch off, disable or delete the connection |
| `/etc/gre-manager/dns/` (`servers`, `original`, `resolv.conf.orig`) | Server DNS | chosen servers and the exact original | Restore original |
| `/etc/gre-manager/dns/tls` | Server DNS | encrypted DNS mode of the managed drop-in (`off`, `opportunistic`, `strict`; mode 600); staged with the other DNS files | Restore original |
| `/etc/gre-manager/dns/resolved.conf.{orig,present}` | Server DNS | original owned-path drop-in and presence marker; checked transactions stage/restore known files only | Restore original |
| `/usr/local/lib/gre-manager/resolv.sh`, `gre-manager-resolv.service` | Server DNS on plain resolv.conf | writes `/etc/resolv.conf` again after network-online | Restore original |

## Runtime iptables/ip6tables rules

| Table/Chain | Rule | Source | Persisted via |
| --- | --- | --- | --- |
| filter INPUT | `-p gre -j ACCEPT` | gre_firewall.sh | gre-firewall.service |
| mangle FORWARD | `-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu` | gre_firewall.sh | gre-firewall.service |
| filter FORWARD | `-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` (inserted) | gre_firewall.sh | gre-firewall.service |
| nat PREROUTING | `-p tcp/udp --dport L -j DNAT --to-destination D:P` | v13.x Simple GRE / forwarding menu | simple-gre / gre-custom-rules |
| nat POSTROUTING | `-o gre_simp -j MASQUERADE` (Simple GRE) / `-d D -p X --dport P -j MASQUERADE` (forwarding) | v13.x, as above | same |
| filter FORWARD | `-d D -p tcp/udp --dport P -j ACCEPT` (inserted) | v13.x, as above | same |
| raw PREROUTING+OUTPUT | `-p gre -j NOTRACK` | gre_perf.sh | gre-perf.service |
| ufw | `ufw allow proto gre from any to any` | fix_firewall | ufw itself |

## Reboot behavior

Units and sysctl drop-ins are configured to restore at boot; verify real network readiness and host firewall ordering during rollout. `/run` caches vanish and are re-probed.

Shared gre-firewall unit/script and UFW's GRE allow remain outside the new journal and survive tunnel removal. Review these retained policies for the host's needs. Old tuning files need explicit retirement. Managed forwarding references block standard GRE/Simple GRE removal where recognized. Manual rules/custom routes and historical runtime RPS/NOTRACK still need operator inspection. New cleanup never calls an unscoped `systemctl reset-failed`; after a removal it clears only *not-found failed* units whose names match the manager's own patterns (`gtm-F??????`, `gtm-frp-*`, `gtm-rathole-*`, `gtm-backhaul-*`, `gtm-gost-*`, `gtm-gateway-*`, `gtm-addr-N`, `gre-tun-N`, `gre-keepalive-N`).

## Optional web panel

Panel-only removal uses a closed file manifest and stopped-state journal checks. It preserves all tunnel/forwarding artifacts, removes only the optional panel counter table, and retains the restricted system account and OS journal records. Unresolved paired work or an Agent sharing the executable/helper blocks removal. See [Removal](REMOVAL.md#remove-the-panel).

| Path/resource | Ownership and lifecycle |
| --- | --- |
| `/usr/local/bin/gtm-panel` | Prebuilt optional Go executable; embedded frontend and the `gtm` command |
| `/usr/local/bin/gtm` | Relative symbolic link to `gtm-panel`; created only when the path is free, removed with the panel or Agent. Another file at this path is kept and reported |
| `/usr/local/lib/gre-manager/manager.sh` | Matching root-only Bash API helper |
| `/etc/gre-manager-panel/config.json` | Root:grepanel, mode 640 in mode-750 directory; listen/public address, protocol (omitted means HTTPS), username, bcrypt hash and optional TLS paths. The broker's `panel-password` action rewrites only the hash, atomically and with the same owner and mode |
| `/etc/gre-manager-panel/server.{crt,key}` | Initial IP/domain-SAN self-signed certificate/key for HTTPS; key mode 640, root:grepanel |
| `/etc/gre-manager-panel/https.pem` | Loaded full-chain/private-key bundle from `certificate issue`, `renew`, `install` or `self-signed`; root:grepanel mode 640, atomic replacement; loaded on validated reload. External ACME clients' own files stay outside panel ownership |
| `/etc/gre-manager-panel/certificate.json` | Secret-free certificate source and renewal status (next renewal, last error) read by the public panel; root:grepanel mode 640 |
| `/etc/gre-manager-panel/acme/` | Root-only (700) built-in ACME state: `account.key`, `settings.json` (renewal recipe incl. optional e-mail), `cloudflare.token`; files 600. `install` and `self-signed` remove the recipe and token, keeping the account key |
| `gre-manager-panel-certificate.{service,timer}` | Root oneshot `gtm-panel certificate renew` every six hours (±45 min, persistent); skipped by `ConditionPathExists` until a certificate was issued. Opens TCP port 80 only during an http-01 order |
| `gre-manager-panel-update-check.{service,timer}` | Root oneshot `gtm-panel update-check` once a day (±4 h, persistent). Reads the latest public release number from GitHub and records it; never installs. Off with `--no-update-check` or `systemctl disable --now`; an operator's disable survives updates |
| `/var/lib/gre-manager-panel/update.json` | Root-only (600) last update check: installed and latest version, time, short error |
| `gre-manager-panel-update.service` | Transient unit (`systemd-run --collect`) the broker starts for **Settings → Updates**: `gtm-panel gtm update --yes --record --version X.Y.Z`. Not a child of the broker, so it survives the restart it causes; gone when it ends. Its journal is part of `gtm logs update` |
| `/var/lib/gre-manager-panel/update-run.json` | Root-only (600) result of the last update started from the panel: state (running, succeeded, failed), from/to version, times, short error |
| `/etc/gre-manager-panel/two-factor.json` | Present only while two-factor sign-in is on: TOTP secret, SHA-256 hashes of unused recovery codes and the time it was turned on. Root:grepanel mode 640 like the password hash; written only by the broker; removed by `gtm 2fa off`. Kept outside `config.json` so an older release still reads its configuration after a rollback |
| `gre-manager-panel.service` | Public HTTP/HTTPS process as grepanel; explicit optional installation, enabled at boot |
| `gre-manager-panel-broker.service` | Private root broker with grepanel group; enabled at boot independently of the public panel, so traffic sampling and opt-in quota pauses continue while the panel is stopped |
| `/run/gre-manager-panel-install.lock` | Root-owned lock shared by install, update, removal, port/password changes, certificate commands and the Agent |
| `gtm-previous-*`, `gtm-update-*` in the system temp directory | Private copy of the installed release during an update (for rollback) and the downloaded package; removed when the command ends |
| `/run/gre-manager-panel/broker.sock` | Group-protected local socket, mode 660 inside mode-750 runtime directory |
| `/var/lib/gre-manager-panel/metrics.json` | Root-only optional traffic settings and checkpoints, mode 600 |
| `/var/lib/gre-manager-panel/usage.json` | Root-only bounded record behind the Traffic charts and forecasts, mode 600; exists only while history is kept; removed with the panel |
| `/var/lib/gre-manager-panel/audit.jsonl{,.1}` | Root-only bounded action metadata; no tokens, keys, passwords or request bodies |
| `/var/lib/gre-manager-panel/health.json` | Root-only health settings including optional per-forward check overrides and a single SNAT watch ID, probe state including recovery holds and repeat-outage levels, hourly rollups and outages, mode 600. Bounded by retention (1–90 days, 128 targets, 1,000 outages, 32 MiB). |
| `/var/lib/gre-manager-panel/ui-order.json` | Custom order of the connections, GRE, reverse and Nodes lists (set with **Reorder**) and the dashboard's sections (`dashboard`, `dashboard-hidden`), at most 1,024 IDs per list; presentation only. Older files may also hold an `overview` list, which is accepted but not used |
| `/var/lib/gre-manager-panel/safe-change.json` | The pending safe-apply change (restore point, revision, deadline); removed when kept, reverted or cancelled |
| `/var/lib/gre-manager-panel/maintenance.json` | Root-only maintenance settings, at most 32 plans, their schedule state and the newest 1,000 history entries, mode 600 |
| `inet gtm_panel_metrics` | Optional separate nftables counters; removed when accounting is disabled |
| `grepanel` system user/group | Restricted panel service account, no login shell |

Pulse keeps the traffic baseline, incident indicators and latest SNAT reading in memory. Notification history uses the existing event file. Health and maintenance add no unit, timer, firewall rule or kernel setting; the broker runs them and they stop with it. A maintenance restart of a kernel forward deletes only conntrack entries matching that forward's port and targets (`conntrack -D ... --reply-src TARGET --reply-port-src PORT`); the table is never flushed. See [Health and maintenance](HEALTH-AND-MAINTENANCE.md).

Stopping the panel does not delete tunnels, credentials, certificates or totals. Accounting counters remain if collection was enabled; disable it first to remove counting overhead. Package installation suppresses autostart of newly installed distribution HAProxy; existing operator service policy is preserved. Browser appearance/language choices are stored locally and never used for authorization. See [WEB-PANEL.md](WEB-PANEL.md).

## Optional Node control plane

| Path/resource | Ownership and lifecycle |
| --- | --- |
| `/var/lib/gre-manager-nodes/controller.json` | grepanel-owned mode 600 in mode-700 directory; optional private authority/key, endpoint, registry/revocations and hashed expiring invitations (a shared invitation also counts its remaining and used enrollments; Nodes it enrolled carry `auto_name` until their first report) |
| `/var/lib/gre-manager-nodes/controller.lock` | Process-held exclusive state lock; retained empty file, not a stale PID lease |
| `/etc/systemd/system/gre-manager-panel.service.d/nodes.conf` | Root-owned optional write-path exception for Controller state |
| `/var/lib/gre-manager-agent/identity.json` | greagent-owned mode 600 in mode-700 directory; per-node private key, certificate and pinned authority |
| `/var/lib/gre-manager-agent/agent.lock` | Process-held exclusive Agent identity lock |
| `gre-manager-agent.service` | Explicit optional unprivileged outbound inventory service; opens no inbound listener |
| `gre-manager-agent-broker.service` | Root process, greagent group; read-only by default. Explicit operations mode adds leased pair tasks and enables independent boot-time recovery |
| `/run/gre-manager-agent/broker.sock` | Group-protected mode-660 socket inside mode-750 runtime directory |
| `greagent` user/group | Restricted system service identity, no login shell |

The Agent reuses the matching `gtm-panel` binary and root-only Bash helper paths. Its installer refuses a host already running the panel, whose local Node needs no Agent. Default Node installation creates no engine, tunnel, traffic collector, firewall rule or counter. The optional `--traffic` mode loads an accounting ledger but leaves sampling off until separately enabled. Controller inventory/contact times are memory-only and clear on restart. Stopping/removing control services does not delete network configuration. Removing private identities is a separate explicit recovery step; see [NODES.md](NODES.md).

## Paired operations

| Path/resource | Ownership and lifecycle |
| --- | --- |
| `/var/lib/gre-manager-nodes/pairs.json` | grepanel mode 600; up to 32 retained Controller jobs (including queued jobs for several exits with their `batch` ID, and changes of existing tunnels), per-node outcomes and the generated reverse-tunnel tokens, rathole keys and certificate keys; back up privately |
| `/var/lib/gre-manager-node-operations/{ID}.json` | root mode 600 in a mode-700 directory; up to 256 broker receipts with typed settings, preparation revisions, fingerprints, outcomes and leases |
| `/var/lib/gre-manager-node-operations/broker.lock` | Exclusive process-held Linux flock; one privileged operation broker per journal |

Paired GRE/FRP uses the existing unit, interface and config paths listed above. It creates no new host firewall or default-route policy. Unconfirmed resources have five-minute root-owned leases. Broker recovery runs independently of the Agent in opted-in installations, including after reboot. Recovery deletes only an unchanged, fingerprint-matching resource through the shared manager lock and normal dependency guards. Existing/new sibling GRE keepalive and FRP gateway files block paired creation or compensation because this preset does not own them. Interrupted creates or cleanup failures remain for manual inspection. A change of an existing tunnel (v1.8.1+) keeps its way back in the receipt: the copy made under `/etc/gre-manager/backups/{gre,reverse}` and how the service ran; undoing it needs the files exactly as the change left them. Confirmed resources stay until explicit removal, except bounded compensation of a partially confirmed job within its original authorization window. Deleting a Controller job is not a resource-delete operation. Terminal receipts are eligible for pruning 48 hours after their original authorization expires; unresolved receipts remain. Operations-mode Agents also use the existing root-only bounded `/var/lib/gre-manager-panel/audit.jsonl{,.1}` for action metadata; no request tokens or command output are written there. See [Tunnels between servers](PAIRED-CONNECTIONS.md).


A paired address change (`readdress`, v1.6.0+) creates no resource. It rewrites the `local` or `remote` token of existing owned GRE units under the same receipts and leases, and its rollback writes the previous address back only while the unit set still matches the applied fingerprint.

## Additional addresses

| Path/resource | Ownership and lifecycle |
| --- | --- |
| `/etc/systemd/system/gtm-addr-N.service` (N 1–32) | Enabled oneshot unit with header `# GTM managed address v1` and only `/sbin/ip` commands: `address replace` on start, `address del` on stop |
| IPv4/IPv6 routing table `25200+N` and `ip rule from ADDRESS` at priority `25200+N` | Only with a separate gateway; created at start, the rule deleted and the table flushed at stop |

Units without that header are never listed or changed. Removal is refused while a connection, GRE end or reverse tunnel still uses the address. These units are server state, not part of TSV restore points or portable backups. Address changes (`address-replace`) modify only owned records, GRE units and reverse configs; connections go through the normal restore point, and each unit or config file is restored if its service does not start. See [IP addresses](IP-ADDRESSES.md).

## Advanced management additions

| Resource | Ownership and lifecycle |
| --- | --- |
| `/etc/gre-manager/resource-names.tsv` | Optional root-managed display names; fingerprint-bound to GRE/reverse units (GRE edits, IP changes and restores move a name to the rewritten unit); locked atomic updates preserve all rows |
| `/etc/gre-manager/backups/reverse/STAMP-SERIAL-ID-ACTION/` | Reverse restore points: every file of the instance (unit, configuration, certificate and key, WSS gateway) as it was before `update`, `delete`, `readdress` or `restore`, and its display name in `name`; **holds the token and keys**; directories mode 700, files 600, newest 60 kept; listed by the panel (`reverse-history`), put back by `reverse-restore` |
| `/etc/gre-manager/backups/gre/STAMP-SERIAL-gre-tun-ID-ACTION.service` | GRE restore points: the unit as it was before `update`, `delete`, `readdress` or `restore`, after a `# GTM display name:` line; mode 600, newest 60 kept; read by `gre-history`, put back by `gre-restore` |
| `/etc/gre-manager/resource-names.tsv.bak` | Previous display metadata; retained for manual recovery |
| `/etc/gre-manager/certificates/ID.pem` | Operator-provisioned chain/private key; root:root, file 600 and directory 700; never uploaded/read back/deleted by panel operations |
| `/var/lib/gre-manager-panel/metrics.json` | Existing ledger extended with cycle baselines, customer policies, bounded optional histories, completed cycle summaries and the last known name, engine and port of each counted item (`known`); removed with the panel |

Routing remains inside the existing generated per-connection HAProxy config/unit. The v4 TSV record is included in the existing snapshots and recovery. Extended Realm options remain inside existing v3 records/configs. No additional service, database, firewall table, agent protocol or public privileged listener is created for these features. Panel-only removal preserves connection records, display metadata, their backups and operator routing certificates.

## Optional Agent traffic accounting

Explicit `--agent --traffic` (or `gtm agent install --traffic`) adds `--agent-traffic` to the private broker and `--traffic` to the outbound Agent, preserving those flags across upgrades. It creates `/var/lib/gre-manager-agent-traffic` as root, mode 700; the ledger `metrics.json` is mode 600 and is written only when local accounting settings/samples change. Collection is initially off and requires the local root `gtm-panel nodes traffic --enable` command. It reuses only `inet gtm_panel_metrics`; disable with `nodes traffic --disable` before retiring the Agent to remove those counters and retain the ledger. No new service, remote port or database is added. Controller traffic snapshots are memory-only and cleared on restart/revocation. Panel-only removal does not delete this Agent ledger.

## Configuration viewer/editor

Inspection creates no server artifact and accepts no arbitrary path. HAProxy/Realm previews are rendered from saved records; bounded fixed-path reads only compare the saved managed file. GRE views project recognized IP commands; FRP/rathole saved TOML is projected with secret values masked. Forward edits persist in the existing TSV/snapshot/generated-file lifecycle through the same locked update operation. There is no parallel native override file, extra service or new credential store.

The optional `inet gtm_panel_metrics` table can also contain explicitly enabled quota drop guards for selected public ports/GRE interfaces. These rules share the table's lifecycle; uninstalling the panel removes them. The local metrics ledger persists policy opt-in and last applied block status. Restored portable backups disable the opt-in. Live host telemetry is memory-only and creates no files or systemd units.

### Explicit IPv4 sources

Field nine of a managed nftables row may hold `pool:IP,IP,...` instead of the default policy. The Go contract keeps `snat=masquerade` plus optional `snat_pool` when the engine advertises `source_pool`. The selection lives in the existing TSV, backups and generated reconciler. No separate persistent map, daemon, address or route is created. The owned postrouting rule uses an inline `numgen inc` map. Its sequence restarts on apply and established translations remain in conntrack. Automatic preferred sources still use the separate runtime drift file.

### Destination groups and drain windows

Membership and one scheduled interval per group live in v7 rows of `connections.tsv`. The connection restore points, boot reconciler and portable backup own the same data. Deleting the final member drops the group. The panel broker uses the existing maintenance loop, audit log and kernel apply operation. No timer unit, per-client entry, new nftables table or auxiliary data file is created. Group metadata is excluded from the timed affinity map identity.
