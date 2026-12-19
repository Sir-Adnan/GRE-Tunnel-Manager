# Backup and restore

Use **Backup & restore** in the web panel to download an encrypted recovery file. Keep a copy outside the server. A file stored only on the machine it protects will not help after a disk failure or reinstall.

Availability: version **v1.3.3** or later, with a matching panel executable and Bash helper.

Backups preserve nftables primary and backup roles, maintenance and timed affinity duration and capacity. Restore custom limits only on a version supporting `nft_capacity`. Reset capacity to the default before exporting for an earlier v6 reader. They omit the live source IP map. Restore to a version supporting the [v6 connection format](ARCHITECTURE.md) when using these settings. Before downgrading, disable timed memory and make all destinations primary, then create a compatible backup. Earlier readers may reject new fields or lose their meaning.

## Create a backup

1. Open **Backup & restore → Create backup**.
2. Enter and confirm a separate backup password, with at least eight characters. A longer passphrase is preferable. Keep it separately; the application cannot recover it.
3. Choose whether to include saved traffic records, then select **Download backup**.

The `.gtm-backup` file contains managed configuration data, not an operating-system image:

| Included | Details |
| --- | --- |
| Port forwards | iptables/nftables, HAProxy and Realm records, IDs, names, destinations, weights, supported options and routing |
| GRE | Recognized keyed GRE definitions, roles, IDs, peer/local addresses and MTU |
| Reverse tunnels | Generated FRP/rathole/Backhaul/GOST definitions, tokens, existing Noise keys and rathole TLS/WSS certificates (with the entrance key); a Backhaul WSS entrance gets a new certificate on restore, and GOST makes its own at every start |
| Display names | GRE/reverse names, rebound to the regenerated unit fingerprint |
| Connection allocation | The monotonic connection counter |
| Domain DNS policies | Refresh interval and all/first mode for referenced names, including disabled connections; addresses resolve again on activation |
| On/off state | Which forwards were enabled and which tunnels ran or were set to start at boot, so a restore can turn the same ones on |
| Panel settings | Health monitoring, alert channels with their tokens, maintenance plans, the snapshot schedule, the order of every list and the dashboard layout |
| Optional accounting | Saved totals, cycle baselines, labels, quotas and bounded histories |

Export stops when it encounters unsupported custom GRE commands or reverse configuration. It also rejects drift between enabled relay records and existing generated files. Resolve that drift or retain a separate manual copy; an incomplete backup must not be presented as complete. The backup captures the last saved traffic sample, not bytes still in live kernel counters.

Panel accounts, sessions, TLS identity, Node/Agent certificates and registries, pairing journals, optional engine executables, external certificates, host-wide firewall policy, global tuning and legacy scripts are **not included**. These have different ownership and migration requirements. Back up each Node locally; this screen manages the panel server only. Finish pending paired operations before taking a recovery copy.

## Restore after reinstall or on another server

Restoring rebuilds the setup and, unless you choose otherwise, turns everything on again in one step. It works the same from the panel, from `gtm` and while installing.

In the panel:

1. Install the panel on the destination server and open **Backup & restore → Restore backup**. Do not create connections or tunnels there first.
2. Choose the `.gtm-backup` file and its password, or a snapshot already stored on this server (no password).
3. Review it. Opening changes nothing. The page shows:
   - the old server's own addresses and interfaces. A value this server does not have gets a suggestion: the first public address of the same family, and the interface with the default route. Edit it if the suggestion is wrong; blank keeps the original.
   - every GRE tunnel, reverse tunnel and forward, and which of them were off.
   - engines missing on this server, and certificate files to copy by hand.
4. Choose what happens: **Turn everything on after restoring**, **Panel settings** and **Include traffic records** (all on when the backup has them).
5. Select **Restore and turn on**. The setup is checked once more and then saved.

Peer and destination addresses are under their own heading, because they change only when the other servers moved too. A replacement applies to every exact match of that address in the backup; it does not rewrite subnets, domain names, certificate contents or the other server. If this server's public address changed, update it on the servers at the other end.

### Stages

| Stage | What happens |
| --- | --- |
| Settings saved | Everything is validated and written while turned off, in one transaction with rollback |
| Engines | Only missing engines that an item needs are installed |
| GRE tunnels, then reverse tunnels | Started and enabled at boot; each must still be running two seconds later |
| Forwards | Enabled together; if that fails, one by one, so one bad forward does not hold back the rest |
| Traffic collection | Continues from the saved totals if it was on |
| Monitoring and plans | Health checks, alerts, maintenance plans, snapshot schedule, list order and dashboard layout |

Progress is live and continues on the server if the page is closed; reopening the Restore tab shows it again. Items that were off in the backup stay off. A failed item keeps its reason and never stops the others; **Try failed items again** repeats only what is not running. With *Turn everything on* switched off, all items stay off and **Turn everything on** appears in the report. This report is kept until the panel service restarts; afterwards, use each item's own page.

"Done" means the service runs on this server. It does not prove that the other end answers: check that with Health or the connection check.

### From SSH or while installing

```bash
# On the old server: one encrypted file, mode 600, never overwritten
sudo gtm backup /root/edge.gtm-backup

# On a new server: install the panel and bring everything back
sudo bash -c "$(curl -fsSL URL)" @ --restore /root/edge.gtm-backup

# Or on an installed, empty panel
sudo gtm restore /root/edge.gtm-backup
```

Each command asks for the backup password without showing it. For scripts, name an environment variable with `--backup-password-env VAR` and add `--yes`; the suggested addresses are then used. `gtm restore` also takes `--address OLD=NEW` and `--interface OLD=NEW` (repeatable), `--paused`, `--no-traffic` and `--no-settings`. The installer opens the file before it changes anything, so a wrong password stops it early; if the restore itself fails, the panel stays installed and the command to try again is printed.

### What it does not do

Restore needs an **empty panel**: it never merges into or replaces a live setup. Existing traffic records also block the traffic part; turn off **Include traffic records** to keep them. An orphan file, a running service or a leftover boot link with a name from the backup stops the restore so that you can inspect it.

The panel login, its address and its certificate stay those of the new installation. Two servers with the same setup should not run at the same time: turn off the old one first if both use the same peers.

Raw operating-system counters are not copied, because counters on the new machine cannot be compared with the old ones; totals and cycles are. Quotas that stop a connection at their limit work again once collection is turned on by the restore; with everything left off they stay warnings until you opt in again.

## Protection and failure handling

Recovery schema version 2 (since v1.8.0) adds the on/off state and panel settings. Version 1 files stay readable: without saved state every tunnel counts as on, and forwards keep their own switch. Releases before v1.8.0 refuse version 2 files. Historical backups without `dns_policies` use the normal DNS defaults. Current backups optionally include typed policies; they preserve unrelated destination-side policy names during paused publication and roll them back on a checked write failure. Live DNS cache entries and the server's own resolver configuration are not migrated. Domains are retained as names and are not offered as literal-IP replacement fields.

- Envelope version `1` and recovery schema version `2` are independent of the application release. Unknown envelope/schema versions fail closed; supported connection options are validated by the installed release.
- AES-256-GCM authenticates the payload, with a fresh 16-byte salt, 12-byte nonce and PBKDF2-HMAC-SHA256 at 600000 iterations. The backup password is separate from the panel password. There is no password reset for recovery files.
- Use HTTPS, or a trusted SSH port forward, when creating/opening backups. Explicit browser HTTP still sends the password and management requests without transport encryption.
- Session, Origin, CSRF and no-store policies apply. The public unprivileged server forwards fixed recovery actions to the local broker. Read-only Agent brokers reject them. No arbitrary path, command, unit or archive-extraction endpoint is added.
- The broker serializes operations. Export uses the same flock as engine writers. Apply repeats validation, checks the reviewed target revision, then checks it again under the Bash mutation lock. Files are staged before publication, and each published file is atomically replaced.
- A checked publication/reload failure attempts to restore the previous empty state and remove newly created resources. Rollback failures are reported. This is not a power-loss-atomic filesystem transaction; inspect incomplete imports after an interrupted broker or machine failure.
- Accounting persistence follows configuration import. If it fails, the receipt explicitly reports that connections were restored while accounting was not. Keep the encrypted file and inspect storage; do not delete the only recovery copy.
- Limits are 128 forward records, 512 GRE/reverse resources, 20 MiB decrypted data and 28 MiB per recovery file. Normal API request limits remain unchanged; only dedicated recovery routes accept larger bodies.

Portable backups are downloaded on demand. Scheduled snapshots (below) are opt-in; nothing is uploaded anywhere.

## Scheduled backups

**Backups → Schedule** saves a recovery snapshot on this server daily or weekly at a time in the maintenance time zone, keeps the newest 1–60 (default 14) and can include traffic records. **Back up now** saves one at once.

- Snapshots are the same recovery document a portable backup encrypts, stored unencrypted but root-only in `/var/lib/gre-manager-panel/snapshots/gtm-YYYYMMDDTHHMMSS.json` (directory 700, files 600), because they include FRP/rathole secrets. **Download** seals one with a password into a regular `.gtm-backup` file; restore it as described above.
- A snapshot takes the same manager lock as an export and runs under the broker's mutation lock. A run that is due while the broker is stopped runs at the next check (every 30 seconds); a new schedule counts from the moment it is saved, so it never catches up on past times.
- Success and failure appear in the notification center; failures can also go to the webhook or Telegram.
- Snapshots protect against losing the server's configuration, not against losing the server: download one now and then, or keep the encrypted file elsewhere.

To undo a recent forwarding change on this server, use [Change history](WEB-PANEL.md#change-history) instead: it restores in place without the empty-installation rule.

Every snapshot has a **Restore** button that opens it in the Restore tab; like a file, it needs an empty panel.

### Source address pools

Portable recovery includes the local members of IPv4 SNAT pools in address review. Replace missing members with distinct local addresses on the actual outgoing interface. Replacing a shared bind and pool address changes both uses in that connection. A duplicate fails validation. A paused restore does not check outgoing routes until activation. Disable pools before exporting to an older engine without `source_pool` support.

### Shared destinations and schedules

v7 group membership, each member's ordered list, and the remaining or active drain interval are saved together. A restored schedule keeps the original absolute instants. The local broker re-evaluates it on the next state scan, even for paused members. A schedule does not enable a paused listener. Check backend reachability, group membership, server clock and planned returns before activation. Cancel scheduled drains and ungroup before migrating to an engine without destination group support.
