# Remove the panel or an old installation

Two separate tasks: [remove the panel](#remove-the-panel) and keep every tunnel, or [retire what the v13.x scripts left behind](#retire-old-installations).

## Remove the panel

Choose **Remove panel** in `sudo gtm`, or run:

```bash
sudo gtm remove
```

`gtm` first runs every refusal check below without stopping anything, shows what is removed and kept, and asks you to type `REMOVE`; anything else cancels. `--yes` skips the question for automation. `install.sh --remove` and `panel-install.sh --uninstall` run the same removal from a freshly downloaded release, which also works for a v1.5.x installation without `gtm`. Removal never downloads engines, installs prerequisites or alters tunnel settings. The installed binary must support `gtm-panel uninstall-version` (`1`); older packages need `sudo gtm update` (or the installer) first.

### Removed and retained resources

Removed after validation:

- Public panel and local panel broker services, their installer-owned unit files, and the optional Controller drop-in.
- Panel login configuration and manager-generated certificates/keys in `/etc/gre-manager-panel`.
- Controller CA, enrollment/Node registry and resolved paired-job history in `/var/lib/gre-manager-nodes`. Previously enrolled Agents need enrollment again after reinstalling a Controller; remote Agent installations are not contacted or removed.
- Panel traffic totals/checkpoints and its bounded audit files. Only `table inet gtm_panel_metrics` is removed from nftables.
- Resolved root operation receipts, panel executable and installed Bash API helper.
- The daily update check (`gre-manager-panel-update-check` service and timer, `update.json`), the record of the last update started from the panel (`update-run.json`), the two-factor settings (`two-factor.json`), the `/usr/local/bin/gtm` link and the `igre` compatibility script when it is the installer's own.

Preserved: GRE/reverse units and configurations, forwarding records/backups, tunnel engine binaries, the standalone forwarding boot reconciler, the manager's NAT/MSS rules, host/provider firewall policies, global settings and existing conntrack sessions. Certificates outside the panel directory remain operator-owned. The inactive, restricted `grepanel` system account/group and system journal records remain; they create no running process. OS packages are not uninstalled. Systemd normally cleans its private runtime socket directory when the broker stops. This is control-plane removal, not network-resource removal.

### Refusals and recovery

The current manifest includes health/maintenance state, notifications, metrics export, ordering, optimization watches, Safe Apply and the closed `snapshots/gtm-YYYYMMDDTHHMMSS.json` namespace, plus the optional `https.pem` bundle, `certificate.json`, the `acme/` account directory (`account.key`, `settings.json`, `cloudflare.token`) and the certificate renewal service and timer. Unknown files, subdirectories and links still block removal. Issued Let's Encrypt certificates are not revoked; they expire on their own. Finish/keep/recover a pending Safe Apply change or active optimization recovery watch before removing the broker; removal does not silently discard recovery intent. External ACME sources and hooks remain operator-owned and need separate retirement.

The panel/Agent installer lock prevents concurrent installer operations. An Agent on the same host blocks removal because it can share the executable, helper and receipt journal. Unknown files, symlinks, customized executable service paths or files outside the closed manifest require local inspection. There is no recursive directory deletion.

After confirmation `gtm` stops the public process and broker, then validates the stopped Controller and exclusively checks the root operation journal. Pending confirmation, in-flight work, uncertain outcomes and `needs_attention` jobs block deletion, including after their authorization expires. Complete confirmation/recovery first. Confirmed or rolled-back connections remain as independent network resources; deleting their receipts does not delete them.

The root preparation command is CLI-only, not an HTTP/broker operation. A failed nftables inventory is not mistaken for an absent counter table. A missing nft binary blocks removal when a metrics file exists; restore the tool and retry. If preparation refuses, files remain and previously active services are restarted. Service recovery failures are reported. Removal is not atomic across systemd and files: a later disable/delete/reload failure stops and reports failure, so inspect the remaining files and service state before retrying. No success message is printed for a partial failure.

Back up private credentials, Controller identities, totals and audit if you need them later. The confirmation deliberately removes these files and creates no automatic secret copy elsewhere. To preserve identities and configurations, stop the panel instead of removing it: `sudo systemctl disable --now gre-manager-panel.service gre-manager-panel-broker.service`. Tunnels and forwards keep running.

Interrupted atomic writes named `.panel-<1–10 decimal digits>` in `/etc/gre-manager-panel` or `/var/lib/gre-manager-panel`, and `.tls-<1–10 decimal digits>` in `/etc/gre-manager-panel`, are recognized owned artifacts in v1.5.2. They are removed only as regular, non-symlink files after services stop and recovery checks pass. Other dotfiles still require inspection. Use the current release; an old cached installer retains its old manifest.

## Retire old installations

Servers set up with the v13.x scripts can still carry their forwarding script, Simple GRE and tuning files. The engine finds and removes the recognized ones; none of these actions flush the host firewall or the conntrack table. The old scripts themselves (`gre-stable.sh`, `legacy/`) were removed in v1.4.0 and the terminal menus in v1.6.0; GRE tunnels the old scripts created (`gre-tun-N` units, IDs 1–250) keep working and are managed like new ones.

First scan; it changes nothing:

```bash
sudo bash gre.sh --api legacy-scan
```

Each line is one item, tab-separated: `forwards STATE COMMANDS REASON`, `group TOOL PORT DESTINATION` (one per generated forward), `simple STATE LOCAL>REMOTE REASON` and `tuning STATE FILES REASON`. STATE is `ready`, `blocked` (REASON says why) or `absent`. Then retire one item:

| Command | Removes |
| --- | --- |
| `legacy-retire forwards` | Every generated DNAT/SNAT/FORWARD rule of `/usr/local/bin/gre_custom_rules.sh` and its unit |
| `legacy-retire group iptables 443 203.0.113.20:443` | TCP and UDP rules of one entrance → destination pair, as listed by the scan; other lines stay |
| `legacy-retire simple` | The Simple GRE script, unit and interface after dependency checks |
| `legacy-retire tuning` | `99-gre-tuning.conf`, `98-gre-highload.conf`, the old module file and performance helper |

Run each as `sudo bash gre.sh --api legacy-retire …` (on a panel server, `/usr/local/lib/gre-manager/manager.sh` works too). The command is the confirmation; scan first and read the result. New forwards on an entrance port that an old script still forwards are refused until that rule is retired.

### Recognition and backups

Bulk forward removal requires a regular, non-symlink file with the known generator header. Only strict TCP/UDP DNAT commands and the generated target-matching SNAT/FORWARD commands are recognized; exact old forwarding/conntrack sysctl preambles are treated as historical persistence and never executed. Unknown commands, orphan target rules, malformed addresses/ports or a customized unit refuse the whole bulk operation before any change. Group removal keeps unknown lines.

Each action verifies its resources and firewall access, then copies the source and unit to a private `backups/cleanup-TIMESTAMP-PID-RANDOM/` folder. A verified oneshot unit is stopped, matching duplicates are drained with checked `-C`/`-D` argument arrays and only the recognized persistence is removed after the rules are gone. If deletion fails partway, the source, unit and backup are kept and the partial result is reported; earlier live deletions are not rolled back. A saved script is executable root data: do not run an untrusted backup.

Simple GRE removal validates its generated script, unit, current interface peer and managed address/interface dependencies. References to `gre_simp` or `172.16.200.0/30`, including disabled records and recognized old DNAT rules, block removal.

Untagged old rules carry no ownership marker. Recognition relies on the saved generator file and strict syntax, not on telling an identical manual rule apart. Existing conntrack sessions can keep an old mapping after a rule is deleted.

### Old tuning files

Old installs did not record previous values. Retirement backs up the known drop-ins, module file and optional helper/unit, then removes their persistence. Drop-ins must contain only the known generated keys and values, the helper must match the known generator fingerprint and the unit its expected content; customized files or symlinks are kept.

No guessed defaults are written: runtime sysctls, RPS/RFS and untagged NOTRACK stay until a reboot or until the operator changes them. To bring tuning under management, apply groups on the [Optimization](OPTIMIZATION.md) page: the panel's drop-in sorts after the old files, and Reset there restores the values that were live when the panel first changed each key.
