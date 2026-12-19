# Troubleshooting

**English** · [فارسی](fa/TROUBLESHOOTING.md)

Start with `sudo gtm`: it shows whether the services run, the panel address, the certificate and updates. `sudo gtm logs` shows the recent log.

## The installer shows nothing after "Package verified"

v1.6.0 could stall there under `curl … | sudo bash` on some terminals, before printing anything. Press Ctrl+C (nothing was changed yet) and run the current installer, which shows every step with a progress bar:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)"
```

Installing all engines (`--engines`) runs `apt-get` once and downloads Realm, FRP, rathole, Backhaul and GOST from GitHub; on a slow mirror this takes a minute or two. The live line shows what is being installed.

## The panel does not open

- **Firewall:** allow the panel's TCP port in the server firewall (UFW) and in the provider's firewall (Hetzner, AWS security group …). The installer does not open firewalls.
- **Address:** `sudo gtm` prints the exact address, including `http://` or `https://` and the port.
- **Service:** if `sudo gtm` shows the panel as stopped, `sudo gtm logs` says why; `sudo bash -c "$(curl …)"` again repairs the installation and keeps its settings.

## The certificate was not issued

The panel then runs with a self-signed certificate, so the browser warns. Common causes:

- Port 80 is closed in a firewall, or another service (nginx, a forward) uses it. Allow it, or stop the service for a minute.
- The domain does not point to this server yet (check with `dig +short panel.example.com`).

Retry with `sudo gtm https issue`, or **Settings → Security → Get trusted certificate**. For a domain behind Cloudflare, use DNS validation; see [HTTPS and certificates](HTTPS.md).

## The browser warns about the certificate

A self-signed certificate is encrypted but not trusted by browsers. Compare the SHA-256 fingerprint from the install summary (or `sudo gtm https`) with the one the browser shows, or get a trusted certificate as above.

## Forgotten password or lost authenticator

```bash
sudo gtm password        # set a new password; every session signs out
sudo gtm 2fa off         # turn two-factor sign-in off
```

To change a password you still know, use **Settings → Security → Sign-in → Change password** in the panel: no SSH, no restart, and only the other browsers are signed out.

## An additional IP disappears after a restart

An address added with `ip address add` lives only until the next restart; connections on it stop afterwards. The **IP addresses** page marks such an address **Temporary**: **Keep after restart** stores it in a small systemd unit that adds it again at every boot. To add a new additional IP, use **IP addresses → Add IP** instead of the command. See [IP addresses](IP-ADDRESSES.md).

## A tunnel or forward does not pass traffic

- Open the connection's **Check** tab: it follows the packet path and names the step that drops it, with a fix.
- The **Firewall** page lists what blocks traffic now (for example a `FORWARD DROP` policy from Docker or UFW) with a **Fix now** button. See [Firewall](FIREWALL.md).
- GRE needs IP protocol 47 between the two servers, also in provider firewalls, and the same tunnel ID on both ends. With **GRE over UDP**, both ends need the same UDP port, open in every firewall on the path, instead.
- A forward with **Preserve client IP** that connects but never answers: the destination replies through its normal route. Turn on the tunnel's **Return route for the client IP** on the destination server; a service in Docker with published ports needs masquerade instead.

## Are new connections failing because of conntrack?

Open **Health → Server**. Compare table usage with packet drops, early evictions and failed inserts since the previous check. A dash means there are no comparable readings yet. These counters cover the entire host. A failed insert alone does not establish that a particular destination ran out of SNAT ports.

If a shared list cannot be edited, open **Connections → Destination groups**. Cancel a scheduled drain before changing that list. A stale membership or revision requires reopening the editor. Review the complete set including disabled members and ensure all use the correct address family. Check **History** and the broker journal if apply or recovery reports a failure. If a return appears late, check the server clock, pending Safe Apply and broker status. A restored destination can still be excluded by health checks or remain on standby.

At 70% table use check remaining entries and compare with the busiest translated port group under **Destinations**. A full SNAT group can coexist with a nearly empty conntrack table. A high softirq share on one CPU despite low average usage can point to uneven queue distribution. Check receive backlog drops and interface counters over several samples. Budget hits alone do not prove loss.

If a pool fails preflight, compare the outgoing device for each destination with the device holding each selected global-scope IPv4. Correct stale addresses under **Advanced** or disable the pool. Local validation cannot verify upstream anti-spoofing or destination allowlists.

If a saved listener disappears after reboot, check `journalctl -u gre-manager-forwarding -u gre-manager-dns` for `SNAT pool unavailable` and its connection ID. The saved configuration stays enabled. Restore the address on the correct egress interface, then refresh kernel rules or wait for the address check. The engine never substitutes a different source pool.

When interval counters are unavailable, **Read conntrack totals** on the Server tab reads cumulative kernel events with `conntrack -S` if installed. Compare two readings over a known interval. A low host-wide percentage can coexist with a busy SNAT group. Use [Check ports](USER-GUIDE.md#checking-exit-load) on that forward. A failed or limited scan produces no estimate. Check the utility and retry after the cooldown.

If an nftables destination gets no new connections, open its menu in **Destinations**. Check for a drain or pause before changing the health thresholds. A pause can block existing traffic even when the backend is healthy. With stable affinity, inspect the [bucket shares](USER-GUIDE.md#keeping-an-exit-stable-during-maintenance). Very small weights can receive zero buckets, and many clients may share a single public IP.

A healthy **Backup** can have zero new flows while a primary remains available. Check monitoring, automatic failover, probe thresholds and the return delay. For a controlled handover, drain all primaries with at least one backup active. Restore a primary after the check.

If **Count IPs** cannot read a map, refresh the connection to pick up any intervening edits, wait 30 seconds and retry. This operation needs kernel netlink access from the local broker. A busy or interrupted dump can exceed the eight-second budget. A missing reading gives no evidence of free space. Clearing a map forgets choices and cannot fix a failed scan. **Count active connections** separately needs the `conntrack` utility. Pausing live rates or leaving the destination tab stops the chart timer.

With [timed memory](USER-GUIDE.md#remembering-an-exit-for-a-limited-time), test using new connections on the same rule and source IP. A long-lived flow can stay on its old exit past expiry. Failover removes choices for retired endpoints only. If cleanup reports an error, check the journal and refresh rules after the map stabilizes. Check the timer and any edits to the configured pool. If preflight rejects a dynamic map, check the installed nftables and kernel support. For an alternate policy, select stable source IP affinity.

If only one exit fails, check its status and the [failover settings](USER-GUIDE.md#reading-the-protection-step). The optional `conntrack` command lets the panel clear stale mappings for that destination. Its absence does not disable kernel tracking.

## Ping and service reachability

Let A be the entrance running Health and B a destination. The same checks apply across countries and within one country. This table assumes a working IPv4 path with only the Linux echo reply setting changed.

| Hosts ignoring echo requests | A pings B | B pings A | A connects to B over TCP |
| --- | --- | --- | --- |
| Neither | Reply | Reply | Unchanged |
| A | Reply | Timeout | Unchanged |
| B | Timeout | Reply | Unchanged |
| Both | Timeout | Timeout | Unchanged |

With Automatic selected for a TCP or combined TCP/UDP forward, Health opens a TCP connection to B's destination port. A successful handshake does not test UDP, VPN authentication or sustained transfer. For UDP-only forwards, a silent B can trigger a false outage and automatic exclusion if another destination is available. Check the service with a real client before changing thresholds. For a running GRE unit with a silent inner peer, the two equally sampled checks can produce 50% uptime. Expand the path to identify the failed check. Leave Echo open on GRE by limiting the rule to the public interface, or select a listening TCP service under **Health → Settings → GRE peer checks**. Manual MTU and quality tests still need inner Echo.

Use [Ping replies](FIREWALL.md#ping-replies) to scope inbound requests. Check the selected [scheduled method](HEALTH-AND-MAINTENANCE.md#scheduled-method-per-forward) if the manual test and the Health page disagree.

Read the current value with `sysctl net.ipv4.icmp_echo_ignore_all`. The [Linux setting](https://docs.kernel.org/networking/ip-sysctl.html) affects all local IPv4 addresses in that network namespace. If the previous value was 0, restore it at runtime with `sudo sysctl -w net.ipv4.icmp_echo_ignore_all=0`. A firewall exception cannot override a value of 1. For selective access, keep replies enabled and restrict echo requests on the public interface, allowing the monitor's actual source. Preserve ICMP errors used for path MTU discovery and essential [ICMPv6 messages](https://www.rfc-editor.org/rfc/rfc4890.html).

For a slow transfer, compare a small request and a larger upload and download from the affected network. Check both directions in **Traffic by destination** during the same interval. An idle counter alone cannot identify a fault. A ping result cannot establish why throughput fell or whether an address is being filtered.

## Pulse shows no reading or sends no messages

Check monitoring and the last check time. A blank traffic baseline needs 15 consecutive valid samples on one gateway. A dash means missing data. For the optional SNAT watch, allow five minutes and a full monitoring round. A low total skips the scan. A busy, missing or incomplete result cannot establish usage. Check that the listener is enabled, monitored and translating source addresses. Verify the conntrack tool and try a manual scan after 30 seconds. For external alerts check channel selections and per-connection quiet mode. Duplicate warnings can stay in the panel for ten minutes without another delivery.

## Connections stall after a minute or two

Videos keep playing but new requests (comments, messages) hang until the client reconnects. On a lossy international link connection tracking marks retransmitted TCP segments invalid; before v1.8.0 the server answered them with a reset that closed the destination's side of a live connection. Update to v1.8.0 or later (forwards then drop those segments) and apply **Optimization → Connection tracking**, which turns on `nf_conntrack_tcp_be_liberal`. See [Firewall](FIREWALL.md#invalid-segments).

## Upload hangs after a few dozen kilobytes

A relay or VPN through a server in Iran connects and download works, but uploads and large requests hang. On routes measured for these guides, TCP connections that the Iran server opened to a foreign server were cut after 40–100 KB of upload, whatever they carried and on port 443 too; connections opened by the foreign server and GRE were not. Use GRE, or a reverse tunnel in which the foreign server is the destination and connects to Iran. See [Scenarios](SCENARIOS.md#upload-from-iran-is-cut-on-direct-tunnels).

## Every connection shows packet loss

When Health shows **This server's line**, packets are lost between this server and its provider, and changing a tunnel, an engine or a destination does not help. Open **What can I do?** on that card. In short:

1. Send the figures to the provider. Ask for a faster port, a quieter host (when CPU steal is high) and multiqueue on the virtual network card.
2. Less traffic means less loss: move some connections to a second server. **Backup & restore** copies the setup.
3. Prefer a separate name for each server. Two addresses behind one DNS name have no health check, so users keep reaching a server that is down until the record is changed. A proxied (orange cloud) Cloudflare record carries only web ports.

## Still stuck

`sudo bash /usr/local/lib/gre-manager/manager.sh --doctor` runs read-only checks. Open an issue with its output and `sudo gtm status --json`. Both contain addresses, so review them before you post.
