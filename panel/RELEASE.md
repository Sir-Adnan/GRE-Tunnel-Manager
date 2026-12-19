# GRE Tunnel Manager v1.9.0

Manage a pool of destinations without interrupting every client. Preview an outage, drain a server for maintenance and choose when new connections should move.

## Upgrade

Back up your configuration, run `sudo gtm update` on each participating server and refresh the browser. You can also use **Settings → Updates**. Verify that your listeners and destinations are healthy.

- Existing forwarding strategies remain available. New monitoring methods, echo rules and central management are optional.
- If you tested stable affinity in a development build, the first rebuild may change new assignments. Stable affinity now picks the IP before the port.
- **Before downgrading**, restore a compatible pre-upgrade snapshot along with the older release. Older readers cannot interpret all new nftables records.
- Installing the panel does not automatically replace existing relay binaries. Review engine versions and recovery points in the panel.

## Highlights

- **Connections** · Share destination groups, add standby servers, preview failures and choose stable source affinity or timed memory. Redistribute new flows while preserving open flows by default. A separate, confirmed reset targets one listener or destination.
- **Maintenance** · Drain traffic, pause a destination or schedule a checked return. Healthy assignments survive other destinations leaving rotation. Delayed recovery accounts for slow probes.
- **Capacity** · Inspect per-destination traffic, conntrack pressure and SNAT capacity. An unavailable SNAT pool no longer prevents unrelated forwards from loading on refresh.
- **Health** · Compare paths in Pulse. Choose TCP, ping, TLS, HTTP, HTTPS or supported traffic-based checks. GRE can use a TCP service when echo replies are disabled.
- **Engines and servers** · FRP 0.72.1, configuration checks, local recovery points and Quick connect on both GRE and Reverse pages.
- **Panel** · Improved Persian search, mobile and keyboard controls, contextual help and on-demand loading of views and translations.

## Install

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)"
```

Every recipe and option: [Install, update and remove](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/INSTALL.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/INSTALL.md)). Not sure which setup you need? See [Scenarios](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/SCENARIOS.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/SCENARIOS.md)).

## Downloads

Choose the Linux archive for your architecture and verify it against `SHA256SUMS`. Each archive includes the panel, embedded interface, matching Bash engine and license notices.

[Full changelog](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/v1.9.0/docs/CHANGELOG.md) · [راهنمای ارتقا](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/v1.9.0/docs/fa/INSTALL.md)
