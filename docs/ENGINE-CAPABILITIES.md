# Engines: capabilities, versions and updates

The panel's **Tunnel engines** page shows installed versions, compatibility information, supported adapter features and limits. Engines are in two groups: **Ready on this server** and **Can be installed**. Each missing engine has its own **Install** button, and **Install all** adds every missing one; installing creates no tunnel. This describes the manager's adapters, not every native engine feature. Node protocol capabilities (`inventory.read`, `connections.pair.v1`) are a separate contract.

| Engine | Version policy | Managed features | Validation and boundaries |
| --- | --- | --- | --- |
| HAProxy | 2.4+ in 2.x, or 3.x; installed native check remains authoritative | TCP passthrough, SNI/HTTP routes, HTTPS termination, weighted balancing, TCP/HTTP readiness, checked failover, limits/timeouts, PROXY sending, compatible worker reload, optional bounded IP affinity | `haproxy -c` before apply; bounded exact-host SNI/HTTP routing and operator-provisioned HTTPS termination; no generic UDP, raw ACL editor or remote general CRUD |
| Realm | Installer pins 2.9.6; other 2.x are unverified | TCP/UDP, weighted round robin/source, timeouts, keepalive, PROXY send/accept, logging, pinned WS/MPTCP/IPv6-only profiles | Closed schema/render and feature/kernel checks; no native configuration dry run, active health checks or native TLS/WSS editor |
| nftables | Distribution package, compatible kernel required | Owned DNAT, weighted random/incremental/source-IP hash distribution, source policy, TCP MSS clamp | Native `nft --check`; no unrestricted host firewall editor or active target checks |
| iptables | Distribution package, compatible kernel required | Owned DNAT, weighted random distribution, source policy, TCP MSS clamp | Per-table restore validation; no host flush or active target checks |
| FRP | Installer pins 0.71.1; client/server must match | TCP, UDP or TCP + UDP services (two proxies on one public port) over TCP/WS/QUIC/local KCP, separate WSS gateway, bounded two-node setup | `frpc/frps verify`; two-server setup through the hub over TCP, WS, QUIC or KCP (the WSS gateway and custom certificates stay single-server) |
| rathole | Installer pins 0.5.0 | Reverse TCP/UDP services over the managed Noise NK/TCP preset, plain TCP, plain WebSocket, or TLS/WSS with a hub-made certificate | Closed schema and guarded startup; WebSocket, TLS and WSS only where the installed build has them (x86_64); TLS/WSS only through the hub's two-server setup, which makes the certificate and Noise keys |
| Backhaul | Installer pins 0.7.2 (AGPL-3.0; the official binary runs unmodified) | Reverse TCP/UDP services over TCP, TCP mux, WebSocket, WS mux, WSS, WSS mux or UDP | Closed schema and guarded startup; host-wide tuning (`skip_optz`), sniffer and web port always off; IPv4 destination service; two-server setup through the hub |
| GOST | Installer pins 3.3.3 (MIT) | Reverse TCP, UDP or TCP + UDP services through a relay with BIND over TCP, TLS, mTLS, WS, mWS, WSS, mWSS, gRPC, HTTP/2, KCP or QUIC | Closed schema and guarded startup; relay authenticated by the shared token; for TCP services the relay refuses CONNECT to anything but its public address; no API, metrics or profiling listener; two-server setup through the hub |

Installed versions use fixed local command/argument pairs. Only bounded parsed strings reach the interface. The broker caches them for five minutes and invalidates on binary replacement. Local `frpc` and `frps` are checked separately; a mismatch is explicit. Remote peer versions are not inferred. The separate manual **Check versions** action reads official release metadata and configured distribution candidates; see [Checking and updating engine versions](#checking-and-updating-engine-versions). No polling daemon is added. Existing Nodes can omit additive inventory fields without a protocol change.

Compatibility labels distinguish **pinned**, **native check required**, **unverified**, **unsupported**, **mismatch** and **unknown**. A recognized version is not proof of build options, kernel support, peer compatibility, backend readiness or vendor support lifecycle. Unknown output is not interpreted as compatibility. A pinned label identifies the selected release, not a claim to support every native feature. Native preflight remains required even for recognized versions. A five-minute cache may briefly retain a failed probe until expiration or binary replacement.

The registry is in `panel/internal/model/engines.go`; installed-version probing is in `panel/internal/control/components.go`. Forwarding protocols/options still come from the existing closed connection model. Profiles are informational and do not grant additional privileged operations or silently rewrite existing configurations. See [HAProxy](HAPROXY.md), [Nodes](NODES.md) and [paired operations](PAIRED-CONNECTIONS.md).

See [HAProxy routing](HAPROXY.md#routing-sni-http-and-https-termination), [Realm profiles](CONNECTION-PROFILES.md#realm-extended-profiles) and [traffic accounting](TRAFFIC-ACCOUNTING.md) for the new closed contracts and compatibility boundaries.

## Native features still outside the adapters

The upstream projects support a wider configuration language. These are extension candidates, not enabled features:

| Engine | Native capability | Required integration before enabling |
| --- | --- | --- |
| HAProxy | Dynamic DNS backends, per-source rate/connection limits, backend TLS/mTLS, persisted stick-table peers, arbitrary HTTP rules | Typed policies, secret/certificate ownership, native preflight, migration/reload tests |
| Realm | Native TLS/WSS, hostname/DNS policies, outbound `through`/interface options | Pinned build-feature checks, certificate validation, resolver lifecycle and real peer tests |
| iptables/nftables | General filter rules, sets/maps, marks/policy routing, rate limits | Separate ownership domain and conflict/rollback model; never replace the host firewall |
| FRP | STCP/XTCP/SUDP, HTTP(S) virtual hosts, visitor/plugin/OIDC/pool/bandwidth features | Separate client/server contracts, authentication boundaries and reverse lifecycle recovery |
| Backhaul | uTCP mux, per-port ranges and multi-port lists, proxy protocol, custom pool/mux tuning, the sniffer and web status page | Typed range/list model, conflict checks against every owned listener, peer pairing and real throughput checks |
| rathole | Operator-supplied CA certificates for TLS/WSS, TLS on the ARM build, custom heartbeat/retry/keepalive | A certificate import and ownership model, a build with TLS for aarch64 (the official 0.5.0 aarch64 musl build is cross-compiled with `--features embedded`: Noise and plain TCP only) and recovery compatibility |
| GOST | Forward/reverse proxies, chains with several hops, port ranges, traffic limiters, admission/auth plugins, the web API and metrics | A per-port token model (a token holder can currently bind other ports on the entrance), typed chain/limiter records, conflict checks and real peer tests |

Priority for VPN use is dependable forwarding, clear source-affinity behavior and peer recovery before adding another transport selector. No transport is universally fastest: application protocol, packet loss, provider filtering and CPU budget determine the useful choice.

Primary references: [HAProxy manual](https://docs.haproxy.org/3.2/configuration.html), [Realm configuration](https://github.com/zhboner/realm#configuration), [FRP networking](https://gofrp.org/en/docs/features/common/network/network/), [rathole transport guide](https://github.com/rathole-org/rathole/blob/v0.5.0/docs/transport.md), [Backhaul README](https://github.com/Musixal/Backhaul/blob/v0.7.2/README.md), [GOST reverse proxy](https://gost.run/en/tutorials/reverse-proxy/), [Netfilter projects](https://www.netfilter.org/).

## Checking and updating engine versions

Open **Tunnel engines → Check versions**. This is an on-demand check, cached for five minutes; it does not install anything or add a background updater.

| Engine | Version source | Update policy |
| --- | --- | --- |
| HAProxy, iptables, nftables | Candidate in the server's configured APT metadata | Explicit, single-package upgrade to the reviewed candidate; no new repository or PPA |
| Realm, FRP, rathole, Backhaul, GOST | Stable release from the project's official GitHub API | Only a newer release already verified and checksum-pinned by this manager can be installed |

The latest upstream release and the manager's verified version are deliberately separate. A newer upstream version is not automatically safe for the current renderer, build features or remote peer. No downgrade is offered. GitHub failures/rate limits remain visible; they do not become a false “up to date” result. Distribution candidates reflect the last successful APT metadata refresh, not a live upstream release comparison. Refresh package metadata using the server's normal maintenance procedure when necessary.

### Applying an update

1. Create a backup and keep an independent management connection.
2. Check versions and select **Update engine** for one engine.
3. Read the current/target version and confirm. Changed package metadata or installed versions require a new check.
4. Verify services and connectivity. The manager preserves configuration and does not restart its binary-based tunnels automatically. Existing processes may keep their old binary until explicitly restarted; distribution maintainer scripts can affect services according to local package policy.

Pinned downloads use the existing official release URLs and SHA-256 pins. New binaries are staged before replacement. Prior `/usr/local/bin` binaries are retained under `/etc/gre-manager/engine-backups/update.*`, mode 700 on the containing directory. A failed multi-binary publication attempts to restore every binary already replaced and reports recovery failures. Partial FRP client/server publications must be inspected before restart. Externally managed binary paths are refused rather than overwritten. Operating-system package upgrades are not an atomic manager snapshot and cannot be rolled back by restoring connection state.

FRP requires matching client/server releases. Update peers deliberately and check them before reconnecting production traffic. This page maintains the local server only; it does not silently upgrade remote Nodes.

The public API accepts an engine ID and checked revision, never a release URL, package name, executable path or arbitrary version. The private broker runs fixed operations; read-only Agent brokers reject maintenance operations. Request bodies and configuration contents are excluded from the audit log.

See also [Configuration editor](CONFIGURATION-EDITOR.md) and [Backup and restore](BACKUP-RESTORE.md).
