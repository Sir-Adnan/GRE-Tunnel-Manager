# Setup presets

Every engine has three setup presets, and GRE has its MTU presets. Presets fill the form; nothing changes until you save. Existing connections retain their saved settings. Other supported transports, algorithms and limits remain in advanced controls.

New HAProxy connections explicitly use `maxconn=0`, `server_maxconn=0`, `check_mode=off` and `log=off`: automatic sizing, no per-target cap, no active checks and no traffic logs. New Realm connections use `log=off`. The browser and Go API share `model/creation_defaults.json`. Explicit operator values win. Existing records retain saved values and absent-key semantics.

Zero omits both HAProxy `maxconn` directives. HAProxy derives its limit from the service's file-descriptor budget (1048576 for automatic mode); this is not unlimited capacity or a memory reservation. An explicit cap uses a service budget of `2 * maxconn + 2048`. Capacity still depends on RAM, CPU, source ports, bandwidth and destinations. Finite connect/inactivity timeouts remain intentional: unlimited waits can retain broken sessions indefinitely. Engine logging choices do not disable panel security audits or startup errors.

The catalog is `panel/internal/model/presets.json`, embedded in the Go panel and exposed with local inventory. It supplies both language labels and bounded form values. It is not fetched remotely. Agents omit this UI catalog from inventory reports so presentation changes do not enlarge remote snapshots or affect their revisions.

## HAProxy

| Profile | Main choices |
| --- | --- |
| Balanced | Least connections with multiple targets, 1-hour idle window |
| Long-lived | Opaque TCP, 24-hour client/server/tunnel idle window |
| IP affinity | Long-lived TCP plus a bounded 16384-entry source-IP table with 1-hour expiry |

All three use automatic connection sizing, no per-target cap and logs off. Explicit caps remain available in advanced controls. No TLS termination or PROXY header is added automatically.

These profiles use TCP checks, two connect retries and 30-second client/server half-close timeouts. Selecting a preset replaces engine options and clears optional routing, so an old PROXY/HTTP-check/TLS choice cannot leak into a plain VPN preset. Review before saving. **Simple defaults** resets those options; **Custom settings** keeps the current draft for manual adjustment. Source addresses, names and destinations remain unchanged. A single target stays `single`; multi-target profiles choose the documented algorithm.

The new optional `fin` (0–300 seconds), `tunnel` (0–604800 seconds) and `retries` (0–5) adapter keys keep old defaults when absent: omitted FIN/tunnel overrides and three retries. New preset defaults apply only when selected. A nonzero tunnel timeout can supersede client/server idle windows for tunneled streams. Zero means preserve the native inherited/default behavior for the timeout override, not an unlimited timeout request.

Source-IP affinity is bounded in-memory routing for new connections, not a VPN account/session database. Shared NAT/proxy addresses share one mapping. Reload/restart clears the table; failed live TCP sessions must reconnect. Failover does not move an established stream to another server. TCP connect checks do not prove that Reality credentials, a VPN handshake or application routing works. Use a separate supported readiness endpoint where appropriate.

Native behavior: [HAProxy configuration manual](https://docs.haproxy.org/3.0/configuration.html), especially stick tables, retries, keepalives and tunnel/half-close timeouts. These are starting profiles, not universal latency, throughput or RAM guarantees. Size connection limits and affinity capacity for the actual host and route.

## Other forwarding engines

- **Realm:** TCP, UDP and TCP + UDP. Presets use native timeouts/keepalive with logs off and plain transport extensions. UDP uses a 120-second relay association window, not global conntrack tuning. Source hashing has no active failover. Explicit PROXY choices require a compatible receiver.
- **nftables:** TCP, UDP affinity and single-destination TCP + UDP. No userspace relay or active checker is added. VPN destination keys/session behavior must be compatible; source IP is not a user identity.
- **iptables:** TCP, single-destination UDP and single-destination TCP + UDP. The latter two presets are unavailable with multiple targets because this adapter has no source affinity. Other supported distributions remain available in the normal form.

Profiles do not change host-wide TCP/UDP conntrack timeouts, routes, forwarding sysctls, NIC settings or logging for unrelated software. Existing source policy/interface/address choices remain under the operator's control.

## GRE and reverse

- **GRE:** the MTU field offers Recommended 1430, Safe 1400, Maximum (1472, 1452 for IPv6, 1464 for GRE over UDP) and Compatibility 1280, from the measurements in [Performance](PERFORMANCE.md#gre-mtu). Select compatible values at both peers and verify the real path with the Health MTU test. A preset does not discover PMTU, encrypt GRE or guarantee fewer drops.
- **FRP:** TCP with multiplexing, QUIC and WSS are the three presets. TCP without multiplexing, WebSocket and local KCP remain in transport controls. Apply compatible choices at both peers. QUIC/KCP need a UDP path; KCP may consume extra bandwidth and is not universally faster. WSS needs operator certificates. KCP is not added to the existing Node pairing protocol. *TCP + UDP* creates a TCP and a UDP proxy (`NAME` and `NAME-udp`) on the same public port; only the TCP proxy joins a destination group.
- **rathole:** TCP, UDP or both over authenticated Noise/TCP, or over plain TCP or plain WebSocket when the carried traffic is already encrypted. WebSocket needs the x86_64 build on both servers (the ARM build has no WebSocket); on a real Iran–Netherlands path WebSocket measured 161 Mbit/s and plain TCP 128. The UDP service still has a TCP outer transport; it is not native UDP/QUIC. Tokens/keys, peer addresses and ports remain explicit and are not replaced by profile selection.
- **Backhaul:** Fastest (TCP), Many connections (TCP mux) and Looks like HTTPS (WSS mux) are the three presets; WebSocket, WS mux, WSS and UDP remain in the transport control. Only the `tcp` transport also carries UDP (TCP + UDP); the WS/WSS and mux transports carry TCP and the `udp` transport carries UDP only. WSS uses a self-signed certificate the entrance generates, so it hides the traffic shape, not the peer identity: the shared token authenticates. The target is set on the entrance and must be an IPv4 service address. On a real Iran–Germany path (100 MB through the tunnel) TCP measured 237 Mbit/s, TCP mux 212, WSS mux 140 and WebSocket 102; your path will differ.
- **GOST:** Fastest (TCP), Looks like HTTPS (WSS mux) and Looks like an API (gRPC) are the three presets; TLS, mTLS, WebSocket, WS mux, WSS, HTTP/2, KCP and QUIC remain in the transport control. Every transport carries TCP, UDP or both. The entrance runs a relay that accepts BIND only with the shared token; the destination sets the target. TLS-based transports use a certificate GOST generates, so they hide the traffic shape, not the peer identity. On a real Iran–Germany path TCP measured 243 Mbit/s, WSS mux 318, mTLS 168 and gRPC 149; QUIC could not connect and KCP managed about 0.5 Mbit/s although plain UDP passed, so start with a TCP-based transport.

Use the question-mark help for each profile's tradeoffs. Native feature/version gates and normal preflight still apply. A profile is not a way to enable unsupported engine options.

## Realm extended profiles

These profiles are verified against the upstream [Realm v2.9.6 configuration](https://github.com/zhboner/realm/blob/v2.9.6/src/conf/net.rs), [endpoint schema](https://github.com/zhboner/realm/blob/v2.9.6/src/conf/endpoint.rs) and [WebSocket example](https://github.com/zhboner/realm/blob/v2.9.6/examples/ws.toml). They extend the existing closed v3 option record; baseline TCP/UDP behavior is unchanged.

| Option | Default | Scope |
| --- | --- | --- |
| `send_mptcp` | `false` | Outgoing TCP socket uses MPTCP |
| `accept_mptcp` | `false` | Incoming TCP listener uses MPTCP |
| `ipv6_only` | `false` | Disallow IPv4-mapped clients on an IPv6 listener |
| `listen_transport` | `plain` | `plain` or `ws` on the incoming TCP connection |
| `remote_transport` | `plain` | `plain` or `ws` on the outgoing TCP connection |
| `ws_host` | `localhost` | Bounded ASCII WebSocket Host |
| `ws_path` | `/` | Bounded ASCII WebSocket path |

Use **Advanced settings** in the Realm form. Both sides must agree on the selected transport. A typical pair has `remote_transport=ws` on the entrance and `listen_transport=ws` on the destination, with matching Host/path. WS is **unencrypted**; use a trusted path or a separately configured secure transport. The adapter does not expose Realm's native TLS/WSS strings, insecure verification flags, raw transport directives or automatic peer setup.

Extended profiles require the exact installed version 2.9.6. The official version output is `Realm 2.9.6 [features]`; case and trailing feature flags are handled. WebSocket additionally requires the binary's `[transport]` feature marker, so a slim/custom binary cannot silently ignore the transport option. Baseline installation still accepts existing Realm 2.x without replacing it, but unverified versions cannot use extended profiles.

MPTCP requires kernel support and `net.mptcp.enabled=1`; preflight checks this without changing global sysctls. Remote support and network policy determine whether a connection negotiates MPTCP or falls back to TCP. This is not a bandwidth aggregation guarantee. MPTCP options are rejected for UDP-only traffic; WS requires TCP-only traffic. IPv6-only requires an IPv6 bind address.

Realm does not expose a native configuration dry-run in this adapter. Schema validation, pinned-feature checks and the existing guarded service-start/recovery path apply. The capability page continues to label this limitation. Native active health checks/failover, generic remote CRUD, DNS configuration and unrestricted firewall editing remain outside these profiles.
