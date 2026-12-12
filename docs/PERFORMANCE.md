# Performance and capacity

The Bash manager configures the control plane; packets run in the kernel or selected relay. Switching manager language does not accelerate packets. Optional services have real, nonzero CPU/RAM costs.

| Engine | Scope | Tradeoff |
| --- | --- | --- |
| Routing | L3 forwarding | Requires return-path control |
| iptables/nftables | Kernel TCP/UDP NAT | conntrack/tuple limits; these presets have no health checks |
| Realm | TCP/UDP relay | Outgoing sockets, UDP association lifetime, service resources |
| HAProxy | TCP relay | Checked load balancing; no generic UDP in this adapter |
| FRP | Reverse connections | Processes on both sides; transport/mux overhead |
| rathole | Reverse TCP/UDP services over Noise or plain TCP | Processes on both sides; UDP is carried over TCP |
| Backhaul | Reverse TCP/UDP services over TCP, mux, WS/WSS or UDP | Processes on both sides; WS/WSS adds framing and TLS cost |
| GOST | Reverse TCP/UDP services through a relay over TCP, TLS, WS/WSS, gRPC, HTTP/2, KCP or QUIC | Processes on both sides; TLS-based transports add encryption cost |
| WSS | TLS gateway + FRP | Extra HAProxy service and certificate lifecycle |

iptables and nftables share connection-tracking/NAT infrastructure. Neither is universally fastest. Rule shape, packet size, flow churn, NIC offload, CPU topology and kernel matter. Transactional configuration improves manageability; speed requires measurement.

## NAT capacity

SNAT capacity depends on translated tuples for a protocol/source address/final destination. Several entrance ports mapped to the SAME final IP/port do not create independent pools. Actual destination ports/IPs, extra source addresses or routed topology may change capacity. Widening `ip_local_port_range` alone does not expand kernel NAT allocation.

Connections are not users. Conntrack entry RAM varies with kernel/extensions/accounting. Old fixed estimates and 100k-user statements were not backed by reproducible benchmarks.

## Server optimization

The Optimization page offers profiles (an intensity level and a goal such as *Many users* or *Relay abroad*) and opt-in groups for connection tracking, packet queues, relay TCP, tunnels and routing, and the network card. Limits only grow and timeouts only shrink. Every change has an original value, an undo step and a reset; see [Server optimization](OPTIMIZATION.md). No GRE or forward creation changes a sysctl by itself.

Raising a limit is not a RAM allocation forecast or a user-capacity guarantee; entries use memory only while connections exist.

Host TCP congestion control affects locally terminated connections such as relays, not the remote endpoints' congestion control of forwarded TCP. MSS clamping uses known route MTU, not omniscient discovery of a blackholed underlay PMTU.

The native nftables adapter now clamps owned TCP SYN MSS using `rt mtu`, which exposes route MSS to this expression. A packet test verifies MTU 1430 yields MSS 1390 and preserves a smaller peer MSS. Only original-direction owned DNAT flows are matched. UDP has no MSS; large UDP payloads still need a suitable path MTU. See the kernel's [MSS setter](https://github.com/torvalds/linux/blob/master/net/netfilter/nft_exthdr.c) for the no-increase behavior.

Rathole's [upstream benchmark](https://github.com/rathole-org/rathole/blob/main/docs/benchmark.md) is not a capacity promise for an Internet path; see [Measured on Iran to Europe paths](#measured-on-iran-to-europe-paths) for field numbers. Both its transports run over TCP here; UDP datagrams inherit TCP ordering/retransmission delays under loss. Compare against native UDP/GRE and FRP QUIC on the actual route before choosing a transport.

## Measurements

Record hardware/kernel/backend versions, topology, MTU, RTT/loss, packet sizes, flow count/churn, offload state, p50/p95/p99 latency/jitter, throughput, packets/s, softirq, drops, conntrack, memory and service CPU. Test updates under traffic and target failure/recovery. Avoid zero-cost or universal performance claims.

HAProxy per-connection settings avoid requiring global tuning for every relay. Maxconn/per-target caps, queue waits, health frequency, logs and idle timeout each have resource/behavior tradeoffs. Errors-only logging can reduce journal volume; longer idle timeouts retain idle sessions longer. Worker reloads allow old sessions to drain but can temporarily keep old workers/RAM alive. See [HAPROXY.md](HAPROXY.md) for limits and restart cases.

### What the panel itself costs

Measured in December 2026 in two identical systemd containers on one x86_64 computer (1 CPU, 1 GiB, Debian 12): six connections, one GRE tunnel, usage collection every 60 seconds and health checks every 30 seconds. A script sent the requests of an open Overview page; the table is the CPU time of the panel's two services with every command they start, as a share of one core, over two runs of two minutes each.

| | v1.7.1 | v1.8.0 |
| --- | --- | --- |
| No page open | 0.4–0.6 % | 0.4 % |
| Overview open, readings every 2 seconds | 1.0 % | 1.4–1.5 % |
| Overview open, readings every second | 1.5 % | 1.9 % |
| Resident memory of both services | 35–37 MB | 37–39 MB |

With a page open the difference is the same at both paces, which points to the only request the Overview added: the firewall report, once a minute in the measured build. It now runs every five minutes and after a change; the table was not measured again. Nobody looking means no live readings at all, and several viewers share one reading. A small VPS core is slower than this computer's, so expect a multiple of these percentages there. These numbers leave out the relay engines and the forwarded traffic.

## Measured on Iran to Europe paths

Field results from December 2026, not capacity promises. Entrance: a 2-core x86_64 server in Iran (Ubuntu 24.04, kernel 6.8) that also carried about 60 Mbit/s of production traffic. Exits: a 4-core x86_64 server in the Netherlands and an arm64 server in Germany, both about 80–85 ms away. A small Python tool moved incompressible data for 10 seconds per run; throughput was cross-checked against the NIC counters. Tests ran at night, and the Iran–Germany GRE results were about twice those of an evening run, so plan for less at busy hours.

**Direction matters more than protocol.** When the Iran server opened the connection (a *direct* relay), every TCP relay stalled after 40–100 KB of upload, whatever it carried: plain TCP, TLS with a common SNI, WebSocket, gRPC, HTTP/2, on port 443 too. On the Netherlands route download stalled as well. When the foreign server opened the connection (a *reverse* tunnel) nothing was cut. GRE passed both ways with no loss. UDP transports (QUIC, KCP, Hysteria 2, Hysteria 2 inside udp2raw, VXLAN, GRE over UDP) were close to unusable, and IPIP was blocked.

Sixteen streams each way, then 32 clients opening 10 short connections each. Mbit/s; *setup* is the time to a first answer through the tunnel; RAM is the tunnel process on the Iran server.

| Method | Route | Download | Upload | New connections/s | Setup | RAM | Iran host CPU |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GRE, MTU 1472¹ | Germany | 1997 | 908 | 187 | 165 ms | kernel | 44% |
| GRE, MTU 1400 | Netherlands | 530 | 985 | 180 | 175 ms | kernel | 49% |
| rathole, plain TCP | Germany | 2181 | 2331 | 160 | 193 ms | 9 MB | 88% |
| rathole, plain TCP | Netherlands | 2311 | 2398 | 127 | 240 ms | 9 MB | 89% |
| Backhaul, TCP | Germany | 1968 | 2466 | 156 | 196 ms | 13 MB | 88% |
| Backhaul, TCP mux | Germany | 1668 | 1482 | 344 | 87 ms | 14–75 MB | 86% |
| wstunnel, reverse | Germany | 2901 | 3518 | 6 | 4.9 s | 72 MB | 77% |

Host CPU is of both cores. Throughput through userspace relays stopped at about 2.3 Gbit/s where the Iran server's two cores were busy; GRE used about half the CPU per gigabit and no process at all, but its upload stayed near 900 Mbit/s and its download from the Netherlands near 550 Mbit/s on these routes. With four streams, rathole's Noise transport carried 680–890 Mbit/s and used 2.5–5 times the CPU per megabit of plain TCP; FRP carried 280–600 Mbit/s with 36–59 MB of RAM; chisel 250–670 Mbit/s.

¹ Configured as 1476 in that run. Keyed GRE carries at most 1472 on a 1500-byte path, so 1472 is what took effect.

### GRE MTU

The outer path MTU was 1500 in all four directions. The panel's GRE is keyed: 20 bytes of outer IPv4, 4 of GRE header and 4 of key, so **1472** is the largest MTU that crosses without fragmenting (1452 for IPv6 peers, 1464 for GRE over UDP). Nine sizes were swept on Iran–Germany at night, in two passes of opposite order, and averaged (Mbit/s; jitter is ping under the 16-stream download):

| MTU | Download ×1 | Download ×16 | Upload ×1 | Upload ×16 | Jitter under load |
| --- | --- | --- | --- | --- | --- |
| 1280 | 842 | 1625 | 519 | 755 | 2.8 ms |
| 1360 | 740 | 1755 | 515 | 848 | 2.1 ms |
| 1380 | 875 | 1853 | 508 | 882 | 1.3 ms |
| 1400 | 888 | 1866 | 534 | 896 | 1.1 ms |
| 1420 | 855 | 1792 | 494 | 816 | 1.7 ms |
| 1436 | 935 | 1911 | 565 | 926 | 2.1 ms |
| 1450 | 873 | 1865 | 572 | 909 | 1.9 ms |
| 1460 | 917 | 1799 | 569 | 901 | 2.6 ms |
| 1472 | 778 | 1765 | 579 | 881 | 3.5 ms |

- **1280 is the slowest:** about 13% less download and 16% less upload than the 1400–1460 band.
- **1400–1460 is one flat band.** Sizes inside it differ by about ±5%, the run-to-run noise. 1400 had the steadiest jitter.
- **1472 gained nothing,** and it is the first to fail when any hop is smaller than 1500.
- Iran CPU (36–42%), idle ping (79 ms, 0.1–0.2 ms jitter) and loss did not depend on the MTU. Pings of 1400 and 1472 bytes without the Don't Fragment bit (the size of QUIC and other large UDP) arrived at every MTU, fragmented where needed.
- The Netherlands route agreed at night (download / upload: 1280 456 / 885, 1360 489 / 845, 1400 530 / 985). A daytime repeat was dominated by congestion (idle jitter 4–18 ms, 130–200 Mbit/s) and could not rank sizes.

The panel's MTU field follows these results: **Recommended 1430** (the default: inside the band, with room for one extra layer such as PPPoE), **Safe 1400** (unknown paths or extra encapsulation), **Maximum** (1472, 1452 or 1464; only after the Health MTU test confirms the full size) and **Compatibility 1280** (last resort).

What this means for a choice:

- Start with **GRE** where protocol 47 passes: no relay process, the lowest CPU per gigabit, UDP included.
- Where upload from Iran is limited or GRE is cut, use a **reverse tunnel**. rathole is the lightest; choose *Plain TCP* when the carried traffic is already encrypted (VLESS, Trojan, HTTPS) and *Noise* otherwise.
- Many short connections (browsers, apps) favour a multiplexed reverse transport, which answers in one round trip instead of two.
- Backhaul, one 100 MB download through the tunnel from Germany to Iran: TCP 237 Mbit/s, TCP mux 212, WSS mux 140, WebSocket 102. Use WS/WSS only where plain TCP is filtered.
- GOST, the same test: TCP 243 Mbit/s, WSS mux 318, mTLS 168, gRPC 149, TCP + UDP mode 213. QUIC did not connect and KCP reached about 0.5 Mbit/s on this path although plain UDP packets passed.
- rathole, 100 MB from the Netherlands to Iran: plain WebSocket 161 Mbit/s, plain TCP 128.
- Measure your own route: the same method differed by a factor of two between the two exits.

## Where packets are processed

The useful distinction is where packets are processed. Every engine uses Linux sockets/drivers eventually; that does not make every forwarding engine a kernel dataplane. This inventory describes the implemented adapters, not every feature of upstream software.

| Component | Packet/data path | Management work |
| --- | --- | --- |
| GRE | Linux GRE interfaces encapsulate/decapsulate packets in the kernel. | Bash creates addresses, routes and interface settings; systemd restores them at boot. |
| nftables forwarding | Netfilter DNAT/SNAT, conntrack, distribution and TCP MSS rules execute in the kernel. No per-packet Bash/Go relay. | Bash validates state and submits owned atomic nft batches. |
| iptables forwarding | Netfilter NAT/filter/conntrack execute in the kernel. The installed iptables backend can use legacy xtables or nf_tables. | Bash builds scoped restore batches; iptables commands are userspace control tools. |
| HAProxy | A resident userspace process accepts and relays TCP connections; checks, affinity, PROXY metadata and TLS/SNI routing use HAProxy. | Bash renders managed configuration and systemd units; Go orchestrates approved operations. The adapter does not enable kernel forwarding or make a general zero-copy guarantee. |
| Realm | A resident userspace process relays TCP/UDP and handles implemented network options. | Bash renders TOML and service units. |
| FRP | Resident frpc/frps processes handle reverse connections, multiplexing and TCP/WS/QUIC/KCP transports. The WSS entrance additionally uses HAProxy. | Managed configuration/services, peer credentials and paired operation orchestration. |
| rathole | Resident userspace processes handle reverse TCP/UDP listeners and the adapter's Noise or plain TCP transport. | Managed configuration/services and peer credentials. |
| Backhaul | Resident userspace processes handle reverse TCP/UDP listeners and the TCP, mux, WS/WSS or UDP transport; host tuning stays off. | Managed configuration/services, token and the entrance's self-signed WSS certificate. |
| GOST | Resident userspace processes: a relay on the entrance, reverse TCP/UDP listeners bound through it from the destination. | Managed configuration/services and token. |
| Per-port accounting | Named nftables counters count packets in input/output/forward hooks, including for userspace relay public ports. | The optional broker samples counters, keeps the bounded ledger/history and detects quota crossings. |
| GRE accounting | Kernel interface counters exposed through sysfs. | The optional broker reads deltas and maintains cycle baselines. GRE and port usage can overlap. |
| Automatic quota pause | Scoped nftables drops block both directions after a crossing is detected, including existing tracked flows. | Detection is periodic in the optional broker; it is not an in-kernel named quota or a byte-exact cutoff. See [Traffic accounting](TRAFFIC-ACCOUNTING.md). |
| Dashboard telemetry | Linux exports CPU, memory and network statistics through procfs. | Go computes deltas on demand; the visible browser polls and renders. No disk history or new collector. |
| Web panel and Agents | No VPN traffic is carried by the management channel. | HTTP/authentication, Node transport, jobs, validation, rendering, backups, encryption, audit and persistence remain in userspace. |

### Practical choices

Use nftables or iptables when plain forwarding and kernel distribution meet the requirement. Use GRE when an IP link is needed. Use HAProxy when TCP health checks, failover, affinity or TLS/SNI routing matter; use Realm for a simple resident TCP/UDP relay. Reverse engines solve reachability/transport requirements that NAT rules alone do not solve. There is no universal fastest engine across RTT, packet size, encryption and host limits.

Keeping optional collection/history off avoids their periodic work. Live dashboard readings only run on demand. Shifting validation, authentication or backup processing into the kernel would add complexity without removing the work actually needed for those tasks. No eBPF agent, flow offload or kernel module is added by this change.

### Verification scope

Local tests cover telemetry deltas/cache/reset behavior and scoped quota rules, including real established TCP blocking/resume inside a private Linux network namespace. Existing namespace checks cover forwarding, GRE and available relay engines. These do not replace checks on a disposable VPS for reboot ordering, distribution service policies, NIC offload, unusual routing or provider accounting.

### Upstream references

- [Linux procfs statistics](https://docs.kernel.org/filesystems/proc.html)
- [Netfilter nftables stateful objects](https://wiki.nftables.org/wiki-nftables/index.php/Stateful_objects)
- [Native nftables quotas](https://wiki.nftables.org/wiki-nftables/index.php/Quotas): a possible future byte-level guard, distinct from this release's sampled cycle policy.
