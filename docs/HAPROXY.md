# HAProxy

HAProxy Community is an optional local TCP relay. It forwards TCP bytes unchanged by default, which is what Reality, TLS and VPN services need. It does not forward UDP and is not a tunnel: use kernel forwarding, Realm, FRP, rathole, Backhaul or GOST for those.

## What it supports

| Capability | Behavior |
| --- | --- |
| Destinations | 1–32 IPv4/IPv6 addresses or [domain names](PORTS-AND-DNS.md#domain-destinations), each with its own port and a weight of 1–256 |
| Balancing | Single, weighted round robin, least connections, consistent source hash, primary with ordered backups |
| Source hash identity | On HAProxy 3.x choose the original server ID (default), `hash-key addr` for unique IPs, or `hash-key addr-port` for distinct endpoints. Applied to the primary source-hash backend only. Native validation is mandatory. A change can redistribute new connections. |
| Health checks | Off, TCP connect, or plain HTTP readiness on a separate port; failover requires checks |
| Timeouts | Connect, client/server inactivity and queue, each on its own |
| Limits | `maxconn` for the listener and, optionally, per destination; the unit's file-descriptor budget follows it |
| Recovery | Optional slow start, connect retries and redispatch; an established session is never replayed |
| Client address | Optional outbound PROXY v1/v2, off by default; no public listener accepts PROXY headers |
| Logs | Connections, errors only or off, written to the journal |
| Status | A read-only Unix socket only root can reach: destination state, sessions, queue and check result |
| Changes | `haproxy -c` before apply, restore point and rollback, and a master-worker reload where the unit allows it |

A TCP check proves only that a port answers. The HTTP check sends a GET to a separate plain HTTP port and needs the exact status you chose; traffic itself stays TCP passthrough, and neither check tests a VPN handshake. Failover chooses destinations for new connections and failed connect attempts. It cannot move an established TCP session.

Source balancing hashes the address HAProxy sees. Clients behind one NAT therefore go to the same destination. No client-supplied address header is trusted.

## Setting it up

In the panel choose **Connections → New connection → HAProxy**, then ports and destinations. Everything else has a default. **Advanced settings** holds the options below, and each connection can also pick one of three [setup presets](CONNECTION-PROFILES.md#haproxy): *Balanced*, *Long-lived* and *IP affinity*. Several ports create one connection and one service each, in a single change.

By default a connection listens on every IPv4 address; **Listen IP** limits it to one. For an application check choose **Health probe → HTTP readiness**, then the port, path, host and expected status. The manager opens no listener or firewall rule for that port; the application must provide it.

| Key | Default when absent | Allowed values |
| --- | --- | --- |
| `connect` | 5 | 1–300 seconds |
| `idle` | 3600 | 10–604800 seconds of inactivity, not a total lifetime |
| `queue` | 30 | 1–3600 seconds |
| `fin` / `tunnel` | 0 / 0 | 0–300 / 0–604800 seconds; 0 keeps HAProxy's own behavior |
| `retries` | 3 | 0–5 connect retries |
| `maxconn` | 16384 | 0–1000000; 0 omits the limit. A limit is not a capacity guarantee |
| `server_maxconn` | 0 | 0–1000000; 0 omits the per-destination limit |
| `check_mode` | tcp | off / tcp / http; http needs its own `check_port` |
| `check_interval` / `check_timeout` | 3 / 5 | 1–300 seconds |
| `check_fall` / `check_rise` | 3 / 2 | 1–20 |
| `check_port` | 0 | 0 uses the destination port; otherwise 1–65535 |
| `check_path` | /health | Starts with `/`, up to 127 ASCII letters, digits or `/_.~-` |
| `check_host` | localhost | 1–253 ASCII letters, digits, dots or dashes |
| `check_status` | 200 | Exact status 200–599 |
| `slowstart` | 0 | 0–3600 seconds; 0 turns it off |
| `proxy` | off | off / v1 / v2; the destination must expect the same version |
| `log` | connections | connections / errors / off |
| `stick` | off | off / source ([Remember client IP](#remember-client-ip)) |
| `stick_size` / `stick_expire` | 16384 / 1800 | 1024–1000000 addresses / 30–86400 idle seconds |

New connections set `maxconn=0`, `server_maxconn=0`, `check_mode=off` and `log=off` explicitly: HAProxy sizes itself within a file-descriptor budget of 1048576. Saved connections keep their values, and a key they never had keeps the default above.

### Remember client IP

`stick=source` keeps an in-memory table that sends a returning client to the same destination. It is bounded by `stick_size`, uses memory for its size, and empties on a reload or restart. If the destination fails, the client moves to a healthy one. Clients behind one NAT share an entry. For a lighter choice without a table, use the **source** balancing strategy.

## Routing: SNI, HTTP and HTTPS termination

Routing is off by default and takes up to 16 ordered rules per connection.

| Mode | Routing | Encryption |
| --- | --- | --- |
| TCP passthrough | The connection's destinations | Unchanged |
| SNI passthrough | Exact ClientHello SNI to one destination | End-to-end TLS stays intact |
| HTTP | Exact Host and an optional path prefix to one destination | Plain HTTP |
| HTTPS termination | The same HTTP rules after TLS ends here | Destinations receive plain HTTP |

The first matching rule wins, so put specific paths before general ones. Traffic that matches no rule uses the normal destinations and balancing. A rule points at a destination by its position in the list, must be an address rather than a domain name, and does not inherit backups.

Hosts are matched exactly, without case; paths are case-sensitive prefixes. There are no regular expressions, rewrites, header changes or raw directives. SNI mode waits up to five seconds for a ClientHello; a missing or hidden SNI (ECH) goes to the normal destinations. A Reality service may not tolerate SNI inspection.

### Certificates for HTTPS termination

HTTPS termination uses the ID of a certificate you place on the server; the panel neither uploads nor reads keys. For the ID `example`:

```sh
sudo install -d -o root -g root -m 700 /etc/gre-manager/certificates
sudo install -o root -g root -m 600 /secure/source/fullchain-and-key.pem /etc/gre-manager/certificates/example.pem
```

The file holds the chain and its private key. IDs are 1–40 letters, digits, dashes or underscores. Links, wrong owners and wrong permissions are refused, and HAProxy checks the file itself. TLS 1.2 or newer and HTTP/1.1 are offered; HTTP/2, HTTP/3, TLS to the destination, issuance and renewal are not. After replacing a certificate, apply the connection again to load it.

Never end TLS here for a protocol that needs the original handshake, such as Reality. The panel's own certificate is separate. Deleting a connection or removing the panel keeps these files.

## Service and status

```bash
sudo bash gre.sh --haproxy-status F000001
sudo journalctl -u gtm-F000001.service -n 100 --no-pager
```

The socket is `/run/gre-manager/haproxy/F000001.sock` (directory mode 700, socket mode 600, `level user`). There is no admin socket and no TCP stats listener. Counters belong to one worker and can reset on a reload.

The unit runs HAProxy in master-worker mode. A change of configuration alone reloads with SIGUSR2 and waits for a new worker; the previous one lets its sessions finish. A changed unit, engine version or file-descriptor limit needs a restart. Stopping waits up to 30 seconds. Repeated reloads while very long sessions remain keep several old workers in memory, so avoid needless changes under load. A failed change brings back the previous configuration; disconnected sessions cannot be recreated. See [Operations](OPERATIONS.md#what-a-managed-forwarding-change-does).

## Saved records and downgrades

Options are stored as `key=value` pairs in field 13 of the record (version 2); routing adds field 14 (version 4):

```text
1|MODE|CERTIFICATE_OR_DASH|HOST~PREFIX_OR_DASH~TARGET_POSITION,...
```

A dash means no certificate, no prefix or no rules. Unknown or repeated keys, values out of range, control characters and raw configuration are refused in both Go and Bash, and nothing in a record is evaluated. Older releases can refuse a record with newer keys or routing. Before a downgrade, restore a point saved by that release.

## Not supported

HTTPS health checks, TLS to the destination, per-source rate limits, caching, compression, raw ACLs and an unrestricted HTTP reverse proxy are outside this adapter.

## References

[Configuration manual](https://docs.haproxy.org/3.0/configuration.html) · [Master-worker lifecycle](https://docs.haproxy.org/3.0/management.html) · [Health checks](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/reliability/health-checks/) · [PROXY protocol](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/proxying-essentials/client-ip-preservation/enable-proxy-protocol/)
