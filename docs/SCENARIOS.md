# Scenarios: which setup fits

**English** · [فارسی](fa/SCENARIOS.md)

Pick the row closest to your situation, then follow its section. Each section names the panel pages and links to the full guide. "Entrance" is the server users connect to, often in Iran; "exit" or "foreign server" is where traffic leaves or the service runs.

| Situation | Setup | Section |
| --- | --- | --- |
| Users reach a server in Iran; the service runs on one server abroad | GRE tunnel + kernel forward | [One entrance, one foreign server](#one-entrance-one-foreign-server) |
| Many users on one entrance (a VPN panel, thousands of connections) | The above with port ranges, the *Relay abroad* profile and per-port accounting | [Many users on one entrance](#many-users-on-one-entrance) |
| GRE (protocol 47) is blocked or slow between the servers | GRE over UDP, or a reverse tunnel | [When GRE is blocked](#when-gre-is-blocked) |
| Relays from Iran connect, but upload hangs after a few dozen KB | GRE, or a reverse tunnel that the foreign server opens | [Upload from Iran is cut on direct tunnels](#upload-from-iran-is-cut-on-direct-tunnels) |
| You do not know which tunnel suits these servers | Test them in the Lab and build the winner | [User guide: Lab](USER-GUIDE.md#find-the-best-tunnel-lab) |
| One entrance, several foreign servers | Tunnels between Nodes | [One entrance, several exits](#one-entrance-several-exits) |
| The service must see the real client IP | Kernel forward with *Preserve client IP* + the tunnel's return route | [Keep the client IP](#keep-the-client-ip) |
| The entrance cannot open connections to the destination, or the destination has no public IP | Reverse tunnel (Backhaul, GOST, rathole or FRP) | [Reverse tunnel](#reverse-tunnel) |
| The destination is a domain or changes its IP | Domain destination | [Domain destinations](#domain-destinations) |
| A server's IP changed | IP addresses → move everything | [After an IP change](#after-an-ip-change) |

## One entrance, one foreign server

1. Install the panel on both servers ([Install](INSTALL.md)). Allow IP protocol 47 between them, including the providers' firewalls.
2. On the entrance open **Connections → Two servers**. Enter the foreign server's IP and the public ports (`443`, `443,8443` or `2000-2100`). **Create** makes the GRE tunnel (this server is Iran / Side B) and a kernel forward to the far end `10.0.ID.1`.
3. On the foreign server open **GRE tunnels → Add tunnel** with role **Kharej / Side A**, the same ID and MTU, the entrance as the other server. The review step of the wizard lists these values with copy buttons.
4. **Health** shows when the tunnel is up. Run **Health → MTU test** once; if it offers a smaller MTU, set it on both ends.
5. **Optimization:** on the entrance choose the goal **Relay abroad**, on the foreign server **General** or **Many users**, review and apply. **Optimization → DNS → Test and suggest** picks resolvers for each server's role.

If both servers are Nodes, **Nodes → Tunnels between servers** creates and edits both ends from one form ([Tunnels between servers](PAIRED-CONNECTIONS.md)).

## Many users on one entrance

- Use **nftables** (or iptables) forwards: the kernel carries the packets, with no relay process per connection. A range such as `2000-2999` stays one rule.
- **Optimization:** the *Relay abroad* goal combines larger connection tables and queues with low-latency settings. **Maintenance** shows conntrack pressure.
- **Traffic usage:** turn on collection to see each port's usage, give it a customer label and a quota, and optionally **Pause traffic at quota** ([Traffic accounting](TRAFFIC-ACCOUNTING.md)). Give each customer their own port when usage must be told apart.
- **Firewall → Abuse protection** limits new connections per source if needed ([Firewall](FIREWALL.md)).

## When GRE is blocked

1. **GRE over UDP:** **GRE tunnels → Edit tunnel → Options → GRE over UDP**. Turn it on at both ends with the same port (suggested 5500 + ID) and allow that UDP port in both firewalls. IPv4 only, MTU 1464 or less.
2. If UDP is filtered too, use a **reverse tunnel** over TCP: rathole, or FRP over TCP, or over WSS when only TLS on 443 passes ([Reverse tunnel](#reverse-tunnel)). On the Iran routes measured for these guides UDP lost most packets, so expect to need this step there.

Plain GRE stays the default; turning the option off returns to it.

## Upload from Iran is cut on direct tunnels

The relay or VPN connects and download works, but uploads, calls and large requests hang after a few dozen kilobytes; on some routes download stops too. On the routes measured for these guides every TCP connection that the Iran server opened to a foreign server was cut this way, whatever it carried and on port 443 too. Connections opened by the foreign server were not, and GRE was not ([measurements](PERFORMANCE.md#measured-on-iran-to-europe-paths)).

1. **GRE first:** a GRE tunnel with a kernel forward is not affected and uses the least CPU ([One entrance, one foreign server](#one-entrance-one-foreign-server)).
2. If GRE is cut or too slow on your route, create a **reverse tunnel** so the foreign server connects to Iran: the Iran server is the *entrance*, the foreign server the *destination* ([Reverse tunnel](#reverse-tunnel)). With rathole choose *Plain TCP* when the users' traffic is already encrypted (VLESS, Trojan, HTTPS): it needs no key and uses much less CPU than *Noise*.
3. Avoid UDP transports on such routes (GRE over UDP, FRP QUIC or KCP); they lost most packets in the same tests.

## One entrance, several exits

Manage everything from the entrance; the exits need only the Agent.

1. **Nodes → Help:** turn on the Controller on the entrance once.
2. **Nodes → Add server:** set the number of servers and paste the one-line command on each foreign server as root.
3. **Tunnels between servers → New tunnel:** choose the exits; one GRE or reverse tunnel is made to each, on both servers.
4. **Tools → Forward through exits** forwards ports to the chosen exits: *Keep each client on one exit* or *Spread connections evenly*. In **Health → Monitoring settings**, turn on **Failover for kernel forwards** so an exit that stops answering is skipped.

See [User guide → Servers and the tunnels between them](USER-GUIDE.md#servers-and-the-tunnels-between-them).

## Keep the client IP

A kernel forward normally replaces the client address with the entrance's. To keep it:

1. In the forward, **Advanced → Source address → Preserve client IP**.
2. On the destination server, **Edit tunnel → Options → Return route for the client IP** for the same tunnel, so replies go back through it.

Services on the host or in Docker host networking see the real IP; Docker containers with published ports (bridge networking) do not. HAProxy and Realm open a new connection, so they cannot keep the address; HAProxy can send it as PROXY metadata to an application that reads it.

## Reverse tunnel

Use it when the entrance cannot reach the destination, or the destination sits behind NAT: the destination connects out to the entrance.

- Open **Reverse tunnels** on both servers with matching service name, ports and token. FRP offers TCP, WebSocket, WSS and QUIC; rathole uses an authenticated Noise transport over TCP, or plain TCP for traffic that is already encrypted.
- With Nodes, **Nodes → Tunnels between servers** makes and edits both ends from one form, with any of the four engines.

See [User guide → Reverse tunnels](USER-GUIDE.md#reverse-tunnels).

## Domain destinations

Type a domain as a destination, for example `backend.example.com:443`. The panel checks it as you leave the field; rules use its addresses and are updated when they change. By default it is looked up again when its DNS answer expires (1–15 minutes); a fixed interval is in the same form. *All as destinations* balances across every address ([Port ranges, domains and DNS](PORTS-AND-DNS.md#domain-destinations)).

## After an IP change

Open **IP addresses** and move everything from the old address to the new one; with Nodes the other end of each GRE tunnel moves too, and you confirm when the tunnel works ([IP addresses](IP-ADDRESSES.md)).

## After any setup

- **Settings → Security & access:** set up HTTPS for the panel ([HTTPS](HTTPS.md)).
- **Health:** turn on monitoring; **Settings → Notifications** sends outages to Telegram or a webhook ([Monitoring](MONITORING.md)).
- **Backup & restore:** keep an encrypted backup off the server ([Backup and restore](BACKUP-RESTORE.md)).
- Something does not work: [Troubleshooting](TROUBLESHOOTING.md) and **Health → Diagnose**.
