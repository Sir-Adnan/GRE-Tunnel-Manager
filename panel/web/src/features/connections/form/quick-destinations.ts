// Destinations this server already knows, offered above the address field:
// the far ends of its GRE tunnels, the joined servers and what other
// connections use. Framework-free; tests/quick-destinations.test.mjs.
import type { Inventory, Target } from "../../../lib/api";
import { pairAddress, type PairHost } from "../../nodes/pair-address.ts";

export type Destination = {
  ip: string;
  kind: "gre" | "server" | "recent";
  /** The tunnel or server name; a plain earlier destination has none. */
  name?: string;
  /** The port other connections use there most. */
  port?: number;
  /** Connections that use it now. */
  uses: number;
  /** GRE: the tunnel does not run. */
  down?: boolean;
};

type KnownServer = {
  name: string;
  local: boolean;
  inventory?: { host: PairHost };
};

const commonest = (ports: Map<number, number>) =>
  [...ports].sort((a, b) => b[1] - a[1])[0]?.[0];

export function quickDestinations(
  inventory: Pick<Inventory, "connections" | "resources">,
  servers: KnownServer[] = [],
): Destination[] {
  const used = new Map<string, { uses: number; ports: Map<number, number> }>();
  for (const connection of inventory.connections)
    for (const { ip, port, port_last } of connection.targets) {
      const entry = used.get(ip) ?? { uses: 0, ports: new Map() };
      entry.uses += 1;
      if (!port_last) entry.ports.set(port, (entry.ports.get(port) ?? 0) + 1);
      used.set(ip, entry);
    }
  const out = new Map<string, Destination>();
  const add = (one: Omit<Destination, "uses" | "port">) => {
    if (!one.ip || out.has(one.ip)) return;
    const entry = used.get(one.ip);
    out.set(one.ip, {
      ...one,
      uses: entry?.uses ?? 0,
      port: entry && commonest(entry.ports),
    });
  };
  for (const r of inventory.resources)
    if (r.engine === "gre" && r.peer)
      add({
        kind: "gre",
        ip: r.peer,
        name: r.name || r.id,
        down: r.status !== "active",
      });
  for (const server of servers)
    if (!server.local)
      add({
        kind: "server",
        ip: pairAddress(server.inventory?.host),
        name: server.name,
      });
  for (const [ip] of [...used].sort((a, b) => b[1].uses - a[1].uses))
    add({ kind: "recent", ip });
  return [...out.values()];
}

/**
 * A tap on a known destination: it fills the first empty row or adds one, and
 * a second tap takes it out again. The last row is emptied, never removed.
 */
export function toggleDestination(
  targets: Target[],
  pick: Pick<Destination, "ip" | "port">,
  fallbackPort: number,
): Target[] {
  if (targets.some((t) => t.ip === pick.ip)) {
    const rest = targets.filter((t) => t.ip !== pick.ip);
    return rest.length ? rest : [{ ...targets[0], ip: "" }];
  }
  const empty = targets.findIndex((t) => !t.ip);
  const port = pick.port ?? fallbackPort;
  if (empty < 0) return [...targets, { ip: pick.ip, port, weight: 1 }];
  return targets.map((t, i) =>
    i === empty ? { ip: pick.ip, port, weight: t.weight } : t,
  );
}
