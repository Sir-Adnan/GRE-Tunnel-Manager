// Connections by the server they leave for: the far end of their GRE tunnel,
// the one address of their destinations, this server itself, or a pool of
// several. Framework-free; unit-tested in tests/exit-groups.test.mjs.
import type { Connection, Resource } from "./api";
import type { Node } from "../features/nodes/types";
import { dependents } from "../features/gre/model.ts";

export type ExitKind = "server" | "local" | "pool";

export type ExitGroup = {
  key: string;
  kind: ExitKind;
  /** The far server's address; absent for this server and pools. */
  address?: string;
  /** A Node's name when the address belongs to one. */
  name?: string;
  /** GRE tunnels that carry some of them. */
  tunnels: string[];
  items: Connection[];
};

const loopback = (host: string) =>
  host.startsWith("127.") || host === "::1" || host === "localhost";

const order: Record<ExitKind, number> = { server: 0, pool: 1, local: 2 };

export function exitGroups(
  connections: readonly Connection[],
  resources: readonly Resource[],
  /** This server's own addresses. */
  own: readonly string[],
  nodes: readonly Node[] = [],
): ExitGroup[] {
  const mine = new Set(own);
  const names = new Map<string, string>();
  for (const node of nodes)
    if (!node.local && node.status !== "revoked")
      for (const address of [
        ...(node.inventory?.host.addresses ?? []),
        node.inventory?.host.public_ip,
      ])
        if (address) names.set(address, node.name);

  // Which far servers each connection reaches, through a tunnel or directly.
  const exits = new Map<string, { hosts: Set<string>; tunnels: string[] }>();
  for (const c of connections)
    exits.set(c.id, { hosts: new Set(), tunnels: [] });
  for (const tunnel of resources) {
    if (tunnel.engine !== "gre" || !tunnel.remote) continue;
    for (const c of dependents(tunnel, [...connections])) {
      exits.get(c.id)!.hosts.add(tunnel.remote);
      exits.get(c.id)!.tunnels.push(tunnel.name || tunnel.id);
    }
  }
  const groups = new Map<string, ExitGroup>();
  for (const c of connections) {
    const exit = exits.get(c.id)!;
    if (!exit.hosts.size)
      for (const target of c.targets)
        exit.hosts.add(
          loopback(target.ip) || mine.has(target.ip) ? "local" : target.ip,
        );
    const [first] = exit.hosts;
    const kind: ExitKind =
      exit.hosts.size > 1 ? "pool" : first === "local" ? "local" : "server";
    const key = kind === "server" ? first : kind;
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        kind,
        ...(kind === "server" && { address: first, name: names.get(first) }),
        tunnels: [],
        items: [],
      };
      groups.set(key, group);
    }
    group.items.push(c);
    for (const tunnel of exit.tunnels)
      if (!group.tunnels.includes(tunnel)) group.tunnels.push(tunnel);
  }
  return [...groups.values()].sort(
    (a, b) =>
      order[a.kind] - order[b.kind] ||
      (a.name ?? a.key).localeCompare(b.name ?? b.key, "en", {
        numeric: true,
      }),
  );
}

/** The part of one page that each group covers, so a long list still pages by rows. */
export function pageOfGroups(
  groups: readonly ExitGroup[],
  from: number,
  size: number,
): { group: ExitGroup; items: Connection[] }[] {
  const out = [];
  let at = 0;
  for (const group of groups) {
    const items = group.items.slice(
      Math.max(0, from - at),
      Math.max(0, from + size - at),
    );
    if (items.length) out.push({ group, items });
    at += group.items.length;
  }
  return out;
}
