// The dashboard's network map as data: this server in the middle, one card per
// far server, and under it one row per kind of path (direct, a GRE tunnel, a
// reverse tunnel). Servers stand in the order of their first connection in the
// list, so the map follows the order people gave it. Framework-free; unit-tested in tests/network-map.test.mjs.
import type { Connection, Resource } from "../../lib/api.ts";
import { isReverseEngine } from "../../lib/connection-groups.ts";
import type { Tone } from "../../lib/connection-tone.ts";
import type { HealthOwner, HealthQuality } from "../operations/types.ts";
import type { Node } from "../nodes/types.ts";
import type { Rate } from "../../lib/packet-flow.ts";
import { dependents } from "../gre/model.ts";
import { tunnelTone } from "../tunnels/model.ts";

export type PathKind = "direct" | "gre" | "reverse";

export type MapPath = {
  /** Unique in the map; a tunnel's own id, or the server's for direct paths. */
  id: string;
  kind: PathKind;
  engine?: string;
  name: string;
  /** Connections that use it; a reverse tunnel carries its own service. */
  connections: number;
  /** Ids whose live rates add up to this path's. */
  rates: string[];
  tone: Tone;
  quality?: HealthQuality;
  /** The one connection or tunnel behind the row, to open it directly. */
  only?: string;
};

export type MapServer = {
  key: string;
  /** Its public address; absent for a pool or an unknown far side. */
  address?: string;
  /** The Node's name, the pool's name or the tunnel's; the address otherwise. */
  name: string;
  /** Several destinations of one connection, shown as one card. */
  pool?: number;
  /** The address is this server itself (a service or a tunnel's local end). */
  local?: boolean;
  node?: "online" | "offline";
  tone: Tone;
  paths: MapPath[];
};

export type MapInput = {
  connections: Connection[];
  resources: Resource[];
  addresses: string[];
  owners?: readonly HealthOwner[];
  nodes?: readonly Node[];
  toneOf: (connection: Connection) => Tone;
};

const rank: Record<Tone, number> = {
  problem: 0,
  warn: 1,
  pending: 2,
  ok: 3,
  off: 4,
};
const worst = (tones: Tone[]): Tone =>
  tones.reduce((a, b) => (rank[b] < rank[a] ? b : a), "off" as Tone);

const loopback = (address: string) =>
  address.startsWith("127.") || address === "::1" || address === "localhost";

/** The average quality of several paths, weighted by their checks. */
function blend(list: (HealthQuality | undefined)[]): HealthQuality | undefined {
  const known = list.filter((q): q is HealthQuality => Boolean(q?.checks));
  if (!known.length) return undefined;
  const checks = known.reduce((n, q) => n + q.checks, 0);
  const mean = (value: (q: HealthQuality) => number) =>
    Math.round(
      (known.reduce((n, q) => n + value(q) * q.checks, 0) / checks) * 10,
    ) / 10;
  return {
    ping_ms: mean((q) => q.ping_ms),
    jitter_ms: known.every((q) => q.jitter_ms != null)
      ? mean((q) => q.jitter_ms!)
      : undefined,
    loss: mean((q) => q.loss),
    checks,
  };
}

export function networkMap(input: MapInput): MapServer[] {
  const { connections, resources, toneOf } = input;
  const owners = new Map((input.owners ?? []).map((o) => [o.owner, o]));
  const own = new Set(input.addresses);
  const servers = new Map<string, MapServer>();
  const nodeAt = new Map<string, Node>();
  for (const node of input.nodes ?? [])
    if (!node.local && node.status !== "revoked")
      for (const address of [
        ...(node.inventory?.host.addresses ?? []),
        node.inventory?.host.public_ip,
      ])
        if (address) nodeAt.set(address, node);

  const server = (key: string, address: string | undefined, name: string) => {
    let found = servers.get(key);
    if (!found) {
      const node = address ? nodeAt.get(address) : undefined;
      const local = Boolean(address && (loopback(address) || own.has(address)));
      found = {
        key,
        address: local ? undefined : address,
        name: node?.name ?? name,
        ...(local && { local }),
        ...(node && { node: node.status === "online" ? "online" : "offline" }),
        tone: "off",
        paths: [],
      };
      servers.set(key, found);
    }
    return found;
  };

  // A server's place: its first connection in the list, on or off, so turning
  // one off does not move the map; a tunnel without one follows them all.
  const place = new Map<string, number>();
  const placed = new Set<string>();
  const put = (key: string, at: number) =>
    place.set(key, Math.min(at, place.get(key) ?? Infinity));

  const enabled = connections.filter((c) => c.enabled);
  const riding = new Set<string>();
  for (const [i, r] of resources.entries()) {
    if (!r.configured) continue;
    const owner = owners.get(r.id);
    const link = owner?.targets.find((x) => x.kind === "link");
    const path: MapPath = {
      id: r.id,
      kind: r.engine === "gre" ? "gre" : "reverse",
      engine: r.engine,
      name: r.name,
      connections: 0,
      rates: [r.id],
      tone: tunnelTone(r, owner),
      quality: owner?.quality,
      only: r.id,
    };
    if (r.engine === "gre") {
      const riders = dependents(r, enabled);
      for (const c of riders) riding.add(c.id);
      path.connections = riders.length;
      path.tone = worst([path.tone, ...riders.map(toneOf)]);
    } else if (!isReverseEngine(r.engine)) continue;
    // The entrance learns the far address from the live connection itself.
    const address = r.remote || link?.peer;
    const key = address ?? r.id;
    server(key, address, address ?? r.name).paths.push(path);
    put(key, connections.length + i);
    if (r.engine === "gre")
      for (const c of dependents(r, connections)) {
        placed.add(c.id);
        put(key, connections.indexOf(c));
      }
  }

  const direct = new Map<string, Connection[]>();
  for (const [i, c] of connections.entries()) {
    const hosts = [
      ...new Set(c.targets.map((x) => (loopback(x.ip) ? "127.0.0.1" : x.ip))),
    ];
    if (!placed.has(c.id))
      put(hosts.length === 1 ? hosts[0] : `pool:${c.id}`, i);
    if (!c.enabled || riding.has(c.id)) continue;
    if (hosts.length === 1) {
      direct.set(hosts[0], [...(direct.get(hosts[0]) ?? []), c]);
      continue;
    }
    // Rates are counted per connection, so a pool stays one card.
    const pool = server(`pool:${c.id}`, undefined, c.name);
    pool.pool = hosts.length;
    pool.paths.push({
      id: c.id,
      kind: "direct",
      engine: c.engine,
      name: c.name,
      connections: 1,
      rates: [c.id],
      tone: toneOf(c),
      quality: owners.get(c.id)?.quality,
      only: c.id,
    });
  }
  for (const [address, list] of direct)
    server(address, address, address).paths.unshift({
      id: `direct:${address}`,
      kind: "direct",
      engine: list.length === 1 ? list[0].engine : undefined,
      name: list.length === 1 ? list[0].name : "",
      connections: list.length,
      rates: list.map((c) => c.id),
      tone: worst(list.map(toneOf)),
      quality: blend(list.map((c) => owners.get(c.id)?.quality)),
      ...(list.length === 1 && { only: list[0].id }),
    });

  const out = [...servers.values()];
  for (const s of out) s.tone = worst(s.paths.map((p) => p.tone));
  return out.sort(
    (a, b) =>
      Number(Boolean(a.local)) - Number(Boolean(b.local)) ||
      place.get(a.key)! - place.get(b.key)!,
  );
}

/** Servers in view: every one with a problem, then the others in order. */
export function mapShown(servers: MapServer[], limit: number): MapServer[] {
  if (servers.length <= limit) return servers;
  const urgent = servers.filter((s) => rank[s.tone] < rank.pending);
  const rest = servers.filter((s) => rank[s.tone] >= rank.pending);
  const keep = new Set([...urgent, ...rest].slice(0, limit));
  return servers.filter((s) => keep.has(s));
}

/** The combined rate of a path, or undefined while none of it is counted. */
export function pathRate(
  path: Pick<MapPath, "rates">,
  rates: Record<string, Rate | undefined>,
): Rate | undefined {
  const known = path.rates.map((id) => rates[id]).filter((r) => r != null);
  if (!known.length) return undefined;
  return known.reduce((a, b) => ({
    received: a.received + b.received,
    sent: a.sent + b.sent,
  }));
}

/* The drawing's geometry, in rem, shared with styles/network-map.css. */
export const MAP_HEAD = 3;
export const MAP_ROW = 2.75;
export const MAP_PAD = 0.5;
export const MAP_GAP = 0.75;

export type MapWire = { path: MapPath; server: string; y: number };

/** Where each path row sits, top to bottom, and the drawing's full height. */
export function mapWires(servers: MapServer[]): {
  height: number;
  wires: MapWire[];
} {
  let y = 0;
  const wires: MapWire[] = [];
  servers.forEach((s, i) => {
    if (i) y += MAP_GAP;
    y += MAP_HEAD;
    for (const path of s.paths) {
      wires.push({ path, server: s.key, y: y + MAP_ROW / 2 });
      y += MAP_ROW;
    }
    y += MAP_PAD;
  });
  return { height: y, wires };
}
