// Servers around an entrance: the Nodes it can reach as exits and the tunnels
// between them. The entrance is this panel's server unless another one is
// chosen. Framework-free so tests can run it.
import type { Connection, Resource } from "../../lib/api";
import { parseSpans, type Span } from "../../lib/ports.ts";
import { pairAddress } from "./pair-address.ts";
import type { Node } from "./types";

/** First Agent release that changes an MTU on both ends (control.MTUVersion). */
export const MTU_VERSION = "1.8.0";
/** One hub request connects at most this many exits (nodes.MaxBatchExits). */
export const BATCH_EXITS_MAX = 16;
/** A shared invitation enrolls at most this many servers. */
export const INVITATION_USES_MAX = 16;

export type ExitState = "connected" | "one-side" | "none";

export type HubExit = {
  node: Node;
  /** The address the exit's tunnel end uses (its public IP by default). */
  address: string;
  /** This server's end of a tunnel to the exit. */
  local?: Resource;
  /** The exit's end of that tunnel, when its inventory lists it. */
  far?: Resource;
  state: ExitState;
  /** Both ends report an MTU and they differ. */
  mismatch: boolean;
  /** The exit runs paired operations (installed with --operations). */
  operable: boolean;
  /** The exit's Agent can change an MTU on both ends. */
  mtuReady: boolean;
  /** Reverse tunnels from the entrance to the exit (destination). */
  reverse: { engine: string; name: string; port?: number }[];
};

/** A GRE tunnel or a reverse tunnel joins this exit to the hub. */
export const linked = (e: HubExit) =>
  e.state === "connected" || e.reverse.length > 0;

const grePrefix = "gre-tun-";
const gres = (node?: Node) =>
  (node?.inventory?.resources ?? []).filter((r) => r.engine === "gre");
const addressesOf = (node?: Node) => {
  const host = node?.inventory?.host;
  return new Set([
    ...(host?.addresses ?? []),
    ...(host?.public_ip ? [host.public_ip] : []),
  ]);
};

/** The numeric ID of a GRE resource. */
export const tunnelId = (r: Pick<Resource, "id">) =>
  Number(r.id.slice(grePrefix.length));

/** Compares x.y.z release numbers, ignoring a -suffix. */
export function atLeast(version: string | undefined, minimum: string): boolean {
  const parse = (v: string) =>
    v
      .replace(/[-+].*$/, "")
      .split(".")
      .map(Number);
  const a = parse(version ?? ""),
    b = parse(minimum);
  if (a.length !== 3 || a.some(Number.isNaN)) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
}

/** A server that can make its end of a tunnel from here. */
export const operable = (node: Node) =>
  node.status === "online" && node.capabilities.includes("connections.pair.v1");

/** Roles only an entrance's tunnel ends have, and roles only an exit's have. */
const entranceRoles = ["iran", "entrance"];
const exitRoles = ["kharej", "destination"];

/**
 * The server users connect to: the one whose tunnels already play that part,
 * so a panel abroad proposes the joined server in Iran. Without any tunnel it
 * is this panel's server.
 */
export function guessEntrance(nodes: Node[]): Node | undefined {
  const local = nodes.find((n) => n.local);
  let best = local;
  let most = 0;
  for (const node of nodes) {
    if (!operable(node)) continue;
    const roles = (node.inventory?.resources ?? []).map((r) => r.role);
    const votes =
      roles.filter((r) => entranceRoles.includes(r)).length -
      roles.filter((r) => exitRoles.includes(r)).length;
    if (votes > most || (votes === most && votes > 0 && node.local)) {
      best = node;
      most = votes;
    }
  }
  return best;
}

/** Every other, not revoked server as an exit of the entrance. */
export function hubExits(
  nodes: Node[],
  entrance = nodes.find((n) => n.local),
): HubExit[] {
  const local = entrance;
  const localAddresses = addressesOf(local);
  return nodes
    .filter((n) => n.id !== entrance?.id && n.status !== "revoked")
    .map((node) => {
      const theirs = addressesOf(node);
      const tunnel = gres(local).find((r) => r.remote && theirs.has(r.remote));
      const far = gres(node).find(
        (r) =>
          r.remote &&
          localAddresses.has(r.remote) &&
          (!tunnel || r.id === tunnel.id),
      );
      const state: ExitState =
        tunnel && far ? "connected" : tunnel || far ? "one-side" : "none";
      return {
        node,
        address:
          tunnel?.remote || far?.bind || pairAddress(node.inventory?.host),
        local: tunnel,
        far,
        state,
        mismatch: !!(tunnel?.mtu && far?.mtu && tunnel.mtu !== far.mtu),
        operable: operable(node),
        mtuReady: node.local || atLeast(node.version, MTU_VERSION),
        // Both ends of a hub-made reverse tunnel carry the same name.
        reverse: (local?.inventory?.resources ?? [])
          .filter(
            (r) =>
              r.engine !== "gre" &&
              r.role === "entrance" &&
              (node.inventory?.resources ?? []).some(
                (f) =>
                  f.engine === r.engine &&
                  f.role === "destination" &&
                  f.name === r.name,
              ),
          )
          .map((r) => ({ engine: r.engine, name: r.name, port: r.port })),
      };
    });
}

/** COUNT tunnel IDs free on every one of these servers. */
export function freeHubIds(
  servers: (Node | undefined)[],
  count: number,
): number[] {
  const used = new Set<number>();
  for (const node of servers) for (const r of gres(node)) used.add(tunnelId(r));
  const out: number[] = [];
  for (let id = 1; id <= 250 && out.length < count; id++)
    if (!used.has(id)) out.push(id);
  return out;
}

/** The far end's inner address of this server's tunnel (the forward target). */
export function exitTarget(exit: HubExit): string | undefined {
  return exit.local?.peer || undefined;
}

export type ForwardChoice = {
  name: string;
  protocol: "tcp" | "udp" | "both";
  ports: string;
  /** source keeps a client on one exit; roundrobin spreads connections. */
  strategy: "source" | "roundrobin";
};

/**
 * A kernel forward from this server's ports to the same ports on every chosen
 * exit, over the tunnels. Health failover takes a dead exit out of the set.
 */
export function hubForward(
  choice: ForwardChoice,
  exits: HubExit[],
): Connection {
  const targets = exits.flatMap((exit) => {
    const ip = exitTarget(exit);
    return ip
      ? [{ ip, port: Number(choice.ports.split(/[-,\s]/)[0]) || 1, weight: 1 }]
      : [];
  });
  return {
    id: "",
    name: choice.name.trim(),
    engine: "nftables",
    protocol: choice.protocol,
    bind: "0.0.0.0",
    ports: choice.ports.trim(),
    strategy: targets.length > 1 ? choice.strategy : "single",
    enabled: true,
    snat: "masquerade",
    interface: "any",
    targets,
    options: {},
    revision: "",
    port_mode: "same",
  };
}

/**
 * Entrance ports for reverse tunnels to several exits: consecutive control
 * and public ports from the first of each, one pair per exit. Undefined when
 * a port is out of range or the two runs overlap.
 */
export function hubExitPorts(
  control: number,
  pub: number,
  count: number,
): { control: number; public: number }[] | undefined {
  const valid = (p: number) =>
    Number.isInteger(p) && p >= 1 && p + count - 1 <= 65535;
  if (!valid(control) || !valid(pub) || count < 1) return undefined;
  if (control < pub + count && pub < control + count) return undefined;
  return Array.from({ length: count }, (_, i) => ({
    control: control + i,
    public: pub + i,
  }));
}

/** The ports a server already listens on, as far as its inventory says. */
export function listeningPorts(node?: Node): Span[] {
  const kernel = ["nftables", "iptables"];
  return [
    ...(node?.inventory?.resources ?? [])
      .filter((r) => r.role !== "destination")
      .flatMap((r) => [r.port, r.control])
      .filter((p): p is number => !!p)
      .map((p) => ({ first: p, last: p })),
    ...(node?.inventory?.connections ?? []).flatMap((c) =>
      c.enabled ? parseSpans(c.ports, kernel.includes(c.engine)).spans : [],
    ),
  ];
}

/** Whether any of COUNT ports from FIRST is taken. */
export const portsTaken = (used: Span[], first: number, count: number) =>
  used.some((s) => s.first < first + count && first <= s.last);

/** The first start in CANDIDATES with COUNT free ports after it. */
export function freePorts(
  used: Span[],
  candidates: number[],
  count: number,
): number {
  return (
    candidates.find((first) => !portsTaken(used, first, count)) ?? candidates[0]
  );
}
