// One setup for every tunnel between servers: an entrance, one or more exits
// and a method. This file decides what can be made and writes the request the
// hub takes; it has no React and no path aliases, so node tests import it.
import { normalTransport } from "../../reverse/engines.ts";
import {
  BATCH_EXITS_MAX,
  freeHubIds,
  freePorts,
  hubExitPorts,
  listeningPorts,
  portsTaken,
  type HubExit,
} from "../hub-model.ts";
import { missingOn, outdatedFor, type PairKind } from "../pair-model.ts";
import type { Node } from "../types";

/** Ports a new reverse tunnel tries first on the entrance. */
const PUBLIC_PORTS = [443, 8443, 2053, 2083, 2087, 2096, 10443];
const CONTROL_PORTS = [7000, 7100, 7200, 7443, 9443, 17000];

export type ConnectPlan = {
  kind: PairKind;
  transport: string;
  protocol: string;
  /** The entrance's address: GRE's own end, and what exits dial. */
  address: string;
  mtu: number;
  control: number;
  public: number;
  localIP: string;
  localPort: number;
  name: string;
};

export type ConnectLine = {
  exit: HubExit;
  /** GRE tunnel ID, or the ports this exit gets on the entrance. */
  greID?: number;
  control?: number;
  public?: number;
};

/** Free ports for COUNT exits, never the same run twice. */
export function defaultPorts(entrance: Node | undefined, count: number) {
  const used = listeningPorts(entrance);
  const size = Math.max(count, 1);
  const open = freePorts(used, PUBLIC_PORTS, size);
  const control = freePorts(
    [...used, { first: open, last: open + size - 1 }],
    CONTROL_PORTS,
    size,
  );
  return { public: open, control };
}

/** What each exit gets; undefined when IDs or ports do not fit. */
export function connectLines(
  plan: Pick<ConnectPlan, "kind" | "control" | "public">,
  entrance: Node | undefined,
  exits: HubExit[],
): ConnectLine[] | undefined {
  if (plan.kind === "gre") {
    const ids = freeHubIds(
      [entrance, ...exits.map((e) => e.node)],
      exits.length,
    );
    return ids.length < exits.length
      ? undefined
      : exits.map((exit, i) => ({ exit, greID: ids[i] }));
  }
  const ports = hubExitPorts(plan.control, plan.public, exits.length);
  return ports && exits.map((exit, i) => ({ exit, ...ports[i] }));
}

export type ConnectProblem =
  | { code: "entrance" | "exits" | "many" | "address" | "ids" | "ports" }
  | { code: "outdated"; servers: Node[] }
  | { code: "mtu"; max: number };

/** The largest MTU every chosen address accepts for GRE. */
export const connectMtuLimit = (address: string, exits: HubExit[]) =>
  address.includes(":") || exits.some((e) => e.address.includes(":"))
    ? 1452
    : 1472;

/** The first thing that stops this setup, or undefined when it can start. */
export function connectProblem(
  plan: ConnectPlan,
  entrance: Node | undefined,
  exits: HubExit[],
): ConnectProblem | undefined {
  if (!entrance) return { code: "entrance" };
  if (!exits.length) return { code: "exits" };
  if (exits.length > BATCH_EXITS_MAX) return { code: "many" };
  if (!plan.address.trim()) return { code: "address" };
  const outdated = outdatedFor(plan.kind, [
    entrance,
    ...exits.map((e) => e.node),
  ]);
  if (outdated.length) return { code: "outdated", servers: outdated };
  if (!connectLines(plan, entrance, exits))
    return { code: plan.kind === "gre" ? "ids" : "ports" };
  if (plan.kind === "gre") {
    const max = connectMtuLimit(plan.address, exits);
    if (!(plan.mtu >= 1280 && plan.mtu <= max)) return { code: "mtu", max };
  }
  return undefined;
}

/** A chosen port that something on the entrance already listens on. */
export function takenPort(
  plan: ConnectPlan,
  entrance: Node | undefined,
  count: number,
): number | undefined {
  if (plan.kind === "gre") return undefined;
  const used = listeningPorts(entrance);
  return [plan.public, plan.control].find((p) =>
    portsTaken(used, p, Math.max(count, 1)),
  );
}

/** Servers the hub installs the engine on first. */
export const installsOn = (
  plan: Pick<ConnectPlan, "kind">,
  entrance: Node | undefined,
  exits: HubExit[],
) => missingOn(plan.kind, [entrance, ...exits.map((e) => e.node)]);

const choice = (node: Node, address: string) => ({
  id: node.id,
  revision: node.local ? "" : node.revision,
  address: address.trim(),
});

/** The batch request: one tunnel per exit, made in turn and confirmed alone. */
export function connectRequest(
  id: string,
  plan: ConnectPlan,
  entrance: Node,
  exits: HubExit[],
) {
  const lines = connectLines(plan, entrance, exits) ?? [];
  const reverse = plan.kind !== "gre";
  const base = {
    id,
    entrance: choice(entrance, plan.address),
    exits: lines.map(({ exit, greID, control, public: open }) => ({
      // A reverse exit dials the entrance; its own address is not used.
      node: choice(exit.node, reverse ? "" : exit.address),
      gre_id: greID ?? 0,
      name: ((lines.length === 1 && plan.name.trim()) || exit.node.name).slice(
        0,
        64,
      ),
      ...(reverse ? { control_port: control, public_port: open } : {}),
    })),
  };
  if (!reverse) return { ...base, mtu: plan.mtu };
  return {
    ...base,
    kind: plan.kind,
    transport: normalTransport(plan.kind, plan.transport),
    protocol: plan.protocol,
    local_ip: plan.localIP.trim(),
    local_port: plan.localPort,
  };
}
