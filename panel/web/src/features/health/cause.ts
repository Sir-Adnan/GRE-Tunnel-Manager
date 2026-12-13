// Why a monitored path has a problem, in one sentence, and where to fix it.
// It only combines what the panel already knows (the checks themselves, other
// paths to the same server, Nodes, the firewall), so it says "probably" where
// it infers. Framework-free; unit-tested in tests/health-cause.test.mjs.
import type { Connection, Resource } from "../../lib/api.ts";
import type { HealthOwner, HealthTarget } from "../operations/types.ts";
import type { Node } from "../nodes/types.ts";
import { dependents } from "../gre/model.ts";
import { gradeQuality, type QualityTrait } from "./quality.ts";

export type CauseKey =
  | "engineMissing"
  | "serviceStopped"
  | "firewallBlocked"
  | "thisServer"
  | "tunnelDown"
  | "waiting"
  | "linkLost"
  | "ipBlocked"
  | "greBlocked"
  | "farServerDown"
  | "refused"
  | "maintenance"
  | "noAnswer"
  | "someDown"
  | "slow"
  | "jitter"
  | "loss"
  | "unknown";

export type Cause = {
  key: CauseKey;
  /** Values for the sentence: a tunnel, an address, a Node or a count. */
  values: Record<string, string>;
  /** The page that fixes it; without one the guided check is the next step. */
  fix?: { label: string; page: string; params?: Record<string, string> };
};

export type CauseContext = {
  owners: readonly HealthOwner[];
  connections: Connection[];
  resources: readonly Resource[];
  components: readonly { id: string; installed: boolean }[];
  nodes?: readonly Node[];
  /** Connections the firewall stops. */
  blocked?: ReadonlySet<string>;
};

const pathTargets = (owner: HealthOwner) =>
  owner.targets.filter((x) => x.kind !== "service");
const failed = (x: HealthTarget) => x.status === "down";

/** The Node at an address, if it is enrolled and reporting right now. */
export function onlineNode(
  nodes: readonly Node[] | undefined,
  address: string,
) {
  return nodes?.find(
    (n) =>
      !n.local &&
      n.status === "online" &&
      [
        ...(n.inventory?.host.addresses ?? []),
        n.inventory?.host.public_ip,
      ].includes(address),
  );
}

/** Does any other path to this address answer? */
function answersElsewhere(
  address: string,
  except: string,
  ctx: CauseContext,
): boolean {
  return ctx.owners.some(
    (o) =>
      o.owner !== except &&
      o.targets.some(
        (x) =>
          (x.status === "up" || x.status === "degraded") &&
          (x.address === address || x.peer === address) &&
          x.kind !== "service",
      ),
  );
}

/** The page where an owner is edited. */
function ownPage(owner: HealthOwner): Cause["fix"] {
  if (/^F[0-9]{6}$/.test(owner.owner))
    return {
      label: "causeOpenConnection",
      page: "connections",
      params: { connection: owner.owner },
    };
  return tunnelPage(owner.owner, owner.engine);
}

const tunnelPage = (id: string, engine: string): Cause["fix"] => ({
  label: "causeOpenTunnel",
  page: engine === "gre" ? "gre" : "reverse",
  params: { tunnel: id },
});

/** The Tunnel Lab finds a better way to the same server; it needs a Node there. */
function labFix(ctx: CauseContext): Cause["fix"] {
  return ctx.nodes?.some((n) => !n.local && n.status !== "revoked")
    ? { label: "causeTryLab", page: "nodes", params: { tab: "lab" } }
    : undefined;
}

function quality(owner: HealthOwner, ctx: CauseContext): Cause | undefined {
  const graded = gradeQuality(owner.quality);
  if (!graded || (graded.grade !== "weak" && graded.grade !== "fair"))
    return undefined;
  const key: Record<QualityTrait, CauseKey> = {
    ping: "slow",
    jitter: "jitter",
    loss: "loss",
  };
  return {
    key: key[graded.limit!],
    values: {},
    fix: labFix(ctx),
  };
}

/** The most likely cause; undefined when the path is fine. */
export function causeOf(
  owner: HealthOwner,
  ctx: CauseContext,
): Cause | undefined {
  const service = owner.targets.find((x) => x.kind === "service");
  const link = owner.targets.find((x) => x.kind === "link");
  if (service && failed(service)) {
    if (ctx.components.some((c) => c.id === owner.engine && !c.installed))
      return {
        key: "engineMissing",
        values: {},
        fix: { label: "causeOpenEngines", page: "components" },
      };
    return {
      key: "serviceStopped",
      values: { unit: service.unit ?? owner.owner },
      fix: ownPage(owner),
    };
  }
  if (ctx.blocked?.has(owner.owner))
    return {
      key: "firewallBlocked",
      values: {},
      fix: { label: "causeOpenFirewall", page: "firewall" },
    };
  if (owner.status === "unknown" && link)
    return { key: "waiting", values: {}, fix: ownPage(owner) };
  if (owner.status === "up" || owner.status === "unknown") return undefined;

  const paths = pathTargets(owner);
  const broken = paths.filter(failed);
  if (!broken.length) return quality(owner, ctx) ?? slowTarget(paths, ctx);

  // Nothing at all answers: look at this server before any far one.
  const others = ctx.owners.filter((o) => pathTargets(o).length > 0);
  if (others.length > 2 && others.every((o) => pathTargets(o).every(failed)))
    return {
      key: "thisServer",
      values: {},
      fix: {
        label: "causeOpenServer",
        page: "health",
        params: { tab: "server" },
      },
    };

  // A forward inside a tunnel that is itself down: fix the tunnel.
  const connection = ctx.connections.find((c) => c.id === owner.owner);
  if (connection)
    for (const tunnel of ctx.resources) {
      if (!dependents(tunnel, [connection]).length) continue;
      const state = ctx.owners.find((o) => o.owner === tunnel.id);
      if (state?.status === "down")
        return {
          key: "tunnelDown",
          values: { name: tunnel.name },
          fix: tunnelPage(tunnel.id, tunnel.engine),
        };
    }

  if (link && failed(link)) {
    const address = link.peer || link.address || "";
    const node = onlineNode(ctx.nodes, address);
    return {
      key: node ? "ipBlocked" : "linkLost",
      values: { address, node: node?.name ?? "" },
      fix: node ? labFix(ctx) : ownPage(owner),
    };
  }

  if (owner.engine === "gre") {
    const remote =
      ctx.resources.find((r) => r.id === owner.owner)?.remote ?? "";
    const node = onlineNode(ctx.nodes, remote);
    const reachable = node || answersElsewhere(remote, owner.owner, ctx);
    return {
      key: reachable ? "greBlocked" : "farServerDown",
      values: { address: remote, node: node?.name ?? "" },
      fix: reachable ? labFix(ctx) : ownPage(owner),
    };
  }

  // Some destinations of a pool still answer.
  if (broken.length < paths.length)
    return {
      key: "someDown",
      values: { n: String(broken.length), total: String(paths.length) },
      fix: ownPage(owner),
    };
  const errors = new Set(broken.map((x) => x.error));
  const only = errors.size === 1 ? broken[0].error : undefined;
  const address = broken[0].address ?? "";
  if (only === "refused" || only === "down")
    return {
      key: "refused",
      values: { address, port: String(broken[0].port ?? "") },
      fix: ownPage(owner),
    };
  if (only === "maintenance")
    return { key: "maintenance", values: {}, fix: ownPage(owner) };
  if (only === "blocked")
    return {
      key: "firewallBlocked",
      values: {},
      fix: { label: "causeOpenFirewall", page: "firewall" },
    };
  const node = onlineNode(ctx.nodes, address);
  if (node)
    return {
      key: "ipBlocked",
      values: { address, node: node.name },
      fix: labFix(ctx),
    };
  return {
    key: answersElsewhere(address, owner.owner, ctx)
      ? "noAnswer"
      : "farServerDown",
    values: { address },
    fix: ownPage(owner),
  };
}

/** Degraded without a failed check and without a poor grade: a slow answer. */
function slowTarget(paths: HealthTarget[], ctx: CauseContext): Cause {
  return paths.some((x) => x.status === "degraded")
    ? { key: "slow", values: {}, fix: labFix(ctx) }
    : { key: "unknown", values: {} };
}

/** A healthy path that still feels bad: its grade is fair or weak. */
export function qualityNote(
  owner: HealthOwner,
  ctx: CauseContext,
): Cause | undefined {
  return owner.status === "up" ? quality(owner, ctx) : undefined;
}
