// Tunnel Lab: the methods it can try, ready-made sets, and the ranking of
// results by what the user cares about. Framework-free (relative imports
// only), so node tests import it directly. The Controller owns the trials
// (nodes/lab.go); nothing here measures anything.
import {
  REVERSE_ENGINE_ORDER,
  transportLabel,
  transportsOf,
} from "../reverse/engines.ts";
import {
  atLeast,
  freePorts,
  listeningPorts,
  type HubExit,
} from "../nodes/hub-model.ts";
import type { Node } from "../nodes/types";

/** First Agent release that takes part in the lab (nodes.LabVersion). */
export const LAB_VERSION = "1.8.1";
/** Exits one lab can try (nodes.maxLabNodes). */
export const LAB_NODES_MAX = 4;
/** A typical trial: set up, measure about 14 seconds, remove. */
export const LAB_TRIAL_SECONDS = 35;

export type LabMetrics = {
  setup_ms?: number;
  rtt_ms?: number;
  rtt_min_ms?: number;
  rtt_max_ms?: number;
  jitter_ms?: number;
  upload_mbps?: number;
  download_mbps?: number;
  upload_series?: number[];
  download_series?: number[];
  upload_stalled?: boolean;
  download_stalled?: boolean;
  stability?: number;
  loss_percent?: number;
  udp_rtt_ms?: number;
  cpu_entrance?: number;
  cpu_destination?: number;
};
export type LabResult = {
  node: string;
  candidate: string;
  kind: string;
  transport?: string;
  protocol: string;
  state:
    | "pending"
    | "setup"
    | "measuring"
    | "cleanup"
    | "done"
    | "failed"
    | "skipped";
  verdict?: "ok" | "stalled" | "unreachable" | "failed";
  code?: string;
  cleanup?: "removed" | "needs_attention";
  started?: string;
  finished?: string;
  metrics: LabMetrics;
};
export type Lab = {
  id: string;
  state: "running" | "done" | "cancelled";
  created: string;
  updated: string;
  control_port: number;
  gre_id?: number;
  /** The server users connect to; every measurement runs there. */
  entrance: string;
  nodes: string[];
  results: LabResult[];
};

/** Methods by engine, in the order the lab tries them (nodes.labCatalog). */
export const LAB_GROUPS: { kind: string; candidates: string[] }[] = [
  { kind: "base", candidates: ["direct", "gre"] },
  ...REVERSE_ENGINE_ORDER.map((engine) => ({
    kind: engine as string,
    candidates: transportsOf(engine, true)
      // Backhaul's own UDP transport carries no TCP to measure with.
      .filter((item) => !(engine === "backhaul" && item.value === "udp"))
      .map((item) => `${engine}:${item.value}`),
  })),
];
export const LAB_CANDIDATES = LAB_GROUPS.flatMap((g) => g.candidates);

/** Only the x86_64 build of the engine has this transport. */
export function labX86Only(candidate: string): boolean {
  const [engine, transport] = candidate.split(":");
  return !!transportsOf(engine, true).find((i) => i.value === transport)
    ?.x86Only;
}

export type LabSet = "quick" | "web" | "udp" | "all";
export const LAB_SETS: Record<LabSet, string[]> = {
  quick: [
    "direct",
    "gre",
    "backhaul:tcp",
    "backhaul:wssmux",
    "gost:tcp",
    "gost:mwss",
    "rathole:noise",
    "frp:tcp",
  ],
  web: [
    "direct",
    "backhaul:wss",
    "backhaul:wssmux",
    "gost:wss",
    "gost:mwss",
    "gost:grpc",
    "gost:h2",
  ],
  udp: ["direct", "gre", "gost:kcp", "gost:quic", "frp:quic", "frp:kcp"],
  all: LAB_CANDIDATES.filter((c) => !labX86Only(c)),
};

/** The ready-made set a selection equals, or undefined for a custom one. */
export function labSetOf(chosen: ReadonlySet<string>): LabSet | undefined {
  return (Object.keys(LAB_SETS) as LabSet[]).find(
    (id) =>
      LAB_SETS[id].length === chosen.size &&
      LAB_SETS[id].every((c) => chosen.has(c)),
  );
}

/** "TCP mux" of "backhaul:tcpmux"; GRE has no transport. */
export function labTransport(candidate: string): string {
  const [engine, transport] = candidate.split(":");
  return transport ? transportLabel(engine, transport) : "";
}

/** A server's Agent knows the lab; this panel's own server always does. */
export const labKnows = (node: Node) =>
  node.local || atLeast(node.version, LAB_VERSION);

/** An exit the lab can use now: online, operable and with a current Agent. */
export const labReady = (exit: HubExit) => exit.operable && labKnows(exit.node);

/** Who opens the link: exits dial in, the entrance dials out, or GRE's both. */
export function labDirection(candidate: string): "in" | "out" | "both" {
  if (candidate === "direct") return "out";
  return candidate === "gre" ? "both" : "in";
}

export const labActive = (r: LabResult) =>
  r.state === "setup" || r.state === "measuring" || r.state === "cleanup";
export const labSettled = (r: LabResult) =>
  r.state === "done" || r.state === "failed" || r.state === "skipped";

/**
 * Seconds left, from the tunnel trials already finished or the typical length.
 * The direct trial builds nothing, so its short time says little of the rest.
 */
export function labSecondsLeft(lab: Lab): number {
  const took = lab.results
    .filter((r) => r.kind !== "direct" && r.started && r.finished)
    .map((r) => (Date.parse(r.finished!) - Date.parse(r.started!)) / 1000);
  const each = took.length
    ? took.reduce((a, b) => a + b, 0) / took.length
    : LAB_TRIAL_SECONDS;
  return Math.round(each * lab.results.filter((r) => !labSettled(r)).length);
}

export type LabGoal = "balanced" | "speed" | "latency" | "stable" | "light";
export const LAB_GOALS: LabGoal[] = [
  "balanced",
  "speed",
  "latency",
  "stable",
  "light",
];
type Trait = "speed" | "latency" | "jitter" | "stability" | "loss" | "cpu";
/** What each goal weighs; every row adds up to 1. */
export const LAB_WEIGHTS: Record<LabGoal, Record<Trait, number>> = {
  balanced: {
    speed: 0.35,
    latency: 0.15,
    jitter: 0.05,
    stability: 0.25,
    loss: 0.1,
    cpu: 0.1,
  },
  speed: {
    speed: 0.7,
    latency: 0.05,
    jitter: 0,
    stability: 0.15,
    loss: 0.1,
    cpu: 0,
  },
  latency: {
    speed: 0.1,
    latency: 0.5,
    jitter: 0.2,
    stability: 0.1,
    loss: 0.1,
    cpu: 0,
  },
  stable: {
    speed: 0.1,
    latency: 0.05,
    jitter: 0.15,
    stability: 0.45,
    loss: 0.25,
    cpu: 0,
  },
  light: {
    speed: 0.25,
    latency: 0.05,
    jitter: 0,
    stability: 0.15,
    loss: 0.05,
    cpu: 0.5,
  },
};

export type LabGrade = "great" | "good" | "fair" | "weak";
/** What a score is called and colored, best first. */
export const LAB_GRADES: { grade: LabGrade; from: number }[] = [
  { grade: "great", from: 85 },
  { grade: "good", from: 70 },
  { grade: "fair", from: 50 },
  { grade: "weak", from: 0 },
];
export const labGrade = (score: number): LabGrade =>
  LAB_GRADES.find((g) => score >= g.from)?.grade ?? "weak";

/** Both directions count: a fast download does not hide a slow upload. */
export function labSpeed(m: LabMetrics): number {
  return Math.sqrt((m.upload_mbps ?? 0) * (m.download_mbps ?? 0));
}
/** The busier end decides; kernel paths have no engine process. */
export function labCPU(m: LabMetrics): number {
  return Math.max(m.cpu_entrance ?? 0, m.cpu_destination ?? 0);
}

export type LabRanked = {
  result: LabResult;
  /** 0–100 against the other working methods on the same exit. */
  score?: number;
};

const usable = (r: LabResult) => r.state === "done" && r.verdict === "ok";
const order = (r: LabResult) =>
  usable(r)
    ? 0
    : labActive(r)
      ? 1
      : r.verdict === "stalled"
        ? 2
        : r.state === "pending"
          ? 3
          : 4;

/** One exit's results, best first for the goal; unusable ones keep no score. */
export function rankLab(
  results: LabResult[],
  node: string,
  goal: LabGoal,
): LabRanked[] {
  const mine = results.filter((r) => r.node === node);
  const good = mine.filter(usable).map((r) => r.metrics);
  const top = Math.max(0, ...good.map(labSpeed));
  const fastest = Math.min(...good.map((m) => m.rtt_ms ?? Infinity));
  const calmest = Math.min(...good.map((m) => m.jitter_ms ?? Infinity));
  const w = LAB_WEIGHTS[goal];
  const score = (m: LabMetrics) => {
    const part: Record<Trait, number> = {
      speed: top ? labSpeed(m) / top : 0,
      latency: m.rtt_ms ? fastest / m.rtt_ms : 0,
      // One millisecond of slack: 0.2 against 0.4 ms is not "twice as bad".
      jitter: m.jitter_ms === undefined ? 0 : (calmest + 1) / (m.jitter_ms + 1),
      stability: m.stability ?? 0,
      // 10% loss already ruins a call or a game.
      loss: 1 - Math.min(m.loss_percent ?? 0, 10) / 10,
      cpu: 1 - Math.min(labCPU(m), 100) / 100,
    };
    return Math.round(
      100 *
        (Object.keys(w) as Trait[]).reduce((sum, k) => sum + w[k] * part[k], 0),
    );
  };
  return mine
    .map((result, i) => ({
      i,
      result,
      score: usable(result) ? score(result.metrics) : undefined,
    }))
    .sort(
      (a, b) =>
        order(a.result) - order(b.result) ||
        (b.score ?? 0) - (a.score ?? 0) ||
        a.i - b.i,
    )
    .map(({ result, score }) => ({ result, score }));
}

/** A trial that really ran: neither skipped nor cut short by Stop. */
export const labTried = (r: LabResult) =>
  (r.state === "done" || r.state === "failed") && r.code !== "cancelled";

/**
 * The exits one recommendation can cover. Stop may leave exits without a
 * single tunnel trial; they say nothing about a method, so they do not veto it.
 */
export function labCovered(lab: Pick<Lab, "nodes" | "results">): string[] {
  const seen = lab.nodes.filter((node) =>
    lab.results.some(
      (r) => r.node === node && r.kind !== "direct" && labTried(r),
    ),
  );
  return seen.length ? seen : lab.nodes;
}

/** One exit's lane in the route picture. */
export function labLane(
  lab: Pick<Lab, "state" | "results">,
  node: string,
  goal: LabGoal,
) {
  const mine = lab.results.filter((r) => r.node === node);
  const current = mine.find(labActive);
  const tried = mine.filter(labTried).length;
  const best = rankLab(lab.results, node, goal).find(
    (r) => r.score !== undefined && r.result.candidate !== "direct",
  );
  const state = current
    ? current.state
    : mine.some((r) => r.state === "pending")
      ? "pending"
      : best
        ? "ok"
        : mine.every(labTried)
          ? "bad"
          : "skipped";
  return { node, current, tried, total: mine.length, best, state };
}

export type LabPick = {
  candidate: string;
  score: number;
  /** The exits this method worked on, in the lab's order. */
  results: LabResult[];
};

/**
 * The method to build on these exits: it must have worked on every one of
 * them, and the best average wins. The direct path is the baseline, never a
 * tunnel to build.
 */
export const bestLab = (
  lab: Pick<Lab, "results">,
  nodes: string[],
  goal: LabGoal,
): LabPick | undefined => labPicks(lab, nodes, goal)[0];

/** Every tunnel that could be built on all these exits, best first. */
export const labPicks = (
  lab: Pick<Lab, "results">,
  nodes: string[],
  goal: LabGoal,
): LabPick[] =>
  labAverages(lab, nodes, goal).filter(
    (p) => p.results.length === nodes.length && p.candidate !== "direct",
  );

/** Every tried method with its mean score over the exits it worked on. */
export function labAverages(
  lab: Pick<Lab, "results">,
  nodes: string[],
  goal: LabGoal,
): LabPick[] {
  const picks = new Map<string, LabPick>();
  for (const r of lab.results)
    if (!picks.has(r.candidate))
      picks.set(r.candidate, { candidate: r.candidate, score: 0, results: [] });
  for (const node of nodes)
    for (const { result, score } of rankLab(lab.results, node, goal))
      if (score !== undefined) {
        const p = picks.get(result.candidate)!;
        p.score += score;
        p.results.push(result);
      }
  return [...picks.values()]
    .map((p) => ({
      ...p,
      score: p.results.length ? Math.round(p.score / p.results.length) : 0,
    }))
    .sort((a, b) => b.results.length - a.results.length || b.score - a.score);
}

/**
 * How the direct path compares with a tunnel on one exit: "stalled" when only
 * the tunnel gets through, "enough" when direct upload keeps up with it.
 */
export function labDirect(
  lab: Pick<Lab, "results">,
  node: string,
  best: LabResult,
): "stalled" | "enough" | undefined {
  const direct = lab.results.find(
    (r) => r.node === node && r.candidate === "direct",
  );
  if (direct?.verdict === "stalled") return "stalled";
  if (
    direct &&
    usable(direct) &&
    labSpeed(direct.metrics) >= 0.9 * labSpeed(best.metrics)
  )
    return "enough";
  return undefined;
}

const LAB_PORTS = [7000, 7443, 8443, 2083, 2096, 9443];
/** A control port nothing on the entrance listens on, as far as it reports. */
export const freeLabPort = (entrance?: Node) =>
  freePorts(listeningPorts(entrance), LAB_PORTS, 1);

/** A lab method as a form start: kind, transport and what it carried. */
export function labStart(result: LabResult, controlPort: number) {
  return result.kind === "gre"
    ? { kind: "gre" }
    : {
        kind: result.kind,
        transport: result.transport,
        protocol: result.protocol,
        controlPort,
      };
}
