// What a connection's route line says about each end. Framework-free;
// unit-tested in tests/route-line.test.mjs.
import type { Connection } from "../../lib/api.ts";
import type { QualityGrade } from "../health/quality.ts";
import type { HealthStatus, HealthView } from "../operations/types.ts";

export type TargetState = {
  status: HealthStatus;
  /** The last answer's time, when a check measured one. */
  ms?: number;
  /** Automatic failover sends it no new flows. */
  excluded?: boolean;
};

const wildcard = new Set(["", "0.0.0.0", "::", "*"]);

/** The one address a connection listens on; undefined when it is all of them. */
export function boundAddress(bind: string | undefined) {
  return wildcard.has(bind ?? "") ? undefined : bind;
}

/**
 * The ports as a list shows them. A long list keeps its first ones and says
 * how many follow, so its column stays as wide as the others.
 */
export function portLabel(ports: string, room = 11) {
  const all = ports.split(",").map((p) => p.trim());
  if (all.join(",").length <= room) return { shown: all, more: 0 };
  const shown = [all[0]];
  // The note of how many follow needs some of the room too.
  while ([...shown, all[shown.length]].join(",").length <= room - 2)
    shown.push(all[shown.length]);
  return { shown, more: all.length - shown.length };
}

/** One state per destination, in the connection's own order. */
export function targetStates(
  connection: Pick<Connection, "id" | "targets">,
  health?: Pick<HealthView, "settings" | "owners" | "failover">,
): TargetState[] {
  const watched =
    health?.settings.enabled &&
    !health.settings.ignore?.includes(connection.id);
  const checks =
    (watched && health.owners.find((o) => o.owner === connection.id)) ||
    undefined;
  const excluded = health?.failover?.[connection.id]?.excluded ?? [];
  return connection.targets.map((target, i) => {
    if (target.maintenance) return { status: "unknown" };
    const check = checks?.targets?.find(
      (c) =>
        c.address === target.ip && (c.port == null || c.port === target.port),
    );
    return {
      status: check?.status ?? "unknown",
      ms: check?.status === "down" ? undefined : check?.rtt_ms,
      excluded: excluded.includes(i + 1) || undefined,
    };
  });
}

/** Destinations that receive nothing now: down, or set aside by failover. */
export const isOut = (state: TargetState) =>
  Boolean(state.excluded) || state.status === "down";

export type PingTone = "ok" | "slow" | "down";

/**
 * How the answer looks at a glance. "Slow" is the monitor's own limit (Slow
 * above) or a path whose last hour was graded below good.
 */
export function pingTone(
  states: readonly TargetState[],
  grade?: QualityGrade,
): PingTone | undefined {
  if (states.length > 0 && states.every(isOut)) return "down";
  const answer = answerTime(states);
  if (answer === undefined) return undefined;
  const best = states.find((s) => !isOut(s) && s.ms === answer);
  return best?.status === "degraded" || grade === "fair" || grade === "weak"
    ? "slow"
    : "ok";
}

/** The best answer time among the destinations that do answer. */
export function answerTime(states: readonly TargetState[]) {
  const known = states.flatMap((s) => (isOut(s) ? [] : (s.ms ?? [])));
  return known.length ? Math.min(...known) : undefined;
}

/**
 * The width both ends need in a list, in rem, from its longest entrance and
 * destination. Every row takes the same, so the stops stand in columns and
 * the wire between them stays as long as it can be. An estimate from the
 * number of characters: nothing is measured on screen. The round ends and
 * the icons are added in route-line.css.
 */
export function routeColumns(
  connections: readonly Pick<
    Connection,
    "bind" | "ports" | "protocol" | "targets" | "strategy"
  >[],
  word: (key: string) => string,
) {
  // A letter at the small size; Persian ones are narrower and join.
  const wide = (s: string) =>
    s.length * (/[\u0600-\u06ff]/.test(s) ? 0.32 : 0.375);
  let from = 0,
    to = 0;
  for (const c of connections) {
    const { shown, more } = portLabel(c.ports);
    const port = shown.join(",").length + (more ? 2.5 : 0);
    const address = boundAddress(c.bind);
    from = Math.max(
      from,
      port * 0.49 + 0.375 + (c.protocol === "both" ? 3.3 : 1.75),
      address ? address.length * 0.46 : wide(word("routeAllIPs")),
    );
    const note =
      c.targets.length > 1
        ? `${word("routeTargets").replace("{n}", "0")} · ${word(c.strategy)}`
        : word("routeOneTarget");
    to = Math.max(
      to,
      ...c.targets.slice(0, 1).map((x) => `${x.ip}:${x.port}`.length * 0.475),
      Math.min(c.targets.length, 8) * 0.5625 + 0.375 + wide(note),
    );
  }
  const rem = (value: number) => `${Math.round(value * 100) / 100}rem`;
  return {
    "--route-from": rem(Math.min(from, 10)),
    "--route-to": rem(Math.min(to, 18)),
  };
}
