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

/** The entrance as people type it: the port, and the address only when it is one address. */
export function entranceText(connection: Pick<Connection, "bind" | "ports">) {
  const { bind, ports } = connection;
  if (wildcard.has(bind ?? "")) return `:${ports}`;
  return `${bind.includes(":") ? `[${bind}]` : bind}:${ports}`;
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
