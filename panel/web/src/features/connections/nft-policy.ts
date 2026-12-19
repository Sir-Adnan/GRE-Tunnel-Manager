import type { Connection, Target } from "../../lib/api";

export function preferredTargets(targets: Target[]) {
  const active = targets.filter((t) => !t.maintenance);
  const primary = active.filter((t) => !t.backup);
  return primary.length ? primary : active;
}

type Translate = (key: string) => string;
export function durationText(seconds: number, t: Translate) {
  const [unit, key] =
    seconds % 86400 === 0
      ? ([86400, "nftDays"] as const)
      : seconds % 3600 === 0
        ? ([3600, "nftHours"] as const)
        : seconds % 60 === 0
          ? ([60, "nftMinutes"] as const)
          : ([1, "nftSeconds"] as const);
  return t(key).replace("{n}", String(seconds / unit));
}

export function policyLabel(
  c: Pick<Connection, "sticky_seconds" | "strategy">,
  t: Translate,
) {
  return c.sticky_seconds
    ? t(c.strategy) + " · " + durationText(c.sticky_seconds, t)
    : t(c.strategy);
}
