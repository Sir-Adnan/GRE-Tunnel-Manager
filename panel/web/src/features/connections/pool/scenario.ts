import type { Connection, Target } from "../../../lib/api.ts";
import {
  buckets,
  distribution,
  isStable,
  supportsDistribution,
} from "../form/affinity.ts";
import { preferredTargets } from "../nft-policy.ts";

// Weighted jhash uses consecutive ranges in the original destination order.
// Round the boundaries up to the first hash in each interval.
const space = 2 ** 32;
export function intervals(targets: Target[]) {
  const total = targets.reduce((n, t) => n + t.weight, 0);
  const ranges = new Map<Target, { start: number; end: number }>();
  let sum = 0;
  let start = 0;
  for (const t of targets) {
    sum += t.weight;
    const end = Math.ceil((space * sum) / total);
    ranges.set(t, { start, end });
    start = end;
  }
  return ranges;
}

function snapshot(row: Connection, active: Target[], baseline = false) {
  const method = { ...row, strategy: "stable" };
  const stable = distribution(method, baseline ? undefined : method, active);
  if (!stable) return;
  const slots = new Map(active.map((t, i) => [t, stable.shares[i]]));
  const ranges = intervals(active);
  const weight = active.reduce((n, t) => n + t.weight, 0);
  const shares = row.targets.map((t) => {
    if (!slots.has(t)) return 0;
    if (isStable(row.strategy)) return (slots.get(t) ?? 0) / buckets;
    return t.weight / weight;
  });
  return {
    ranges,
    shares,
    lost: stable.changed ?? 0,
    movedIPs: stable.changedIPs ?? 0,
  };
}

// Baseline is the saved pool, independent of current probe timing. Build only
// while the disclosure is open. All selections use one-based health positions.
export function prepareScenario(row: Connection) {
  if (
    row.engine !== "nftables" ||
    row.targets.length < 2 ||
    row.targets.length > 32 ||
    row.resolved?.length
  )
    return;
  const active = preferredTargets(row.targets);
  if (!supportsDistribution(row)) return;
  const before = snapshot(row, active, true);
  if (!before) return;
  const eligible = row.targets.flatMap((t, i) =>
    t.maintenance ? [] : [i + 1],
  );
  return {
    eligible,
    before: before.shares,
    project(removed: readonly number[]) {
      const down = new Set(removed);
      const remaining = preferredTargets(
        row.targets.filter((_, i) => !down.has(i + 1)),
      );
      // No healthy route is possible. The engine keeps a fallback rather
      // than installing an empty map. Don't count that as successful service.
      if (!remaining.length) return;
      const after =
        active.length === remaining.length &&
        active.every((t, i) => remaining[i] === t)
          ? before
          : snapshot(row, remaining);
      if (!after) return;
      let unchanged = 0;
      for (const [target, prior] of before.ranges) {
        const next = after.ranges.get(target);
        if (!next) continue;
        unchanged += Math.max(
          0,
          Math.min(prior.end, next.end) - Math.max(prior.start, next.start),
        );
      }
      return {
        count: remaining.length,
        backup: remaining.every((t) => t.backup),
        shares: after.shares,
        source: 1 - unchanged / space,
        stable: after.lost / buckets,
        stableIPs: after.movedIPs / buckets,
        lost: after.lost,
      };
    },
  };
}
