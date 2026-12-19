import type { Connection, Target } from "../../../lib/api";
import type { FlowCounts } from "../../operations/types";
import { targetPorts } from "../../../lib/ports.ts";
import { selectionShares } from "../form/affinity.ts";
import { preferredTargets } from "../nft-policy.ts";

export function address(t: Target, c?: Connection) {
  const port =
    c?.port_mode === "same"
      ? c.ports
      : c?.port_mode === "map"
        ? c.remote_ports
        : targetPorts(t);
  return (t.ip.includes(":") ? "[" + t.ip + "]" : t.ip) + ":" + port;
}
type Rate = { out: number; back: number };
export type Point = { time: number; rates: Record<string, Rate> };
export type Session = { current?: FlowCounts; history: Point[] };
export function sample(prev: Session, next: FlowCounts): Session {
  const last = prev.current;
  const start = { current: next, history: [] };
  if (
    !last ||
    last.owner !== next.owner ||
    last.revision !== next.revision ||
    last.epoch !== next.epoch ||
    last.traffic.length !== next.traffic.length ||
    next.total < last.total
  )
    return start;
  const time = Date.parse(next.time),
    elapsed = (time - Date.parse(last.time)) / 1000;
  if (!Number.isFinite(elapsed) || elapsed < 2) return prev;
  if (elapsed > 35) return start;
  const rates: Point["rates"] = {};
  for (const [i, t] of next.traffic.entries()) {
    const p = last.traffic[i];
    if (
      p.endpoint !== t.endpoint ||
      next.destinations[i] < last.destinations[i]
    )
      return start;
    if (t.out == null || p.out == null || t.back == null || p.back == null)
      continue;
    if (t.out < p.out || t.back < p.back) return start;
    rates[t.endpoint] = {
      out: (t.out - p.out) / elapsed,
      back: (t.back - p.back) / elapsed,
    };
  }
  return {
    current: next,
    history: [
      ...prev.history.filter((p) => time - p.time < 3600000).slice(-359),
      { time, rates },
    ],
  };
}

// Weights describe selection opportunities for eligible targets, not bytes.
export function poolShares(
  targets: Target[],
  excluded: number[],
  data?: FlowCounts,
  strategy = "",
) {
  const available = targets.filter(
    (t, i) => !t.maintenance && !excluded.includes(i + 1),
  );
  const active = preferredTargets(available.length ? available : targets);
  const shares = selectionShares(targets, active, strategy);
  const traffic = data?.traffic ?? [];
  const volume = traffic.reduce((n, t) => n + (t.out ?? 0) + (t.back ?? 0), 0);
  return targets.map((t) => {
    const key = address(t);
    const index = traffic.findIndex((entry) => entry.endpoint === key);
    const counters = traffic[index];
    const expected = (shares[active.indexOf(t)] ?? 0) * 100;
    const flows = data?.destinations[index];
    const actual =
      flows != null && data?.total ? (100 * flows) / data.total : undefined;
    const bytes =
      counters?.out != null && counters.back != null
        ? counters.out + counters.back
        : undefined;
    const share = bytes != null && volume ? (100 * bytes) / volume : undefined;
    return { key, t, expected, flows, actual, bytes, share, counters };
  });
}

// A suggestion, never a write. Suppress when there is evidence of a pool
// transition, too few selections, or no clear excess over configured share.
export function weightHint(rows: ReturnType<typeof poolShares>, total: number) {
  if (
    total < 1000 ||
    rows.filter((r) => r.expected > 0).length < 2 ||
    rows.some((r) => !r.expected && r.flows)
  )
    return;
  const highest = rows
    .filter(
      (r) =>
        r.actual != null &&
        r.share != null &&
        r.expected > 0 &&
        r.share > r.expected + 12 &&
        r.actual >= r.expected - 5,
    )
    .sort((a, b) => b.share! - b.expected - (a.share! - a.expected))[0];
  if (!highest) return;
  return {
    key: highest.key,
    weight: highest.t.weight > 1 ? highest.t.weight - 1 : undefined,
  };
}

const memoryKey = (c: Connection) =>
  JSON.stringify([
    c.enabled,
    c.bind,
    c.ports,
    c.interface,
    c.protocol,
    c.strategy,
    c.sticky_seconds,
    c.sticky_capacity ?? 131072,
    c.targets.map((t) => address(t, c) + "@" + t.weight).sort(),
  ]);
export function poolChange(old: Connection, next: Connection) {
  const before = new Map(old.targets.map((t) => [address(t, old), t]));
  const after = new Map(next.targets.map((t) => [address(t, next), t]));
  const removed = [...before.keys()].filter((k) => !after.has(k));
  const added = [...after.keys()].filter((k) => !before.has(k));
  const modified = [...after]
    .filter(([k, t]) => {
      const p = before.get(k);
      return (
        p &&
        (p.weight !== t.weight ||
          !!p.backup !== !!t.backup ||
          p.return_at !== t.return_at ||
          p.maintenance !== t.maintenance)
      );
    })
    .map(([k, t]) => ({ key: k, from: before.get(k)!, to: t }));
  const reordered =
    !removed.length &&
    !added.length &&
    [...before.keys()].some((key, i) => address(next.targets[i], next) !== key);
  const fields = (
    [
      "name",
      "engine",
      "bind",
      "ports",
      "protocol",
      "interface",
      "strategy",
      "enabled",
      "snat",
      "snat_pool",
      "sticky_seconds",
      "sticky_capacity",
      "hash_seed",
      "hash_swap",
    ] as const
  ).filter((k) =>
    k === "snat_pool"
      ? old[k]?.join(",") !== next[k]?.join(",")
      : old[k] !== next[k],
  );
  const changed = Boolean(
    removed.length ||
    added.length ||
    modified.length ||
    reordered ||
    fields.length,
  );
  const memory =
    old.sticky_seconds && old.enabled
      ? memoryKey(old) === memoryKey(next)
        ? "poolRetain"
        : "poolReset"
      : undefined;
  const disruptive =
    !!removed.length ||
    modified.some((m) => m.to.maintenance === "off") ||
    fields.some((f) =>
      [
        "enabled",
        "bind",
        "ports",
        "protocol",
        "engine",
        "interface",
        "snat",
      ].includes(f),
    );
  return {
    removed,
    added,
    modified,
    reordered,
    fields,
    changed,
    memory,
    disruptive,
  };
}
