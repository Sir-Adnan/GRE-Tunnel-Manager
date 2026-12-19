import type { Connection } from "../../../lib/api.ts";
import {
  addressKey,
  isStable,
  distribution,
  buckets,
} from "../form/affinity.ts";
import { preferredTargets } from "../nft-policy.ts";
import { intervals } from "./scenario.ts";
import { address } from "./analysis.ts";

export type Kind =
  "reset" | "rehash" | "rotate" | "swap" | "drain" | "off" | "resume";
export type Choice = { row: Connection; kind: Kind; index: number };

export function normalizePool(c: Connection): Connection {
  const hash =
    c.engine === "nftables" &&
    c.targets.length > 1 &&
    c.targets.every((t) => !!addressKey(t.ip));
  return {
    ...c,
    hash_seed:
      hash && (c.strategy === "source" || isStable(c.strategy))
        ? c.hash_seed
        : undefined,
    hash_swap: hash && isStable(c.strategy) ? c.hash_swap : undefined,
    targets: c.targets.map((t) =>
      t.return_at &&
      (t.maintenance !== "drain" ||
        c.protocol === "udp" ||
        c.engine !== "nftables" ||
        !!c.destination_group ||
        (t.port_last ?? t.port) > t.port)
        ? { ...t, return_at: undefined }
        : t,
    ),
  };
}

export function eligible(row: Connection) {
  const nft = row.engine === "nftables";
  const usable =
    row.enabled &&
    (nft || row.engine === "iptables") &&
    row.targets.every((t) => !!addressKey(t.ip));
  const pool = usable && nft && row.targets.length > 1;
  const hash = pool && (row.strategy === "source" || isStable(row.strategy));
  const independent = pool && !row.destination_group;
  return {
    reset: usable && /^\d+$/.test(row.ports),
    maintain: independent,
    rehash: hash && preferredTargets(row.targets).length > 1,
    rotate:
      independent &&
      row.strategy === "source" &&
      row.targets.every(
        (t) =>
          !t.maintenance && !t.backup && t.weight === row.targets[0].weight,
      ) &&
      new Set(row.targets.map((t) => addressKey(t.ip))).size ===
        row.targets.length,
    timed:
      independent &&
      row.protocol !== "udp" &&
      !row.targets.some((t) => t.return_at),
    pause:
      independent &&
      row.targets.every((t) => !t.port_last || t.port_last === t.port),
  };
}

export function preview(
  row: Connection,
  kind: Kind,
  index: number,
  swap: number,
) {
  if (kind === "rehash" || kind === "reset") return;
  const next = { ...row, targets: row.targets.slice() };
  if (kind === "swap") next.hash_swap = swap;
  else if (kind === "rotate") next.targets.push(next.targets.shift()!);
  else
    next.targets[index - 1] = {
      ...next.targets[index - 1],
      maintenance: kind === "resume" ? undefined : kind,
    };
  return movement(row, next);
}

// Compare the same key on both sides. A new seed makes hash positions
// independent, so use a separately labelled expectation in that case.
export function movement(row: Connection, next: Connection) {
  if (
    row.strategy !== next.strategy ||
    row.engine !== "nftables" ||
    next.engine !== "nftables" ||
    row.bind.includes(":") !== next.bind.includes(":") ||
    (row.hash_seed ?? 0) !== (next.hash_seed ?? 0)
  )
    return;
  if (isStable(row.strategy)) {
    const result = distribution(next, row);
    if (result?.changed === undefined) return;
    return {
      flows: result.changed / buckets,
      ip: (result.changedIPs ?? result.changed) / buckets,
    };
  }
  if (
    row.strategy !== "source" ||
    [row, next].some((c) =>
      c.targets.some(
        (t) => !addressKey(t.ip) || !Number.isInteger(t.weight) || t.weight < 1,
      ),
    )
  )
    return;
  const old = intervals(preferredTargets(row.targets)),
    updated = intervals(preferredTargets(next.targets));
  if (!old.size || !updated.size) return;
  let same = 0,
    sameIP = 0;
  for (const [t, a] of old)
    for (const [u, b] of updated) {
      if (addressKey(t.ip) !== addressKey(u.ip)) continue;
      const overlap = Math.max(
        0,
        Math.min(a.end, b.end) - Math.max(a.start, b.start),
      );
      sameIP += overlap;
      if (address({ ...t, ip: "" }, row) === address({ ...u, ip: "" }, next))
        same += overlap;
    }
  return { flows: 1 - same / 2 ** 32, ip: 1 - sameIP / 2 ** 32 };
}

export function estimate(row: Connection) {
  const active = preferredTargets(row.targets);
  const slots = isStable(row.strategy)
    ? distribution(row)?.shares
    : active.map((t) => t.weight);
  if (!slots) return;
  const sum = slots.reduce((n, v) => n + v, 0);
  return 1 - slots.reduce((n, v) => n + (v / sum) ** 2, 0);
}
export function tracked(
  row: Connection,
  counts: Record<string, [number, number]> | undefined,
  index: number,
  protocol: string,
) {
  const items = index ? [row.targets[index - 1]] : row.targets;
  let total = 0;
  for (const item of items) {
    const pair = counts?.[address(item)];
    if (!pair) return;
    total +=
      (protocol === "udp" ? 0 : pair[0]) + (protocol === "tcp" ? 0 : pair[1]);
  }
  return total;
}
