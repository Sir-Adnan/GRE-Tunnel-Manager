import type { Connection, Target } from "../../../lib/api";
import { preferredTargets } from "../nft-policy.ts";
import { parseSpan, targetPorts } from "../../../lib/ports.ts";

// Mirrors src/affinity.sh. No IP samples, network requests or user data.
export const buckets = 4096;
export const isStable = (s: string) => s === "stable" || s === "stable64";

export function addressKey(ip: string) {
  if (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) &&
    ip.split(".").every((s) => String(Number(s)) === s && Number(s) <= 255)
  )
    return ip;
  if (!ip.includes(":") || !/^[a-f0-9:]+$/i.test(ip)) return;
  const [left, right, extra] = ip.toLowerCase().split("::");
  if (extra !== undefined) return;
  const parts = left ? left.split(":") : [];
  if (right !== undefined) {
    const end = right ? right.split(":") : [];
    const missing = 8 - parts.length - end.length;
    if (missing < 1) return;
    parts.push(...Array<string>(missing).fill("0"), ...end);
  }
  if (parts.length === 8 && parts.every((s) => /^[a-f0-9]{1,4}$/.test(s)))
    return parts.map((s) => s.padStart(4, "0")).join("");
}

function stream(key: string, weight: number) {
  let a = 17,
    b = 71;
  for (const char of key) {
    const c = "0123456789abcdef./".indexOf(char) + 1;
    a = (a * a + c + 101) % 67108859;
    b = (b * b + c + 239) % 67108859;
  }
  a++;
  b++;
  return {
    key,
    weight,
    score() {
      a = (40014 * a) % 2147483563;
      b = (40692 * b) % 2147483399;
      const z = a - b;
      return -Math.log((z < 1 ? z + 2147483562 : z) / 2147483563) / weight;
    },
  };
}

// Use the highest configured weight in this role even when that port
// is draining. The live ports divide this fixed IP share by weight.
function hostWeights(targets: Target[], backup: boolean) {
  const result = new Map<string, number>();
  for (const t of targets) {
    if (!!t.backup !== backup) continue;
    const ip = addressKey(t.ip) ?? t.ip;
    result.set(ip, Math.max(t.weight, result.get(ip) ?? 0));
  }
  return result;
}

export function selectionShares(
  targets: Target[],
  active: Target[],
  strategy: string,
) {
  const stable = isStable(strategy);
  const weights = stable
    ? hostWeights(targets, !!active[0]?.backup)
    : undefined;
  const totals = new Map<string, number>();
  for (const t of active) {
    const ip = stable ? (addressKey(t.ip) ?? t.ip) : "";
    totals.set(ip, (totals.get(ip) ?? 0) + t.weight);
  }
  let sum = 0;
  for (const ip of totals.keys()) sum += weights?.get(ip) ?? 1;
  return active.map((t) => {
    const ip = stable ? (addressKey(t.ip) ?? t.ip) : "";
    return (((weights?.get(ip) ?? 1) / sum) * t.weight) / totals.get(ip)!;
  });
}

function candidates(c: Connection, eligible = preferredTargets(c.targets)) {
  if (c.engine !== "nftables" || c.targets.length > 32) return;
  const weights = hostWeights(c.targets, !!eligible[0]?.backup);
  const pool = [];
  const seen = new Set<string>();
  for (const t of c.targets) {
    const ip = addressKey(t.ip);
    const ports = parseSpan(
      c.port_mode === "same"
        ? c.ports
        : c.port_mode === "map"
          ? c.remote_ports || ""
          : targetPorts(t),
    );
    if (
      !ip ||
      !ports ||
      !Number.isInteger(t.weight) ||
      t.weight < 1 ||
      t.weight > 256
    )
      return;
    const key = ip + "/" + ports.first + "/" + ports.last;
    if (seen.has(key)) return;
    seen.add(key);
    if (eligible.includes(t))
      pool.push({ ...stream(key, t.weight), ip, hostWeight: weights.get(ip)! });
  }
  return pool.length ? pool : undefined;
}

export const supportsDistribution = (row: Connection) => !!candidates(row);

type Pool = NonNullable<ReturnType<typeof candidates>>;

function winner<T extends ReturnType<typeof stream>>(pool: T[]) {
  let low = Infinity,
    best = pool[0];
  for (const item of pool) {
    const score = item.score();
    if (score < low || (score === low && item.key < best.key)) {
      low = score;
      best = item;
    }
  }
  return best;
}

function owners(pool: Pool, swap = 0) {
  const grouped = new Map<string, Pool>();
  for (const item of pool) {
    const ports = grouped.get(item.ip) ?? [];
    ports.push(item);
    grouped.set(item.ip, ports);
  }
  const hosts = [...grouped].map(([ip, ports]) => ({
    ...stream(ip + "/0/0", ports[0].hostWeight),
    ports,
    port: ports[0],
  }));
  const result: Pool = [];
  for (let i = 0; i < buckets; i++) {
    for (const host of hosts)
      if (host.ports.length > 1) host.port = winner(host.ports);
    result.push(winner(hosts).port);
  }
  for (let i = 0; i < swap; i++) {
    const j = i + buckets / 2;
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

// Compute once when the slider opens. Each exchanged pair contributes
// either two changed slots or none, even with several ports on one IP.
export function rotationPreview(row: Connection) {
  const pool = candidates(row);
  if (!pool || !isStable(row.strategy)) return;
  const slots = owners(pool),
    half = buckets / 2;
  const flow = new Uint16Array(half + 1),
    ip = new Uint16Array(half + 1);
  for (let i = 0; i < half; i++) {
    flow[i + 1] = flow[i] + (slots[i].key === slots[i + half].key ? 0 : 2);
    ip[i + 1] = ip[i] + (slots[i].ip === slots[i + half].ip ? 0 : 2);
  }
  const from = row.hash_swap ?? 0;
  return (to: number) => ({
    flows: Math.abs(flow[from] - flow[to]) / buckets,
    ip: Math.abs(ip[from] - ip[to]) / buckets,
  });
}

// Legacy jhash partitions the same 32-bit hash space into weighted intervals.
// Intersect these with the new buckets without predicting actual source IPs.
function migration(pool: Pool, next: Pool, byIP = false) {
  const total = pool.reduce((n, item) => n + item.weight, 0);
  let offset = 0,
    same = 0;
  for (const { key, weight, ip } of pool) {
    const from = (offset * buckets) / total,
      to = ((offset + weight) * buckets) / total;
    for (let i = Math.floor(from); i < to; i++)
      if (byIP ? next[i].ip === ip : next[i].key === key)
        same += Math.min(to, i + 1) - Math.max(from, i);
    offset += weight;
  }
  return buckets - same;
}

export function distribution(
  value: Connection,
  before?: Connection,
  active?: Target[],
) {
  if (
    !isStable(value.strategy) &&
    !(value.strategy === "single" && before && isStable(before.strategy))
  )
    return;
  const pool = candidates(value, active);
  if (!pool) return;
  const next = owners(pool, value.hash_swap);
  const counts = new Map<string, number>();
  for (const { key } of next) counts.set(key, (counts.get(key) ?? 0) + 1);
  const shares = pool.map((item) => counts.get(item.key) ?? 0);
  let changed: number | undefined, changedIPs: number | undefined;
  const old = before && candidates(before);
  if (
    before &&
    old &&
    (before.hash_seed ?? 0) === (value.hash_seed ?? 0) &&
    before.bind.includes(":") === value.bind.includes(":")
  ) {
    if (
      before.strategy === value.strategy ||
      old.length === 1 ||
      (pool.length === 1 && isStable(before.strategy))
    ) {
      const prior = owners(old, before.hash_swap);
      changed = next.reduce(
        (n, item, i) => n + Number(prior[i].key !== item.key),
        0,
      );
      changedIPs = next.reduce(
        (n, item, i) => n + Number(prior[i].ip !== item.ip),
        0,
      );
    } else if (before.strategy === "source" && value.strategy === "stable") {
      changed = migration(old, next);
      changedIPs = migration(old, next, true);
    }
  }
  return { shares, changed, changedIPs };
}
