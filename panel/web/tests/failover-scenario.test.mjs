import test from "node:test";
import assert from "node:assert/strict";
import { prepareScenario } from "../src/features/connections/pool/scenario.ts";
import { distribution } from "../src/features/connections/form/affinity.ts";
import { poolShares } from "../src/features/connections/pool/analysis.ts";

const targets = Array.from({ length: 8 }, (_, i) => ({
  ip: "192.0.2." + (i + 1),
  port: 43582,
  weight: 1,
}));
const row = {
  engine: "nftables",
  ports: "4902",
  protocol: "both",
  strategy: "source",
  targets,
  bind: "0.0.0.0",
};
const near = (actual, expected) =>
  assert.ok(Math.abs(actual - expected) < 1e-8, actual + " vs " + expected);

test("eight equal German exits: the third outage moves 32.14% of source space and 538 stable buckets", () => {
  const plan = prepareScenario(row);
  const result = plan.project([3]);
  near(result.source, 18 / 56);
  assert.equal(result.lost, 538);
  assert.equal(result.stable, 538 / 4096);
  assert.equal(result.shares[2], 0);
  near(result.shares[0], 1 / 7);
  assert.equal(result.count, 7);
  near(plan.project([1]).source, 0.5);
  near(plan.project([8]).source, 0.5);
  assert.equal(plan.project([]).source, 0);
  assert.equal(plan.project([]).stable, 0);
  assert.deepEqual(plan.project([]).shares, plan.before);
});

test("multiple failures and partial returns agree with the renderer preview for every subset", () => {
  const c = {
    ...row,
    strategy: "stable",
    targets: targets
      .slice(0, 5)
      .map((t, i) => ({ ...t, weight: i + 1, backup: i > 2 })),
  };
  const copy = structuredClone(c);
  const plan = prepareScenario(c);
  for (let mask = 0; mask < 32; mask++) {
    const removed = plan.eligible.filter((i) => mask & (1 << (i - 1)));
    const result = plan.project(removed);
    if (mask === 31) {
      assert.equal(result, undefined);
      continue;
    }
    const preview = distribution(
      { ...c, targets: c.targets.filter((_, i) => !removed.includes(i + 1)) },
      c,
    );
    assert.equal(result.lost, preview.changed);
    near(
      result.shares.reduce((a, b) => a + b),
      1,
    );
    assert.deepEqual(
      result.shares.filter((n) => n > 0).map((n) => n * 4096),
      preview.shares,
    );
    assert.equal(result.backup, (mask & 7) === 7);
  }
  assert.deepEqual(c, copy);
});

test("maintenance stays excluded and a failed standby moves no assignments", () => {
  const c = {
    ...row,
    targets: [
      targets[0],
      { ...targets[1], maintenance: "off" },
      { ...targets[2], maintenance: "drain" },
      { ...targets[3], backup: true },
    ],
  };
  const plan = prepareScenario(c);
  assert.deepEqual(plan.eligible, [1, 4]);
  assert.deepEqual(plan.project([4]).shares, [1, 0, 0, 0]);
  assert.equal(plan.project([4]).lost, 0);
  assert.equal(plan.project([4]).source, 0);
  assert.equal(plan.project([1]).source, 1);
  assert.equal(plan.project([1]).stable, 1);
  assert.deepEqual(plan.project([1]).shares, [0, 0, 0, 1]);
  assert.equal(plan.project([1, 4]), undefined);
});

test("weighted selection mirrors eligible shares, including timed methods", () => {
  for (const strategy of ["random", "roundrobin", "source"]) {
    const c = {
      ...row,
      strategy,
      sticky_seconds: strategy === "source" ? undefined : 120,
      targets: targets.map((t, i) => ({ ...t, weight: i + 1 })),
    };
    const plan = prepareScenario(c);
    const removed = [2, 4, 4, 9, 0];
    const report = plan.project(removed);
    const shares = poolShares(c.targets, removed);
    report.shares.forEach((share, i) => near(share * 100, shares[i].expected));
    assert.equal(report.count, 6);
  }
});

test("IPv6 prefix affinity and mapped ports use the same canonical endpoint streams", () => {
  const c = {
    ...row,
    bind: "::",
    strategy: "stable64",
    port_mode: "map",
    remote_ports: "7000-7002",
    ports: "4902-4904",
    targets: targets.map((t, i) => ({ ...t, ip: "2001:db8::" + (i + 1) })),
  };
  const plan = prepareScenario(c);
  const expected = distribution({ ...c, targets: c.targets.slice(1) }, c);
  assert.equal(plan.project([1]).lost, expected.changed);
  assert.equal(plan.before[0], expected.changed / 4096);
});

test("reject invalid and unsupported inputs instead of reporting a zero change", () => {
  for (const c of [
    { ...row, engine: "iptables" },
    { ...row, resolved: targets },
    { ...row, targets: targets.slice(0, 1) },
    { ...row, targets: [targets[0], { ...targets[0], backup: true }] },
    {
      ...row,
      targets: [targets[0], { ...targets[1], ip: "pool.example.com" }],
    },
    { ...row, targets: targets.map((t) => ({ ...t, maintenance: "off" })) },
    { ...row, targets: Array(33).fill(targets[0]) },
  ])
    assert.equal(prepareScenario(c), undefined);
});

test("stable port failures change endpoints without changing IP, even for unequal weights", () => {
  const c = {
    ...row,
    strategy: "stable",
    targets: [
      { ...targets[0], weight: 4 },
      { ...targets[0], port: 444 },
      targets[1],
    ],
  };
  const plan = prepareScenario(c);
  const outage = plan.project([1]);
  assert.equal(outage.stableIPs, 0);
  assert.equal(outage.stable, plan.before[0]);
  assert.equal(outage.shares[1], plan.before[0] + plan.before[1]);
  assert.equal(outage.shares[2], plan.before[2]);
  assert.equal(plan.project([1, 2]).stableIPs, 1 - plan.before[2]);
  assert.deepEqual(
    poolShares(c.targets, [1], undefined, "stable").map((t) => t.expected),
    [0, 80, 20],
  );
});
