import test from "node:test";
import assert from "node:assert/strict";
import {
  sample,
  poolShares,
  poolChange,
  weightHint,
  address,
} from "../src/features/connections/pool/analysis.ts";
import { blocker } from "../src/features/connections/form/checks.ts";
import {
  moveToEngine,
  intentOf,
} from "../src/features/connections/form/engine-change.ts";

const targets = [1, 2, 3].map((i) => ({
  ip: "192.0.2." + i,
  port: 443,
  weight: 2,
  backup: i === 3,
}));
const c = {
  engine: "nftables",
  ports: "4902",
  bind: "0.0.0.0",
  strategy: "random",
  enabled: true,
  protocol: "both",
  sticky_seconds: 300,
  targets,
  options: {},
};
const snapshot = (time) => ({
  owner: "F000001",
  revision: "a",
  epoch: "1-2",
  time: new Date(time * 1000).toISOString(),
  total: 2000,
  destinations: [1000, 1000, 0],
  traffic: targets.map((t, i) => ({
    endpoint: address(t),
    out: i === 0 ? time * 100 : time,
    back: time * 10,
  })),
});
test("rate sampling uses elapsed time, bounds history and drops discontinuities", () => {
  let state = sample({ history: [] }, snapshot(0));
  assert.deepEqual(state.history, []);
  assert.equal(sample(state, snapshot(1)), state);
  for (let i = 1; i <= 410; i++) state = sample(state, snapshot(i * 10));
  assert.equal(state.history.length, 360);
  assert.deepEqual(state.history.at(-1).rates["192.0.2.1:443"], {
    out: 100,
    back: 10,
  });
  const next = snapshot(4110);
  for (const change of [
    { epoch: "3-4" },
    { revision: "b" },
    { owner: "F000002" },
    { total: 0 },
    { traffic: next.traffic.toReversed() },
    { traffic: snapshot(0).traffic },
    snapshot(4140),
  ]) {
    assert.equal(sample(state, { ...next, ...change }).history.length, 0);
  }
  delete next.traffic[0].back;
  assert.equal(
    sample(state, next).history.at(-1).rates["192.0.2.1:443"],
    undefined,
  );
});
test("actual flow and volume shares stay distinct with maintenance and failover", () => {
  const data = snapshot(10);
  const rows = poolShares(targets, [], data);
  assert.deepEqual(
    rows.map((r) => r.actual),
    [50, 50, 0],
  );
  assert.ok(rows[0].share > 80);
  assert.equal(weightHint(rows, 999), undefined);
  assert.deepEqual(weightHint(rows, 2000), { key: "192.0.2.1:443", weight: 1 });
  for (const [excluded, expected] of [
    [[1], [0, 100, 0]],
    [
      [1, 2],
      [0, 0, 100],
    ],
    [
      [1, 2, 3],
      [50, 50, 0],
    ],
  ]) {
    const current = poolShares(targets, excluded, data);
    assert.deepEqual(
      current.map((r) => r.expected),
      expected,
    );
    if (excluded.length < 3) assert.equal(weightHint(current, 2000), undefined);
  }
  const missing = poolShares(
    [{ ...targets[0], maintenance: "off" }, targets[1]],
    [],
  );
  assert.equal(missing[0].share, undefined);
  assert.equal(missing[1].expected, 100);
  assert.equal(missing[1].actual, undefined);
});
test("review distinguishes reordering, drained or removed targets and memory reset", () => {
  assert.equal(poolChange(c, c).changed, false);
  const reordered = poolChange(c, { ...c, targets: targets.toReversed() });
  assert.ok(reordered.reordered);
  assert.equal(reordered.memory, "poolRetain");
  assert.equal(
    poolChange(c, { ...c, targets: targets.slice(0, 2) }).memory,
    "poolReset",
  );
  for (const patch of [
    { ports: "4903" },
    { sticky_seconds: 600 },
    { sticky_capacity: 8192 },
    { targets: targets.slice(1) },
    { strategy: "roundrobin" },
  ])
    assert.equal(poolChange(c, { ...c, ...patch }).memory, "poolReset");
  const change = poolChange(c, {
    ...c,
    targets: [{ ...targets[0], maintenance: "off" }, ...targets.slice(1)],
  });
  assert.equal(change.memory, "poolRetain");
  assert.equal(change.modified.length, 1);
  assert.ok(change.disruptive);
  assert.equal(
    address({ ip: "2001:db8::2", port: 443, port_last: 445 }),
    "[2001:db8::2]:443-445",
  );
});
test("timed memory accepts bounded capacities and clears them on engine changes", () => {
  for (const n of [8192, 32768, 65536, 131072, 262144])
    assert.equal(blocker({ ...c, sticky_capacity: n }), undefined);
  for (const n of [-1, 0, 50000, 262145])
    assert.equal(
      blocker({ ...c, sticky_capacity: n }).message,
      "nftPolicyInvalid",
    );
  const current = { ...c, sticky_capacity: 32768 };
  const moved = moveToEngine(
    current,
    { id: "realm", protocols: ["tcp"], strategies: ["single", "roundrobin"] },
    { intent: intentOf(c), defaults: {}, existing: true },
  );
  assert.equal(moved.sticky_capacity, undefined);
  assert.equal(moved.sticky_seconds, undefined);
});
