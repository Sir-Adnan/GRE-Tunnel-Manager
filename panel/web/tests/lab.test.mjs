import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  LAB_CANDIDATES,
  LAB_GOALS,
  LAB_SETS,
  LAB_WEIGHTS,
  bestLab,
  freeLabPort,
  labAverages,
  labCovered,
  labDirect,
  labDirection,
  labGrade,
  labLane,
  labSecondsLeft,
  labSetOf,
  labStart,
  rankLab,
} from "../src/features/lab/lab-model.ts";

const ok = (node, candidate, metrics = {}) => ({
  node,
  candidate,
  kind: candidate.split(":")[0],
  transport: candidate.split(":")[1],
  protocol: "both",
  state: "done",
  verdict: "ok",
  metrics: {
    upload_mbps: 100,
    download_mbps: 100,
    rtt_ms: 80,
    jitter_ms: 2,
    stability: 0.9,
    loss_percent: 0,
    ...metrics,
  },
});
const names = (ranked) => ranked.map((r) => r.result.candidate);

test("the methods are exactly the Controller's catalog", () => {
  const go = readFileSync(
    new URL("../../internal/nodes/lab.go", import.meta.url),
    "utf8",
  );
  const expected = ["direct", "gre"];
  for (const [, list, engine] of go.matchAll(
    /range \[\]string\{([^}]*)\} \{\s*c\["([a-z]+):"/g,
  ))
    for (const [, transport] of list.matchAll(/"([a-z0-9]+)"/g))
      expected.push(`${engine}:${transport}`);
  assert.equal(expected.length, 28);
  assert.deepEqual([...LAB_CANDIDATES].sort(), expected.sort());
  for (const set of Object.values(LAB_SETS))
    for (const c of set) assert.ok(LAB_CANDIDATES.includes(c), c);
});

test("every goal's weights add up to one", () => {
  for (const goal of LAB_GOALS)
    assert.ok(
      Math.abs(Object.values(LAB_WEIGHTS[goal]).reduce((a, b) => a + b) - 1) <
        1e-9,
      goal,
    );
});

test("the goal decides the order", () => {
  const results = [
    ok("a", "backhaul:tcp", {
      upload_mbps: 400,
      download_mbps: 400,
      rtt_ms: 120,
      cpu_entrance: 60,
    }),
    ok("a", "gre", { upload_mbps: 250, download_mbps: 250, rtt_ms: 70 }),
    ok("a", "gost:tcp", {
      upload_mbps: 60,
      download_mbps: 60,
      rtt_ms: 90,
      stability: 1,
      jitter_ms: 0,
    }),
  ];
  assert.equal(names(rankLab(results, "a", "speed"))[0], "backhaul:tcp");
  assert.equal(names(rankLab(results, "a", "latency"))[0], "gre");
  assert.equal(names(rankLab(results, "a", "stable"))[0], "gost:tcp");
  assert.equal(names(rankLab(results, "a", "light"))[0], "gre");
});

test("a fast download does not hide a throttled upload", () => {
  const results = [
    ok("a", "gost:wss", { upload_mbps: 2, download_mbps: 500 }),
    ok("a", "gre", { upload_mbps: 90, download_mbps: 90 }),
  ];
  assert.equal(names(rankLab(results, "a", "speed"))[0], "gre");
});

test("only working methods get a score", () => {
  const results = [
    { ...ok("a", "gost:quic"), verdict: "unreachable", metrics: {} },
    { ...ok("a", "direct", { upload_mbps: 900 }), verdict: "stalled" },
    {
      ...ok("a", "frp:tcp"),
      state: "pending",
      verdict: undefined,
      metrics: {},
    },
    {
      ...ok("a", "rathole:noise"),
      state: "measuring",
      verdict: undefined,
      metrics: {},
    },
    ok("a", "gre"),
  ];
  const ranked = rankLab(results, "a", "balanced");
  assert.deepEqual(names(ranked), [
    "gre",
    "rathole:noise",
    "direct",
    "frp:tcp",
    "gost:quic",
  ]);
  assert.deepEqual(
    ranked.map((r) => r.score !== undefined),
    [true, false, false, false, false],
  );
  assert.deepEqual(
    rankLab([{ ...ok("a", "gre"), metrics: {} }], "a", "balanced").map((r) =>
      Number.isFinite(r.score),
    ),
    [true],
  );
});

test("the recommendation works on every exit and is never the direct path", () => {
  const results = [
    ok("a", "direct", { upload_mbps: 900, download_mbps: 900 }),
    ok("b", "direct", { upload_mbps: 900, download_mbps: 900 }),
    ok("a", "backhaul:tcp", { upload_mbps: 500, download_mbps: 500 }),
    { ...ok("b", "backhaul:tcp"), verdict: "stalled" },
    ok("a", "gre"),
    ok("b", "gre"),
  ];
  assert.equal(bestLab({ results }, ["a"], "speed").candidate, "backhaul:tcp");
  assert.equal(bestLab({ results }, ["a", "b"], "speed").candidate, "gre");
  assert.equal(
    bestLab({ results: results.slice(0, 2) }, ["a", "b"], "speed"),
    undefined,
  );
  assert.equal(
    labAverages({ results }, ["a", "b"], "speed").at(-1).candidate,
    "backhaul:tcp",
  );
});

test("the direct path is compared with the tunnel", () => {
  const gre = ok("a", "gre");
  assert.equal(
    labDirect(
      { results: [{ ...ok("a", "direct"), verdict: "stalled" }] },
      "a",
      gre,
    ),
    "stalled",
  );
  assert.equal(labDirect({ results: [ok("a", "direct")] }, "a", gre), "enough");
  assert.equal(
    labDirect({ results: [ok("a", "direct", { upload_mbps: 10 })] }, "a", gre),
    undefined,
  );
  assert.equal(labDirect({ results: [gre] }, "a", gre), undefined);
});

test("scores have one grade each", () => {
  assert.deepEqual([100, 85, 84, 70, 69, 50, 49, 0].map(labGrade), [
    "great",
    "great",
    "good",
    "good",
    "fair",
    "fair",
    "weak",
    "weak",
  ]);
});

test("an exit that Stop left out is skipped, not unreachable", () => {
  const skipped = { ...ok("b", "gre"), state: "skipped", verdict: undefined };
  const cut = {
    ...ok("b", "frp:tcp"),
    state: "failed",
    verdict: "failed",
    code: "cancelled",
  };
  const lane = (results) =>
    labLane({ state: "cancelled", results }, "b", "balanced");
  assert.equal(lane([skipped]).state, "skipped");
  assert.equal(lane([cut, skipped]).state, "skipped");
  assert.equal(lane([cut, skipped]).tried, 0);
  assert.equal(lane([ok("b", "gre"), skipped]).state, "ok");
  const dead = { ...cut, code: "unreachable", verdict: "unreachable" };
  assert.equal(lane([dead]).state, "bad");
  // One failed trial before Stop does not condemn the rest.
  assert.equal(lane([dead, skipped]).state, "skipped");
  assert.equal(lane([dead, { ...skipped, state: "pending" }]).state, "pending");
});

test("exits that Stop left untested do not veto a recommendation", () => {
  const results = [
    ok("a", "gre"),
    ok("b", "direct"),
    { ...ok("b", "gre"), state: "skipped", verdict: undefined },
  ];
  assert.deepEqual(labCovered({ nodes: ["a", "b"], results }), ["a"]);
  results.push({ ...ok("b", "frp:tcp"), verdict: "unreachable" });
  assert.deepEqual(labCovered({ nodes: ["a", "b"], results }), ["a", "b"]);
  assert.deepEqual(labCovered({ nodes: ["a", "b"], results: [] }), ["a", "b"]);
});

test("time left follows the trials already done", () => {
  const pending = { ...ok("a", "gre"), state: "pending" };
  assert.equal(labSecondsLeft({ results: [pending, pending] }), 70);
  const done = {
    ...ok("a", "frp:tcp"),
    started: "2026-01-01T00:00:00Z",
    finished: "2026-01-01T00:00:10Z",
  };
  assert.equal(labSecondsLeft({ results: [done, pending, pending] }), 20);
  assert.equal(
    labSecondsLeft({ results: [{ ...done, kind: "direct" }, pending] }),
    35,
  );
});

test("a ready-made set is recognized by its methods", () => {
  assert.equal(labSetOf(new Set(LAB_SETS.quick)), "quick");
  assert.equal(labSetOf(new Set(["gre"])), undefined);
});

test("the test port is one nothing on the entrance listens on", () => {
  const server = (resources, connections = []) => ({
    inventory: { resources, connections },
  });
  assert.equal(freeLabPort(undefined), 7000);
  assert.equal(
    freeLabPort(server([{ role: "entrance", port: 7000, control: 7443 }])),
    8443,
  );
  assert.equal(
    freeLabPort(
      server(
        [],
        [{ engine: "nftables", enabled: true, ports: "443, 6000-7100" }],
      ),
    ),
    7443,
  );
});

test("a method says which side opens the link", () => {
  assert.equal(labDirection("direct"), "out");
  assert.equal(labDirection("gre"), "both");
  for (const c of LAB_CANDIDATES.slice(2)) assert.equal(labDirection(c), "in");
});

test("a lab result starts the form with what it measured", () => {
  assert.deepEqual(labStart(ok("a", "gost:mwss"), 7443), {
    kind: "gost",
    transport: "mwss",
    protocol: "both",
    controlPort: 7443,
  });
  assert.deepEqual(labStart(ok("a", "gre"), 7443), { kind: "gre" });
});
