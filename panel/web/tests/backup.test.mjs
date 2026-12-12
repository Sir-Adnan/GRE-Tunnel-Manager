import { test } from "node:test";
import assert from "node:assert/strict";
import {
  maxBackupBytes,
  migrationValues,
  proposedValues,
  restoreStages,
  restoreTally,
  unresolved,
} from "../src/features/backups/contract.ts";

const step = (kind, state, name = "") => ({
  id: `${kind}-${name || state}`,
  kind,
  state,
  name,
});

test("migration drops blank/unchanged fields and trims replacements", () => {
  assert.deepEqual(
    migrationValues({ "192.0.2.1": " 192.0.2.2 ", "::1": "", eth0: "eth0" }),
    { "192.0.2.1": "192.0.2.2" },
  );
  assert.equal(maxBackupBytes, 28 * 1024 * 1024);
});

test("proposals fill only what this server does not have", () => {
  const items = [
    { value: "192.0.2.10", here: false, suggest: "203.0.113.20" },
    { value: "192.0.2.11", here: true, suggest: "203.0.113.20" },
    { value: "2001:db8::1", here: false },
  ];
  const values = proposedValues(items);
  assert.deepEqual(values, { "192.0.2.10": "203.0.113.20" });
  assert.deepEqual(unresolved(items, values), ["2001:db8::1"]);
  assert.deepEqual(unresolved(items, { ...values, "2001:db8::1": " " }), [
    "2001:db8::1",
  ]);
});

test("restore stages keep the server's order and take the state that needs attention", () => {
  const stages = restoreStages({
    steps: [
      step("forward", "waiting", "b"),
      step("gre", "ok", "a"),
      step("gre", "failed", "b"),
      step("save", "ok"),
      step("reverse", "off", "c"),
      step("forward", "running", "a"),
    ],
  });
  assert.deepEqual(
    stages.map((s) => [s.kind, s.state, s.done]),
    [
      ["save", "ok", 1],
      ["gre", "failed", 1],
      ["reverse", "off", 0],
      ["forward", "running", 0],
    ],
  );
});

test("items left off by choice do not hold the progress back", () => {
  const run = {
    ended: "now",
    steps: [
      step("save", "ok"),
      step("gre", "failed", "a"),
      step("reverse", "off", "b"),
      step("forward", "paused", "c"),
    ],
  };
  const tally = restoreTally(run);
  assert.deepEqual(
    [
      tally.total,
      tally.ok,
      tally.failed,
      tally.paused,
      tally.off,
      tally.percent,
      tally.running,
    ],
    [3, 1, 1, 1, 1, 100, false],
  );
  assert.equal(restoreTally({ ...run, ended: undefined }).running, true);
  assert.equal(restoreTally({ steps: [] }).running, false);
});
