import assert from "node:assert/strict";
import test from "node:test";
import {
  failoverSchedule,
  protectionOf,
} from "../src/features/connections/protection.ts";

const settings = {
  enabled: true,
  interval: 30,
  failover_interval: 5,
  fail_threshold: 3,
  recover_threshold: 2,
  failover: ["F000001"],
};
const draft = protectionOf(settings, "F000001");

test("kernel failover shows destination cadence and both thresholds", () => {
  assert.deepEqual(failoverSchedule(settings, draft, true), {
    interval: 5,
    failures: 3,
    successes: 2,
  });
  const custom = {
    ...settings,
    interval: 10,
    failover_interval: 20,
    fail_threshold: 1,
    recover_threshold: 4,
  };
  assert.deepEqual(failoverSchedule(custom, draft, true), {
    interval: 10,
    failures: 1,
    successes: 4,
  });
});

test("only show the schedule when the draft will enable failover", () => {
  const off = { ...settings, enabled: false };
  assert.equal(failoverSchedule(undefined, draft, true), undefined);
  assert.equal(failoverSchedule(settings, draft, false), undefined);
  assert.equal(failoverSchedule(settings, draft), undefined);
  assert.equal(failoverSchedule(off, draft, true), undefined);
  assert.ok(failoverSchedule(off, { ...draft, enable_health: true }, true));
  for (const key of ["monitor", "failover"]) {
    assert.equal(
      failoverSchedule(settings, { ...draft, [key]: false }, true),
      undefined,
    );
  }
});
