import assert from "node:assert/strict";
import test from "node:test";
import {
  validFailback,
  recoverySteps,
} from "../src/features/health/failback.ts";

test("recovery controls preserve immediate return and reject invalid delays", () => {
  for (const seconds of [0, 1, 900]) {
    assert.ok(validFailback({ failback_delay: seconds, flap_guard: false }));
  }
  for (const seconds of [0, -1, 901, Number.NaN, 2.5]) {
    assert.equal(
      validFailback({ failback_delay: seconds, flap_guard: true }),
      false,
    );
  }
});

test("the preview follows the broker's bounded recovery schedule", () => {
  for (const [s, expected] of [
    [60, [60, 120, 240]],
    [300, [300, 600, 900]],
    [900, [900, 900, 900]],
  ]) {
    assert.deepEqual(
      recoverySteps({ failback_delay: s, flap_guard: true }),
      expected,
    );
    assert.deepEqual(recoverySteps({ failback_delay: s, flap_guard: false }), [
      s,
    ]);
  }
});
