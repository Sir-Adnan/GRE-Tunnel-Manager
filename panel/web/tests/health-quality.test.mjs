import test from "node:test";
import assert from "node:assert/strict";
import { gradeQuality } from "../src/features/health/quality.ts";
import { dailyPattern } from "../src/features/health/daily.ts";
import { barTime } from "../src/features/health/timeline.ts";

const q = (ping_ms, jitter_ms, loss) => ({ ping_ms, jitter_ms, loss });

test("the worst of ping, jitter and loss decides the grade", () => {
  assert.deepEqual(gradeQuality(q(45, 2, 0)), { grade: "great" });
  assert.deepEqual(gradeQuality(q(120, 2, 0)), {
    grade: "good",
    limit: "ping",
  });
  assert.deepEqual(gradeQuality(q(40, 30, 0)), {
    grade: "fair",
    limit: "jitter",
  });
  assert.deepEqual(gradeQuality(q(40, 2, 8)), { grade: "weak", limit: "loss" });
  // Equal grades name loss first: it is what people feel.
  assert.equal(gradeQuality(q(200, 30, 3)).limit, "loss");
  // Ping alone (a server that drops pings) still earns a grade.
  assert.deepEqual(gradeQuality(q(60, undefined, 0)), { grade: "great" });
  assert.equal(gradeQuality(undefined), undefined);
});

const day = (mean, loss = () => 0) =>
  Array.from({ length: 24 }, (_, h) => ({
    t: "",
    checks: 10,
    mean_ms: mean(h),
    max_ms: null,
    jitter_ms: null,
    loss: loss(h),
  }));

test("busy hours are the longest run above the calm level, across midnight too", () => {
  const evening = dailyPattern(day((h) => (h >= 19 && h < 23 ? 110 : 60)));
  assert.equal(evening.from, 19);
  assert.equal(evening.to, 23);
  assert.equal(evening.extra, 50);
  const night = dailyPattern(day((h) => (h >= 22 || h < 2 ? 140 : 70)));
  assert.equal(night.from, 22);
  assert.equal(night.to, 2);
  const lossy = dailyPattern(
    day(
      () => 60,
      (h) => (h === 20 ? 4 : 0),
    ),
  );
  assert.equal(lossy.from, 20);
  assert.equal(lossy.extra, 0);
  assert.equal(lossy.loss, 4);
});

test("a steady day has no busy hours and too little data has no pattern", () => {
  assert.equal(dailyPattern(day((h) => 60 + (h % 3))).from, undefined);
  assert.equal(dailyPattern(day((h) => (h < 8 ? 60 : null))), undefined);
  assert.equal(dailyPattern(undefined), undefined);
  // Gaps in the day do not end or start a run by themselves.
  const gaps = dailyPattern(
    day((h) => (h === 5 ? null : h >= 18 && h < 20 ? 99 : 50)),
  );
  assert.equal(gaps.from, 18);
});

test("bars of every row start at the same times", () => {
  const now = "2026-12-11T10:20:00Z";
  assert.equal(
    new Date(barTime("24h", now, 24, 23)).toISOString(),
    "2026-12-11T10:00:00.000Z",
  );
  assert.equal(
    new Date(barTime("24h", now, 24, 0)).toISOString(),
    "2026-12-10T11:00:00.000Z",
  );
  assert.equal(
    new Date(barTime("30d", now, 30, 29)).toISOString(),
    "2026-12-11T10:20:00.000Z",
  );
});
