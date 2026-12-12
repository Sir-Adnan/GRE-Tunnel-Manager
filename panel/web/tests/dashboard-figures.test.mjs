import assert from "node:assert/strict";
import { test } from "node:test";
import {
  hourlyMean,
  issueTone,
  loadTone,
} from "../src/features/overview/figures.ts";

test("hourlyMean averages only the paths measured in an hour", () => {
  const hours = (first, rest = 100) => [first, ...Array(23).fill(rest)];
  const mean = hourlyMean([
    { hours: hours(50) },
    { hours: hours(100) },
    { hours: hours(null, null) },
  ]);
  assert.equal(mean.length, 24);
  assert.equal(mean[0], 75);
  assert.equal(mean[1], 100);
  assert.deepEqual(hourlyMean([]), Array(24).fill(null));
});

test("loadTone warns from 80 % and calls 92 % a problem", () => {
  assert.equal(loadTone(undefined), undefined);
  assert.equal(loadTone(null), undefined);
  assert.equal(loadTone(0), "ok");
  assert.equal(loadTone(79.9), "ok");
  assert.equal(loadTone(80), "warn");
  assert.equal(loadTone(92), "problem");
});

test("only a path that still answers is a warning", () => {
  assert.equal(issueTone({ kind: "health", detail: "degraded" }), "warn");
  assert.equal(issueTone({ kind: "health", detail: "down" }), "problem");
  assert.equal(issueTone({ kind: "engine", detail: "realm" }), "problem");
});
