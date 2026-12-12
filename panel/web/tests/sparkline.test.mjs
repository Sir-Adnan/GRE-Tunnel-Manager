import test from "node:test";
import assert from "node:assert/strict";
import {
  minuteSamples,
  mostSamples,
  pushSample,
  sparkArea,
  sparkPath,
  sparkSamples,
} from "../src/lib/sparkline.ts";

test("history keeps the newest samples and skips missing readings", () => {
  let h = [];
  for (let i = 0; i < sparkSamples + 5; i++) h = pushSample(h, i);
  assert.equal(h.length, sparkSamples);
  assert.equal(h[0], 5);
  assert.equal(pushSample(h, null), h);
  assert.equal(pushSample(h, Number.NaN), h);
});

test("a live trend keeps one minute at every pace", () => {
  assert.equal(minuteSamples(1), 60);
  assert.equal(minuteSamples(2), 30);
  assert.equal(minuteSamples(5), 12);
  assert.equal(minuteSamples(15), 8); // too slow for a line otherwise
  assert.equal(minuteSamples(0), mostSamples); // paused: what is there stays
  let h = [];
  for (let i = 0; i < 70; i++) h = pushSample(h, i, minuteSamples(1));
  assert.equal(h.length, 60);
  // A slower pace drops what is older than its minute with the next reading.
  assert.equal(pushSample(h, 70, minuteSamples(5)).length, 12);
});

test("a path needs two points and ends at the right edge", () => {
  assert.equal(sparkPath([], 58, 20), "");
  assert.equal(sparkPath([3], 58, 20), "");
  const path = sparkPath([0, 50, 100], 58, 20, 100);
  assert.match(path, /^M54\.0 19\.0 L56\.0 10\.0 L58\.0 1\.0$/);
});

test("without a fixed maximum the largest value leaves headroom; all zeros stay flat", () => {
  assert.equal(sparkPath([1, 2], 58, 20), "M56.0 11.5 L58.0 4.0");
  assert.equal(sparkPath([0, 0], 58, 20), "M56.0 19.0 L58.0 19.0");
});

test("the area closes the line along the bottom edge", () => {
  assert.equal(sparkArea("", 20), "");
  assert.equal(sparkArea("M54.0 19.0", 20), "");
  assert.equal(
    sparkArea("M56.0 11.5 L58.0 4.0", 20),
    "M56.0 11.5 L58.0 4.0 L58.0 20 L56.0 20 Z",
  );
});

test("a finished series spans the width", () => {
  assert.match(sparkPath([1, 2, 3], 58, 20, 3, 3), /^M0\.0 .* L58\.0 /);
});
