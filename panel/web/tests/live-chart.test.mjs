import test from "node:test";
import assert from "node:assert/strict";
import {
  liveWindow,
  rateTicks,
  sampleAt,
  sampleX,
  share,
} from "../src/features/traffic/live-chart.ts";
import { quotaTone } from "../src/features/traffic/accounting.ts";
import { controlProtocol } from "../src/features/reverse/engines.ts";

test("the window fills from the first samples and grows to a minute", () => {
  assert.equal(liveWindow(2), 3);
  assert.equal(liveWindow(12), 11);
  assert.equal(liveWindow(30), 29);
  assert.equal(sampleX(11, 12), 100);
  assert.equal(sampleX(1, 12), 0);
});
test("speed steps are round in bits and cover the maximum", () => {
  assert.deepEqual(
    rateTicks(24e6).map((v) => v * 8),
    [1e8, 2e8],
  );
  assert.ok(rateTicks(0).at(-1) > 0);
  for (const max of [1, 999, 1e5, 3.3e7])
    assert.ok(rateTicks(max).at(-1) >= max);
});
test("pointing finds the nearest sample and stays inside the record", () => {
  assert.equal(sampleAt(1, 12), 11);
  assert.equal(sampleAt(0, 12), 1);
  assert.equal(sampleAt(0, 2), 0);
});
test("shares", () => {
  assert.equal(share(5, 20), 25);
  assert.equal(share(5, 0), 0);
});
test("a quota warns by level or by pace", () => {
  const now = Date.parse("2026-12-12T00:00:00Z");
  assert.equal(quotaTone({ percent: 50, reached: false }), "ok");
  assert.equal(quotaTone({ percent: 81, reached: false }), "warn");
  assert.equal(
    quotaTone({ percent: 50, reached: false }, "2026-12-14T00:00:00Z", now),
    "warn",
  );
  assert.equal(quotaTone({ percent: 100, reached: true }), "problem");
});
test("a control port is UDP only for UDP transports", () => {
  assert.equal(controlProtocol("frp", "quic"), "udp");
  assert.equal(controlProtocol("gost", "kcp"), "udp");
  assert.equal(controlProtocol("backhaul", "wssmux"), "tcp");
  assert.equal(controlProtocol("rathole", "noise"), "tcp");
});
