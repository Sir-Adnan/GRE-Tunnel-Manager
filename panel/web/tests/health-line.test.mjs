import test from "node:test";
import assert from "node:assert/strict";
import {
  explainedByLine,
  fullPort,
  lineAdvice,
} from "../src/features/health/line.ts";
import { lossFigures } from "../src/features/diagnose/order.ts";
import { attentionItems } from "../src/lib/attention.ts";

const line = (extra = {}) => ({
  sent: 600,
  trouble: "gateway",
  affected: ["F000001", "F000002"],
  peak_bps: 9.4e8,
  queues: 1,
  cpus: 4,
  ...extra,
});

test("the line explains loss and jitter of the paths it affects, nothing else", () => {
  assert.equal(explainedByLine("F000001", { key: "loss" }, line()), true);
  assert.equal(explainedByLine("F000001", { key: "jitter" }, line()), true);
  assert.equal(explainedByLine("F000001", { key: "refused" }, line()), false);
  assert.equal(explainedByLine("F000003", { key: "loss" }, line()), false);
  assert.equal(
    explainedByLine("F000001", { key: "loss" }, line({ trouble: undefined })),
    false,
  );
  assert.equal(explainedByLine("F000001", { key: "loss" }, undefined), false);
});

test("a port counts as full only near a speed ports are sold in", () => {
  assert.equal(fullPort(9.4e8), 1e9);
  assert.equal(fullPort(9.6e7), 1e8);
  assert.equal(fullPort(6e8), undefined);
  assert.equal(fullPort(undefined), undefined);
});

test("advice follows what was measured and always ends with the provider", () => {
  assert.deepEqual(lineAdvice(line(), { steal_percent: 14 }), [
    "port",
    "steal",
    "queue",
    "split",
    "provider",
  ]);
  assert.deepEqual(
    lineAdvice(line({ peak_bps: 6e8, queues: 4 }), { steal_percent: 1 }),
    ["split", "provider"],
  );
  assert.deepEqual(lineAdvice(line({ peak_bps: 2e7 }), undefined), [
    "provider",
  ]);
});

test("a diagnosis reads its packet counts, and leaves other checks alone", () => {
  const read = (key, detail) => lossFigures({ key, status: "ok", detail });
  assert.deepEqual(read("loss", "0/48 · 1h 9.8%"), {
    lost: "0",
    sent: "48",
    hour: "9.8",
  });
  assert.deepEqual(read("gateway", "192.0.2.254 · 2/10"), {
    address: "192.0.2.254",
    lost: "2",
    sent: "10",
  });
  assert.equal(read("conntrack", "23517/262144"), undefined);
});

test("the server's line is one item in what needs attention", () => {
  const items = attentionItems({
    connections: [],
    resources: [],
    components: [],
    line: { name: "Line", key: "attention_line_gateway" },
  });
  assert.deepEqual(items, [
    { kind: "line", id: "line", name: "Line", detail: "attention_line_gateway" },
  ]);
});
