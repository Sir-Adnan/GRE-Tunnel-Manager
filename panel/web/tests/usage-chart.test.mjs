import test from "node:test";
import assert from "node:assert/strict";
import {
  byteTicks,
  daysUntil,
  gib,
  seriesSlots,
  usageChart,
  usageCost,
  usageDirections,
  usageTotals,
} from "../src/features/traffic/usage-chart.ts";
import { customers } from "../src/features/traffic/customers.ts";
const view = {
  range: "day",
  step: 3600,
  end: 7200,
  times: [0, 3600],
  series: {
    A: [
      [10, 5],
      [20, 5],
    ],
    B: [
      [1, 1],
      [0, 0],
    ],
    G: [
      [99, 99],
      [0, 0],
    ],
  },
  previous: { A: [10, 10] },
  retention: 720,
  spikes: [],
};
const gre = new Set(["G"]);

test("totals rank connections and leave GRE out", () => {
  assert.deepEqual(
    usageTotals(view, gre).map((r) => [r.id, r.total]),
    [
      ["A", 40],
      ["B", 2],
    ],
  );
});
test("a connection keeps its color when the ranking changes", () => {
  const first = seriesSlots({}, ["A", "B", "C"]);
  assert.deepEqual(first, { A: 1, B: 2, C: 3 });
  assert.deepEqual(seriesSlots(first, ["C", "D", "A"]), { C: 3, A: 1, D: 2 });
  assert.equal(Object.keys(seriesSlots({}, [..."ABCDEFGH"])).length, 6);
});
test("columns add up and what has no color becomes Other", () => {
  const chart = usageChart(view, gre, { A: 1 });
  assert.equal(chart.total, 42);
  assert.deepEqual(
    chart.series.map((s) => [s.id, s.slot]),
    [
      ["A", 1],
      ["other", 0],
    ],
  );
  assert.deepEqual(
    chart.columns.map((c) => c.total),
    [17, 25],
  );
  for (const column of chart.columns)
    assert.equal(
      column.parts.reduce((a, b) => a + b, 0),
      column.total,
    );
  assert.equal(usageChart(view, gre, { A: 1 }, "A").total, 40);
});
test("axis steps are round in their unit and cover the maximum", () => {
  assert.deepEqual(byteTicks(0), []);
  const ticks = byteTicks(2.4 * gib);
  assert.equal(ticks[0] % gib, 0);
  assert.ok(ticks.at(-1) >= 2.4 * gib);
});
test("days and cost", () => {
  assert.equal(daysUntil(new Date(3 * 864e5).toISOString(), 0), 3);
  assert.equal(usageCost(10 * gib, 0.02), 0.2);
});
test("customers add their connections; unlabelled ones close the list and GRE is left out", () => {
  const counter = (n) => ({
    received: n,
    sent: 0,
    baseline_received: 0,
    baseline_sent: 0,
  });
  const list = customers(
    [
      { id: "A", name: "a", port: "1", engine: "realm" },
      { id: "B", name: "b", port: "2", engine: "realm" },
      { id: "G", name: "g", port: "", engine: "gre" },
      { id: "C", name: "c", port: "3", engine: "realm" },
    ],
    {
      counters: {
        A: counter(50),
        B: counter(100),
        C: counter(7),
        G: counter(9),
      },
      policies: {
        A: { label: "Ali", limit: 100, direction: "total" },
        B: { label: "Ali ", limit: 0, direction: "total" },
      },
    },
    view,
  );
  assert.deepEqual(
    list.map((c) => [c.label, c.items.map((i) => i.id), c.range, c.cycle]),
    [
      ["Ali", ["A", "B"], 42, 150],
      ["", ["C"], 0, 7],
    ],
  );
  assert.equal(list[0].percent, 50);
});

test("one connection's chart has its two directions as series", () => {
  const model = usageDirections(view, "A");
  assert.deepEqual(
    model.series.map((s) => [s.id, s.slot, s.total]),
    [
      ["received", "received", 30],
      ["sent", "sent", 10],
    ],
  );
  assert.deepEqual(model.columns[1].parts, [20, 5]);
  assert.equal(model.total, 40);
  assert.equal(model.series[0].share, 0.75);
  const empty = usageDirections(view, "gone");
  assert.equal(empty.total, 0);
  assert.equal(empty.series[0].share, 0);
});
