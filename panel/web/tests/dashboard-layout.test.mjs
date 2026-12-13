import test from "node:test";
import assert from "node:assert/strict";
import {
  browserLayout,
  dashboardSections,
  defaultLayout,
  isDefaultLayout,
  parseLayout,
  reorderSections,
  sectionsOf,
  showSection,
} from "../src/lib/dashboard-layout.ts";
import {
  loadLimitsValid,
  loadLimitValid,
} from "../src/features/health/load-limits.ts";

test("nothing stored, or damaged, is the default layout", () => {
  for (const saved of [{}, { order: 5 }, { order: [], hidden: "map" }])
    assert.ok(isDefaultLayout(parseLayout(saved)), JSON.stringify(saved));
});

test("unknown and repeated names are dropped; a missing section follows its default neighbour", () => {
  const layout = parseLayout({
    order: ["health", "gone", "figures", "health", "server", "connections"],
    hidden: ["map", "gone", "attention"],
  });
  assert.deepEqual(layout.order, [
    "health",
    "figures",
    "server",
    "attention",
    "map",
    "connections",
  ]);
  // What is wrong can be moved, never hidden.
  assert.deepEqual(layout.hidden, ["map"]);
  assert.equal(new Set(layout.order).size, dashboardSections.length);
});

test("a column moves its own sections and leaves the others in place", () => {
  const side = sectionsOf(defaultLayout, ["side"]);
  assert.deepEqual(side, ["server", "attention", "health"]);
  const next = reorderSections(defaultLayout, side, [
    "health",
    "server",
    "attention",
  ]);
  assert.deepEqual(next.order, [
    "figures",
    "health",
    "server",
    "map",
    "connections",
    "attention",
  ]);
  assert.deepEqual(sectionsOf(next, ["main"]), ["map", "connections"]);
  assert.deepEqual(parseLayout(next), next);
});

test("a layout from an older browser is taken over only when it was changed", () => {
  for (const stored of [null, "", "{", "[]", '"x"', JSON.stringify(defaultLayout)])
    assert.equal(browserLayout(stored), undefined, String(stored));
  const own = showSection(defaultLayout, "map", false);
  assert.deepEqual(browserLayout(JSON.stringify(own)), own);
});

test("hiding is undone by showing", () => {
  const hidden = showSection(
    showSection(defaultLayout, "map", false),
    "map",
    false,
  );
  assert.deepEqual(hidden.hidden, ["map"]);
  assert.equal(isDefaultLayout(hidden), false);
  assert.ok(isDefaultLayout(showSection(hidden, "map", true)));
});

test("server load limits have the server's own bounds", () => {
  assert.ok(loadLimitsValid({ cpu: 90, memory: 0, disk: 50, minutes: 2 }));
  assert.equal(loadLimitValid("cpu", 49), false);
  assert.equal(loadLimitValid("disk", 100), false);
  assert.equal(loadLimitValid("minutes", 0), false);
  assert.equal(loadLimitValid("memory", 80.5), false);
});
