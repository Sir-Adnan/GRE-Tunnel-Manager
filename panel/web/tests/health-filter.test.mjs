import test from "node:test";
import assert from "node:assert/strict";
import { filterOwners, healthCounts, worstFirst } from "../src/features/health/filter.ts";

const owner = (name, status, address = "") => ({
  owner: name.toUpperCase(),
  name,
  status,
  targets: address ? [{ address }] : [],
});
const rows = [
  owner("nl", "up", "10.0.1.1"),
  owner("de", "degraded"),
  owner("fi", "up"),
  owner("tr", "down"),
  owner("fr", "unknown"),
];

test("health rows keep the order they came in and filter by state and text", () => {
  assert.deepEqual(filterOwners(rows, "all").map((o) => o.name), ["nl", "de", "fi", "tr", "fr"]);
  assert.deepEqual(worstFirst(rows).map((o) => o.name), ["tr", "de", "fr", "nl", "fi"]);
  assert.deepEqual(filterOwners(rows, "problems").map((o) => o.name), ["de", "tr"]);
  assert.deepEqual(filterOwners(rows, "up").map((o) => o.name), ["nl", "fi"]);
  assert.deepEqual(filterOwners(rows, "all", "10.0.1").map((o) => o.name), ["nl"]);
  assert.deepEqual(filterOwners(rows, "all", " DE ").map((o) => o.name), ["de"]);
  assert.deepEqual(healthCounts(rows), { all: 5, problems: 2, up: 2 });
});
