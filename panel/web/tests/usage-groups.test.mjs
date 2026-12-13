import test from "node:test";
import assert from "node:assert/strict";
import { trafficResources } from "../src/features/traffic/resources.ts";
import {
  inState,
  matchesQuery,
  rowsTotal,
  sortRows,
  stateCounts,
  usageRows,
  usageSorts,
} from "../src/features/traffic/usage-row.ts";
import {
  orderableKinds,
  usageGroupings,
  usageSections,
} from "../src/features/traffic/usage-groups.ts";

const forward = (id, name, ip, enabled = true) => ({
  id,
  name,
  engine: "haproxy",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  strategy: "single",
  enabled,
  targets: [{ ip, port: 443, weight: 1 }],
});
const gre = (id, remote, status = "active") => ({
  id,
  name: id,
  engine: "gre",
  interface: `i-${id}`,
  local: "198.51.100.1",
  remote,
  address: id === "G1" ? "10.0.1.1/30" : "10.0.2.1/30",
  inner: id === "G1" ? "10.0.1.0" : "10.0.2.0",
  status,
});
const inventory = {
  host: { addresses: ["198.51.100.1"] },
  connections: [
    forward("F1", "Web 10", "10.0.1.2"),
    forward("F2", "Web 2", "203.0.113.20", false),
  ],
  resources: [
    gre("G1", "203.0.113.9"),
    gre("G2", "203.0.113.30", "inactive"),
    { id: "R1", name: "Back", engine: "backhaul", role: "entrance", port: 8880, status: "active" },
    { id: "R2", name: "Client", engine: "frp", role: "exit", status: "active" },
  ],
};
const counter = (received, sent, updated = "2026-12-01T00:00:00Z") => ({
  received,
  sent,
  base_received: 0,
  base_sent: 0,
  updated,
});
const metrics = {
  counters: {
    F1: counter(60, 40),
    F2: counter(10, 0),
    G1: counter(70, 50),
    OLD: counter(5, 1, "2026-11-01T00:00:00Z"),
    NEW: counter(2, 1, "2026-11-20T00:00:00Z"),
  },
  policies: {
    F1: { label: "Ali", limit: 1000 },
    F2: { label: "Sara", limit: 20 },
    OLD: { label: "Ali" },
  },
  known: { OLD: { name: "Old web", engine: "haproxy", port: "2096" } },
};
const rows = usageRows(trafficResources(inventory), metrics);
const ids = (list) => list.map((r) => r.id);
const shape = (grouping) =>
  usageSections(rows, grouping, inventory).map((s) => [
    s.key,
    ids(s.head),
    ids(s.rows),
  ]);

test("rows keep the list order, then what was removed, last seen first", () => {
  assert.deepEqual(ids(rows), ["F1", "F2", "G1", "G2", "R1", "NEW", "OLD"]);
  assert.deepEqual(
    rows.map((r) => r.state),
    ["on", "off", "on", "off", "on", "removed", "removed"],
  );
});

test("a removed connection keeps its name, port and customer when they were recorded", () => {
  const [unknown, old] = rows.slice(-2);
  assert.deepEqual(
    [old.name, old.engine, old.port, old.policy.label],
    ["Old web", "haproxy", "2096", "Ali"],
  );
  assert.deepEqual([unknown.name, unknown.engine], ["NEW", "archived"]);
});

test("the list works before any usage was recorded", () => {
  const fresh = usageRows(trafficResources(inventory));
  assert.equal(fresh.length, 5);
  assert.equal(rowsTotal(fresh), 0);
});

test("removed rows have their own filter", () => {
  assert.deepEqual(stateCounts(rows), { all: 5, on: 3, off: 2, removed: 2 });
  for (const filter of ["all", "on", "off", "removed"])
    assert.equal(
      rows.filter((r) => inState(r, filter)).length,
      stateCounts(rows)[filter],
    );
});

test("search reads name, port, customer and id", () => {
  const find = (q) => ids(rows.filter((r) => matchesQuery(r, q)));
  assert.deepEqual(find(" ALI "), ["F1", "OLD"]);
  assert.deepEqual(find("8880"), ["R1"]);
  assert.deepEqual(find("old w"), ["OLD"]);
  assert.equal(find("").length, rows.length);
});

test("sorting never touches the saved order", () => {
  const before = ids(rows);
  assert.deepEqual(ids(sortRows(rows, "custom")), before);
  assert.deepEqual(ids(sortRows(rows, "usage")).slice(0, 3), ["G1", "F1", "F2"]);
  assert.deepEqual(ids(sortRows(rows, "quota")).slice(0, 2), ["F2", "F1"]);
  const names = sortRows(rows, "name").map((r) => r.name);
  assert.ok(names.indexOf("Web 2") < names.indexOf("Web 10"));
  assert.equal(usageSorts[0], "custom");
  assert.deepEqual(ids(rows), before);
});

test("a tunnel's bytes are not added to those of its forwards", () => {
  assert.equal(rowsTotal(rows.slice(0, 3)), 110);
  assert.equal(rowsTotal(rows.slice(2, 3)), 120);
});

test("every grouping shows each row once", () => {
  for (const grouping of usageGroupings)
    assert.deepEqual(
      usageSections(rows, grouping, inventory)
        .flatMap((s) => [...ids(s.head), ...ids(s.rows)])
        .sort(),
      ids(rows).sort(),
      grouping,
    );
});

test("rows stand under their kind, state or customer", () => {
  assert.deepEqual(shape("kind"), [
    ["forward", [], ["F1", "F2"]],
    ["gre", [], ["G1", "G2"]],
    ["reverse", [], ["R1"]],
    ["archived", [], ["NEW", "OLD"]],
  ]);
  assert.deepEqual(
    shape("state").map(([key]) => key),
    ["on", "off", "removed"],
  );
  assert.deepEqual(shape("customer"), [
    ["customer:Ali", [], ["F1", "OLD"]],
    ["customer:Sara", [], ["F2"]],
    ["customer:", [], ["G1", "G2", "R1", "NEW"]],
  ]);
  assert.deepEqual(shape("none"), [["all", [], ids(rows)]]);
});

test("an exit server holds its tunnels and the forwards that leave for it", () => {
  const sections = usageSections(rows, "exit", inventory);
  const of = (address) =>
    sections.find((s) => s.title.by === "exit" && s.title.exit.address === address);
  assert.deepEqual([ids(of("203.0.113.9").head), ids(of("203.0.113.9").rows)], [["G1"], ["F1"]]);
  assert.equal(of("203.0.113.9").total, 100);
  assert.deepEqual(ids(of("203.0.113.20").rows), ["F2"]);
  assert.deepEqual(ids(of("203.0.113.30").head), ["G2"]);
});

test("a GRE tunnel leads its forwards and gives the section's total", () => {
  const [first] = usageSections(rows, "route", inventory);
  assert.deepEqual([first.key, ids(first.head), ids(first.rows), first.total], ["G1", ["G1"], ["F1"], 120]);
});

test("only lists with two or more present rows can be reordered", () => {
  assert.deepEqual(orderableKinds(rows), ["forward", "gre"]);
  assert.deepEqual(orderableKinds(rows.filter((r) => r.state === "removed")), []);
});
