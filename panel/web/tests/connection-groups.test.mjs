import test from "node:test";
import assert from "node:assert/strict";
import {
  groupCounts,
  groupItems,
  groupOf,
} from "../src/lib/connection-groups.ts";

test("engines map to one kind each", () => {
  for (const engine of ["haproxy", "realm", "nftables", "iptables"])
    assert.equal(groupOf(engine), "forward");
  assert.equal(groupOf("gre"), "gre");
  assert.equal(groupOf("frp"), "reverse");
  assert.equal(groupOf("rathole"), "reverse");
  assert.equal(groupOf("backhaul"), "reverse");
  assert.equal(groupOf("gost"), "reverse");
  assert.equal(groupOf(undefined), "archived");
  assert.equal(groupOf(""), "archived");
  assert.equal(groupOf("archived"), "archived");
});

test("sections follow the fixed order and keep item order", () => {
  const rows = [
    { id: "gre-tun-2", engine: "gre" },
    { id: "F000002", engine: "nftables" },
    { id: "old" },
    { id: "gre-tun-1", engine: "gre" },
    { id: "F000001", engine: "haproxy" },
  ];
  const sections = groupItems(rows, (r) => r.engine);
  assert.deepEqual(
    sections.map((s) => [s.group, s.items.map((r) => r.id)]),
    [
      ["forward", ["F000002", "F000001"]],
      ["gre", ["gre-tun-2", "gre-tun-1"]],
      ["archived", ["old"]],
    ],
  );
});

test("empty input gives no sections and zero counts", () => {
  assert.deepEqual(
    groupItems([], () => "gre"),
    [],
  );
  assert.deepEqual(
    groupCounts([], () => "gre"),
    {
      forward: 0,
      gre: 0,
      reverse: 0,
      archived: 0,
    },
  );
});

test("counts cover every kind", () => {
  const counts = groupCounts(
    ["gre", "frp", "nftables", "realm", undefined],
    (e) => e,
  );
  assert.deepEqual(counts, { forward: 2, gre: 1, reverse: 1, archived: 1 });
});
