import test from "node:test";
import assert from "node:assert/strict";
import { exitGroups, pageOfGroups } from "../src/lib/exit-groups.ts";
const c = (id, ...ips) => ({
  id,
  name: id,
  engine: "nftables",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  strategy: "single",
  enabled: true,
  targets: ips.map((ip) => ({ ip, port: 443, weight: 1 })),
});
const tunnel = {
  id: "GRE1",
  engine: "gre",
  name: "to-de",
  local: "198.51.100.1",
  remote: "203.0.113.9",
  address: "10.0.0.1/30",
  inner: "10.0.0.0",
};
const own = ["198.51.100.1"];

test("a destination behind a GRE tunnel belongs to the tunnel's far server", () => {
  const groups = exitGroups(
    [c("A", "10.0.0.2"), c("B", "203.0.113.9")],
    [tunnel],
    own,
  );
  assert.equal(groups.length, 1);
  assert.equal(groups[0].address, "203.0.113.9");
  assert.deepEqual(
    groups[0].items.map((x) => x.id),
    ["A", "B"],
  );
  assert.deepEqual(groups[0].tunnels, ["to-de"]);
});
test("servers come first, then pools, then this server", () => {
  const groups = exitGroups(
    [
      c("L", "127.0.0.1"),
      c("O", "198.51.100.1"),
      c("P", "203.0.113.1", "203.0.113.2"),
      c("S", "203.0.113.1"),
    ],
    [],
    own,
  );
  assert.deepEqual(
    groups.map((g) => [g.kind, g.items.map((x) => x.id)]),
    [
      ["server", ["S"]],
      ["pool", ["P"]],
      ["local", ["L", "O"]],
    ],
  );
});
test("a Node names its server", () => {
  const nodes = [
    {
      id: "n",
      name: "Germany",
      status: "online",
      inventory: { host: { addresses: ["203.0.113.5"] } },
    },
  ];
  assert.equal(
    exitGroups([c("A", "203.0.113.5")], [], own, nodes)[0].name,
    "Germany",
  );
});
test("pages cut groups by rows and lose none", () => {
  const groups = exitGroups(
    [
      c("A", "203.0.113.1"),
      c("B", "203.0.113.1"),
      c("C", "203.0.113.2"),
      c("D", "203.0.113.3"),
    ],
    [],
    own,
  );
  const ids = (from) =>
    pageOfGroups(groups, from, 3).map((p) => p.items.map((x) => x.id));
  assert.deepEqual(ids(0), [["A", "B"], ["C"]]);
  assert.deepEqual(ids(3), [["D"]]);
});
