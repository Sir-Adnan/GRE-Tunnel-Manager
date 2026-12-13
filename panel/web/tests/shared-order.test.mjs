import test from "node:test";
import assert from "node:assert/strict";
import { inventoryIds, orderInventory } from "../src/lib/order-list.ts";
import { exitGroups } from "../src/lib/exit-groups.ts";
import { networkMap } from "../src/features/overview/network-map.ts";

const connection = (id, ip, enabled = true) => ({
  id,
  name: id,
  engine: "nftables",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  strategy: "single",
  interface: "any",
  enabled,
  targets: [{ ip, port: 443, weight: 1 }],
});
const tunnel = (n, engine = "gre") => ({
  id: engine === "gre" ? `gre-tun-${n}` : `gtm-${engine}-entrance-${n}`,
  name: `${engine} ${n}`,
  engine,
  status: "active",
  configured: true,
  ...(engine === "gre" && { remote: `198.51.100.${n}`, inner: `10.0.${n}.0` }),
});
const inventory = {
  host: { hostname: "x" },
  connections: [
    connection("A", "203.0.113.1"),
    connection("B", "203.0.113.2"),
    connection("C", "203.0.113.3"),
  ],
  resources: [tunnel(1), tunnel(2), tunnel(1, "frp"), tunnel(2, "frp")],
};

test("without a saved order the inventory is untouched", () => {
  assert.equal(orderInventory(inventory, {}), inventory);
  assert.equal(orderInventory(inventory, { connections: [] }), inventory);
});

test("each kind follows its own list; new items go last, removed ones are ignored", () => {
  const ordered = orderInventory(inventory, {
    connections: ["C", "gone", "A"],
    gre: ["gre-tun-2", "gre-tun-1"],
    reverse: ["gtm-frp-entrance-2"],
  });
  assert.deepEqual(inventoryIds(ordered), [
    "C",
    "A",
    "B",
    "gre-tun-2",
    "gre-tun-1",
    "gtm-frp-entrance-2",
    "gtm-frp-entrance-1",
  ]);
  assert.equal(ordered.host, inventory.host);
  assert.equal(inventory.connections[0].id, "A");
});

test("exit servers and the network map follow the list", () => {
  const { connections } = orderInventory(inventory, {
    connections: ["C", "A", "B"],
  });
  const wanted = ["203.0.113.3", "203.0.113.1", "203.0.113.2"];
  assert.deepEqual(
    exitGroups(connections, [], []).map((g) => g.key),
    wanted,
  );
  const map = (list, resources = []) =>
    networkMap({
      connections: list,
      resources,
      addresses: [],
      toneOf: () => "ok",
    }).map((s) => s.key);
  assert.deepEqual(map(connections), wanted);
  // A tunnel nobody uses comes after the servers of the list.
  assert.deepEqual(map(connections, [tunnel(7)]), [...wanted, "198.51.100.7"]);
});

test("turning a connection off does not move its server on the map", () => {
  const list = (on) => [
    connection("A", "203.0.113.1", on),
    connection("B", "203.0.113.2"),
    connection("C", "203.0.113.1"),
  ];
  const map = (on) =>
    networkMap({
      connections: list(on),
      resources: [],
      addresses: [],
      toneOf: () => "ok",
    }).map((s) => s.key);
  assert.deepEqual(map(true), ["203.0.113.1", "203.0.113.2"]);
  assert.deepEqual(map(false), map(true));
});
