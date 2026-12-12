import test from "node:test";
import assert from "node:assert/strict";
import {
  mapShown,
  mapWires,
  networkMap,
  pathRate,
} from "../src/features/overview/network-map.ts";
import { packetSeconds } from "../src/lib/packet-flow.ts";

const connection = (id, ips, extra = {}) => ({
  id,
  name: id,
  engine: "nftables",
  enabled: true,
  interface: "any",
  targets: ips.map((ip) => ({ ip, port: 443, weight: 1 })),
  ...extra,
});
const gre = {
  id: "gre-tun-7",
  engine: "gre",
  name: "GRE 7",
  status: "active",
  configured: true,
  interface: "gre-out-7",
  peer: "10.0.7.1",
  remote: "198.51.100.70",
};
const reverse = {
  id: "gtm-backhaul-entrance-ist",
  engine: "backhaul",
  name: "Istanbul",
  role: "entrance",
  status: "active",
  configured: true,
  control: 3080,
};
const build = (extra) =>
  networkMap({
    connections: [],
    resources: [],
    addresses: ["203.0.113.10"],
    toneOf: () => "ok",
    ...extra,
  });

test("every way to a server is a path on that server's card", () => {
  const map = build({
    connections: [
      connection("F1", ["198.51.100.70"]),
      connection("F2", ["198.51.100.70"]),
      connection("F3", ["10.0.7.1"]),
    ],
    resources: [gre],
  });
  assert.equal(map.length, 1);
  assert.equal(map[0].address, "198.51.100.70");
  assert.deepEqual(
    map[0].paths.map((p) => [p.kind, p.connections, p.rates]),
    [
      ["direct", 2, ["F1", "F2"]],
      // The tunnel's own counter covers its riders, so they are not added.
      ["gre", 1, ["gre-tun-7"]],
    ],
  );
});

test("a Node names its server; a reverse tunnel finds it by the live connection", () => {
  const nodes = [
    {
      name: "ist-exit",
      status: "online",
      inventory: { host: { addresses: ["198.51.100.23"] } },
    },
    {
      name: "panel",
      local: true,
      status: "online",
      inventory: { host: { addresses: ["203.0.113.10"] } },
    },
  ];
  const owners = [
    {
      owner: reverse.id,
      status: "up",
      targets: [{ kind: "link", status: "up", peer: "198.51.100.23" }],
      quality: { ping_ms: 60, jitter_ms: 2, loss: 0, checks: 10 },
    },
  ];
  const [server] = build({ resources: [reverse], owners, nodes });
  assert.equal(server.name, "ist-exit");
  assert.equal(server.node, "online");
  assert.equal(server.paths[0].quality.ping_ms, 60);
  const [waiting] = build({ resources: [reverse] });
  assert.equal(waiting.address, undefined);
  assert.equal(waiting.name, "Istanbul");
});

test("pools stay one card, local targets are this server, disabled ones are left out", () => {
  const map = build({
    connections: [
      connection("P", ["198.51.100.61", "198.51.100.62"]),
      connection("L", ["127.0.0.1"]),
      connection("L2", ["127.0.0.5"]),
      connection("X", ["198.51.100.99"], { enabled: false }),
    ],
  });
  assert.equal(map.length, 2);
  assert.equal(map[0].pool, 2);
  assert.equal(map[1].local, true);
  assert.equal(map[1].paths[0].connections, 2);
});

test("a card takes its worst path's tone and problems are never hidden", () => {
  const ids = Array.from({ length: 9 }, (_, i) => `F${i + 1}`);
  const map = build({
    connections: ids.map((id, i) => connection(id, [`198.51.100.${i + 1}`])),
    toneOf: (c) => (c.id === "F9" ? "problem" : "ok"),
  });
  assert.equal(map.at(-1).tone, "problem");
  const shown = mapShown(map, 6);
  assert.equal(shown.length, 6);
  assert.equal(shown.at(-1).name, "198.51.100.9");
  assert.equal(mapShown(map, 20).length, 9);
});

test("a dead tunnel breaks its path even when its riders look fine", () => {
  const [server] = build({
    connections: [connection("F3", ["10.0.7.1"])],
    resources: [gre],
    owners: [{ owner: "gre-tun-7", status: "down", targets: [] }],
  });
  assert.equal(server.paths[0].tone, "problem");
});

test("rates add up, packets move only with real traffic and faster with more", () => {
  assert.equal(pathRate({ rates: ["a"] }, {}), undefined);
  assert.deepEqual(
    pathRate(
      { rates: ["a", "b", "c"] },
      { a: { received: 1, sent: 2 }, b: { received: 3, sent: 4 } },
    ),
    { received: 4, sent: 6 },
  );
  assert.equal(packetSeconds(100), undefined);
  assert.ok(packetSeconds(50e3) > packetSeconds(50e6));
});

test("each wire ends at the middle of its row", () => {
  const map = build({
    connections: [
      connection("F1", ["198.51.100.1"]),
      connection("F2", ["198.51.100.2"]),
    ],
  });
  const { height, wires } = mapWires(map);
  assert.deepEqual(
    wires.map((w) => w.y),
    [4.375, 4.375 + 7],
  );
  assert.equal(height, 13.25);
});
