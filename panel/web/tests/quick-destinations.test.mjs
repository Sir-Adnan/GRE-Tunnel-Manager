import test from "node:test";
import assert from "node:assert/strict";
import {
  quickDestinations,
  toggleDestination,
} from "../src/features/connections/form/quick-destinations.ts";

const target = (ip, port = 443, over = {}) => ({
  ip,
  port,
  weight: 1,
  ...over,
});
const inventory = {
  resources: [
    {
      id: "gre-tun-3",
      engine: "gre",
      name: "Germany",
      peer: "10.0.3.1",
      status: "active",
    },
    {
      id: "gre-tun-4",
      engine: "gre",
      name: "",
      peer: "10.0.4.1",
      status: "inactive",
    },
    { id: "gtm-gost-entrance-a", engine: "gost", name: "a", status: "active" },
  ],
  connections: [
    { targets: [target("198.51.100.7", 8443), target("10.0.3.1", 2053)] },
    { targets: [target("198.51.100.7", 8443)] },
    {
      targets: [
        target("198.51.100.7", 80),
        target("exit.example.com", 2000, { port_last: 2100 }),
      ],
    },
  ],
};
const servers = [
  {
    name: "Iran",
    local: true,
    inventory: { host: { addresses: ["203.0.113.1"] } },
  },
  {
    name: "Paris",
    local: false,
    inventory: { host: { addresses: ["203.0.113.9"] } },
  },
  { name: "Away", local: false },
];

test("tunnels, servers and earlier destinations are offered once each", () => {
  const list = quickDestinations(inventory, servers);
  assert.deepEqual(
    list.map((d) => [d.kind, d.name, d.ip, d.port, d.uses]),
    [
      ["gre", "Germany", "10.0.3.1", 2053, 1],
      ["gre", "gre-tun-4", "10.0.4.1", undefined, 0],
      ["server", "Paris", "203.0.113.9", undefined, 0],
      ["recent", undefined, "198.51.100.7", 8443, 3],
      ["recent", undefined, "exit.example.com", undefined, 1],
    ],
  );
  assert.equal(list[1].down, true);
  assert.deepEqual(quickDestinations({ resources: [], connections: [] }), []);
});

test("a tap fills the empty row, adds one, and takes it out again", () => {
  const first = toggleDestination([target("", 443)], { ip: "10.0.3.1" }, 8080);
  assert.deepEqual(first, [target("10.0.3.1", 8080)]);
  const second = toggleDestination(first, { ip: "192.0.2.1", port: 53 }, 8080);
  assert.deepEqual(second, [target("10.0.3.1", 8080), target("192.0.2.1", 53)]);
  assert.deepEqual(toggleDestination(second, { ip: "10.0.3.1" }, 1), [
    target("192.0.2.1", 53),
  ]);
  // The form always has a row.
  assert.deepEqual(toggleDestination(first, { ip: "10.0.3.1" }, 1), [
    target("", 8080),
  ]);
});
