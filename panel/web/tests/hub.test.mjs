import test from "node:test";
import assert from "node:assert/strict";
import {
  atLeast,
  exitTarget,
  freeHubIds,
  guessEntrance,
  hubExitPorts,
  hubExits,
  hubForward,
  linked,
} from "../src/features/nodes/hub-model.ts";

const gre = (id, bind, remote, extra = {}) => ({
  id: `gre-tun-${id}`,
  engine: "gre",
  name: `GRE ${id}`,
  role: "iran",
  status: "active",
  description: "",
  configured: true,
  bind,
  remote,
  ...extra,
});
const node = (id, addresses, resources = [], extra = {}) => ({
  id,
  name: id,
  revision: "r",
  local: id === "local",
  status: "online",
  protocol: 1,
  version: "1.8.0",
  capabilities: ["inventory.read", "connections.pair.v1"],
  inventory: { host: { addresses, public_ip: addresses[0] }, resources },
  ...extra,
});

const local = node(
  "local",
  ["203.0.113.10"],
  [
    gre(1, "203.0.113.10", "198.51.100.1", { mtu: 1400, peer: "10.0.1.1" }),
    gre(2, "203.0.113.10", "198.51.100.2", { mtu: 1400, peer: "10.0.2.1" }),
  ],
);
const nodes = [
  local,
  node(
    "berlin",
    ["198.51.100.1"],
    [gre(1, "198.51.100.1", "203.0.113.10", { mtu: 1380 })],
  ),
  node("paris", ["198.51.100.2"], [], { version: "1.7.2" }),
  node("rome", ["198.51.100.3"], [gre(4, "198.51.100.3", "192.0.2.1")]),
  node("oslo", ["198.51.100.4"], [], { capabilities: ["inventory.read"] }),
  node("gone", ["198.51.100.5"], [], { status: "revoked" }),
];

test("exits pair this server's tunnels with the far ends they list", () => {
  const exits = Object.fromEntries(hubExits(nodes).map((e) => [e.node.id, e]));
  assert.deepEqual(Object.keys(exits), ["berlin", "paris", "rome", "oslo"]);
  assert.equal(exits.berlin.state, "connected");
  assert.equal(exits.berlin.mismatch, true);
  assert.equal(exits.paris.state, "one-side");
  assert.equal(exits.paris.mtuReady, false);
  assert.equal(exits.rome.state, "none");
  assert.equal(exits.rome.address, "198.51.100.3");
  assert.equal(exits.oslo.operable, false);
  assert.equal(exitTarget(exits.berlin), "10.0.1.1");
});

test("free IDs skip tunnels on this server and on every chosen exit", () => {
  const servers = nodes.filter((n) =>
    ["local", "rome", "berlin"].includes(n.id),
  );
  assert.deepEqual(freeHubIds(servers, 3), [3, 5, 6]);
});

test("a joined server can be the entrance, with this panel as its exit", () => {
  const abroad = node("local", ["198.51.100.1"], [
    { ...gre(1, "198.51.100.1", "203.0.113.10"), role: "kharej" },
  ]);
  const iran = node("tehran", ["203.0.113.10"], [
    gre(1, "203.0.113.10", "198.51.100.1", { mtu: 1430 }),
  ]);
  const all = [abroad, iran, node("rome", ["198.51.100.3"])];
  assert.equal(guessEntrance(all).id, "tehran");
  assert.deepEqual(
    hubExits(all, iran).map((e) => [e.node.id, e.state, e.operable]),
    [
      ["local", "connected", true],
      ["rome", "none", true],
    ],
  );
  // Without any tunnel to tell, this panel's server is the entrance.
  assert.equal(
    guessEntrance([node("local", ["192.0.2.1"]), node("x", ["192.0.2.2"])]).id,
    "local",
  );
  // An offline server cannot be set up from here, so it is not proposed.
  assert.equal(
    guessEntrance([abroad, { ...iran, status: "offline" }]).id,
    "local",
  );
});

test("release comparison ignores suffixes and needs three parts", () => {
  assert.ok(atLeast("1.8.0", "1.8.0"));
  assert.ok(atLeast("1.10.0-rc1", "1.8.0"));
  assert.ok(!atLeast("1.7.9", "1.8.0"));
  assert.ok(!atLeast(undefined, "1.8.0"));
  assert.ok(!atLeast("dev", "1.8.0"));
});

test("a forward through exits keeps port numbers and balances only with several", () => {
  const exits = hubExits(nodes).filter((e) => e.state === "connected");
  const one = hubForward(
    {
      name: " Exits ",
      protocol: "tcp",
      ports: "2000-2100",
      strategy: "source",
    },
    exits,
  );
  assert.equal(one.name, "Exits");
  assert.equal(one.strategy, "single");
  assert.equal(one.port_mode, "same");
  assert.deepEqual(one.targets, [{ ip: "10.0.1.1", port: 2000, weight: 1 }]);
  const two = hubForward(
    { name: "x", protocol: "both", ports: "443", strategy: "roundrobin" },
    [...exits, { ...exits[0], local: { ...exits[0].local, peer: "10.0.9.1" } }],
  );
  assert.equal(two.strategy, "roundrobin");
  assert.equal(two.targets.length, 2);
});

test("reverse exits take consecutive ports that never overlap", () => {
  assert.deepEqual(hubExitPorts(7000, 443, 3), [
    { control: 7000, public: 443 },
    { control: 7001, public: 444 },
    { control: 7002, public: 445 },
  ]);
  assert.equal(hubExitPorts(443, 444, 2), undefined);
  assert.equal(hubExitPorts(7000, 65535, 2), undefined);
  assert.equal(hubExitPorts(0, 443, 1), undefined);
  assert.equal(hubExitPorts(Number.NaN, 443, 1), undefined);
  assert.deepEqual(hubExitPorts(444, 443, 1), [{ control: 444, public: 443 }]);
});

test("an exit joined by a reverse tunnel counts as linked", () => {
  const end = (role, port) => ({
    id: `gtm-backhaul-${role}-pair-1`,
    engine: "backhaul",
    name: "pair-1",
    role,
    status: "active",
    description: "",
    configured: true,
    port,
  });
  const hub = node(
    "local",
    ["203.0.113.10"],
    [end("entrance", 443), { ...end("entrance", 444), name: "pair-2" }],
  );
  const exit = node("rome", ["198.51.100.3"], [end("destination")]);
  const [e] = hubExits([hub, exit]);
  assert.equal(e.state, "none");
  assert.deepEqual(e.reverse, [
    { engine: "backhaul", name: "pair-1", port: 443 },
  ]);
  assert.equal(linked(e), true);
  // A name only on this server is not a tunnel to that exit.
  const [other] = hubExits([hub, node("oslo", ["198.51.100.4"])]);
  assert.equal(linked(other), false);
});
