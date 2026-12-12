import test from "node:test";
import assert from "node:assert/strict";
import {
  FOU_MAX_MTU,
  defaultFouPort,
  defaultInner,
  fouProblem,
  dependents,
  freeIds,
  greId,
  innerValid,
  networkOf,
  parseRemotes,
} from "../src/features/gre/model.ts";

const tunnel = (id, extra = {}) => ({
  id: `gre-tun-${id}`,
  engine: "gre",
  name: `GRE ${id}`,
  role: "iran",
  status: "active",
  description: "",
  configured: true,
  interface: `gre-out-${id}`,
  ...extra,
});
const forward = (id, ip, extra = {}) => ({
  id,
  name: id,
  engine: "nftables",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  strategy: "single",
  enabled: true,
  snat: "masquerade",
  interface: "any",
  targets: [{ ip, port: 443, weight: 1 }],
  options: {},
  revision: "",
  ...extra,
});

test("inner networks are private /30 network addresses", () => {
  for (const ok of [
    "",
    "10.0.7.0",
    "172.16.5.4",
    "192.168.40.252",
    "100.64.0.0",
  ])
    assert.ok(innerValid(ok), ok);
  for (const bad of [
    "10.0.7.1",
    "8.8.8.0",
    "172.32.0.0",
    "fd00::",
    "10.0.7.0/30",
    "010.0.7.0",
    "1.2.3",
    "10.0.256.0",
  ])
    assert.ok(!innerValid(bad), bad);
  assert.equal(networkOf("172.16.5.2"), "172.16.5.0");
  assert.equal(defaultInner(7), "10.0.7.0");
});

test("free IDs skip used tunnels and stop at 250", () => {
  const resources = [
    tunnel(1),
    tunnel(2),
    tunnel(4),
    { ...tunnel(3), engine: "frp" },
  ];
  assert.deepEqual(freeIds(resources, 3), [3, 5, 6]);
  assert.deepEqual(freeIds(resources, 2, 249), [249, 250]);
  assert.deepEqual(freeIds(resources, 5, 249), [249, 250]);
  assert.equal(greId(tunnel(12)), 12);
});

test("dependents follow the interface, the default and a custom inner network", () => {
  const connections = [
    forward("F000001", "10.0.7.1"),
    forward("F000002", "10.0.70.1"),
    forward("F000003", "203.0.113.9", { interface: "gre-out-7" }),
    forward("F000004", "fd00:7::1"),
    forward("F000005", "172.16.5.1"),
  ];
  assert.deepEqual(
    dependents(tunnel(7), connections).map((c) => c.id),
    ["F000001", "F000003", "F000004"],
  );
  assert.deepEqual(
    dependents(tunnel(7, { inner: "172.16.5.0" }), connections).map(
      (c) => c.id,
    ),
    ["F000003", "F000004", "F000005"],
  );
  assert.deepEqual(
    dependents({ ...tunnel(7), engine: "frp" }, connections),
    [],
  );
});

test("bulk lists skip blank lines and comments", () => {
  assert.deepEqual(
    parseRemotes(" 185.71.219.118 \n\n# Turkey\n78.135.77.126 # second\n"),
    ["185.71.219.118", "78.135.77.126"],
  );
});

test("GRE over UDP needs IPv4, a small enough MTU and a valid port", () => {
  assert.equal(defaultFouPort(7), 5507);
  assert.equal(fouProblem("203.0.113.20", FOU_MAX_MTU, 5507), "");
  assert.equal(fouProblem("2001:db8::1", 1400, 5507), "v6");
  assert.equal(fouProblem("203.0.113.20", FOU_MAX_MTU + 1, 5507), "mtu");
  for (const port of [80, 70000, 5507.5, NaN]) {
    assert.equal(fouProblem("203.0.113.20", 1400, port), "port");
  }
});

test("MTU presets follow the measured bands and the link's maximum", async () => {
  const { DEFAULT_MTU, mtuPercent, mtuPresetOf, mtuPresets, mtuZone } =
    await import("../src/features/gre/mtu.ts");
  assert.equal(DEFAULT_MTU, 1430);
  assert.deepEqual(
    mtuPresets(1472).map((p) => [p.id, p.mtu]),
    [
      ["recommended", 1430],
      ["safe", 1400],
      ["maximum", 1472],
      ["compatible", 1280],
    ],
  );
  // IPv6 peers and GRE over UDP lower only the maximum card.
  assert.equal(mtuPresets(1452)[2].mtu, 1452);
  assert.equal(mtuPresets(FOU_MAX_MTU)[2].mtu, 1464);
  assert.equal(mtuPresetOf(1400, 1472), "safe");
  assert.equal(mtuPresetOf(1472, 1472), "maximum");
  assert.equal(mtuPresetOf(1472, 1452), "");
  assert.equal(mtuPresetOf(1436, 1472), "");
  assert.equal(mtuZone(1280, 1472), "low");
  assert.equal(mtuZone(1399, 1472), "low");
  assert.equal(mtuZone(1400, 1472), "band");
  assert.equal(mtuZone(1460, 1472), "band");
  assert.equal(mtuZone(1461, 1472), "high");
  assert.equal(mtuZone(1472, 1452), "invalid");
  assert.equal(mtuZone(1279, 1472), "invalid");
  assert.equal(mtuZone(1400.5, 1472), "invalid");
  assert.equal(mtuZone(Number.NaN, 1472), "invalid");
  assert.equal(mtuPercent(1280, 1472), 0);
  assert.equal(mtuPercent(1472, 1472), 100);
  assert.equal(mtuPercent(2000, 1472), 100);
  assert.equal(mtuPercent(1376, 1472), 50);
});
