import test from "node:test";
import assert from "node:assert/strict";
import { causeOf, qualityNote } from "../src/features/health/cause.ts";

const target = (kind, status, extra = {}) => ({
  key: `${kind}${JSON.stringify(extra)}`,
  kind,
  status,
  recent: [],
  ...extra,
});
const owner = (id, engine, status, targets, extra = {}) => ({
  owner: id,
  name: id,
  engine,
  status,
  targets,
  ...extra,
});
const tcp = (status, address, extra = {}) =>
  target("tcp", status, { address, port: 443, ...extra });
const node = (name, address, status = "online") => ({
  name,
  status,
  local: false,
  inventory: { host: { addresses: [address] } },
});
const tunnel = {
  id: "gre-tun-7",
  engine: "gre",
  name: "GRE 7",
  remote: "198.51.100.70",
  interface: "gre-out-7",
  peer: "10.0.7.1",
};
const forward = (id, ip) => ({
  id,
  interface: "any",
  targets: [{ ip, port: 443 }],
});
const context = (extra = {}) => ({
  owners: [],
  connections: [],
  resources: [],
  components: [],
  ...extra,
});
const key = (o, ctx) => causeOf(o, context(ctx))?.key;

test("a stopped service or a missing engine comes before any network reason", () => {
  const o = owner("F000001", "haproxy", "down", [
    target("service", "down", { unit: "gtm-F000001" }),
    tcp("down", "198.51.100.20", { error: "timeout" }),
  ]);
  assert.equal(key(o), "serviceStopped");
  assert.equal(
    key(o, { components: [{ id: "haproxy", installed: false }] }),
    "engineMissing",
  );
});

test("the firewall explains a healthy path that carries nothing", () => {
  const o = owner("F000002", "nftables", "up", [tcp("up", "198.51.100.20")]);
  assert.equal(key(o), undefined);
  assert.equal(key(o, { blocked: new Set(["F000002"]) }), "firewallBlocked");
});

test("a silent server is told apart from a blocked path", () => {
  const o = owner("F000002", "nftables", "down", [
    tcp("down", "198.51.100.20", { error: "timeout" }),
  ]);
  assert.equal(key(o, { owners: [o] }), "farServerDown");
  const blocked = causeOf(
    o,
    context({ owners: [o], nodes: [node("fra", "198.51.100.20")] }),
  );
  assert.equal(blocked.key, "ipBlocked");
  assert.equal(blocked.values.node, "fra");
  assert.equal(blocked.fix.params.tab, "lab");
  // An offline Node proves nothing.
  assert.equal(
    key(o, { owners: [o], nodes: [node("fra", "198.51.100.20", "offline")] }),
    "farServerDown",
  );
  const other = owner("F000003", "realm", "up", [
    tcp("up", "198.51.100.20", { port: 80 }),
  ]);
  assert.equal(key(o, { owners: [o, other] }), "noAnswer");
});

test("a refused port, part of a pool and a slow answer have their own words", () => {
  assert.equal(
    key(
      owner("F000002", "nftables", "down", [
        tcp("down", "198.51.100.20", { error: "refused" }),
      ]),
    ),
    "refused",
  );
  const pool = causeOf(
    owner("F000004", "nftables", "degraded", [
      tcp("down", "198.51.100.61", { error: "refused" }),
      tcp("up", "198.51.100.62"),
      tcp("up", "198.51.100.63"),
    ]),
    context(),
  );
  assert.equal(pool.key, "someDown");
  assert.deepEqual(pool.values, { n: "1", total: "3" });
  assert.equal(
    key(
      owner("F000002", "nftables", "degraded", [
        tcp("degraded", "198.51.100.20"),
      ]),
    ),
    "slow",
  );
});

test("a forward inside a dead tunnel points at the tunnel", () => {
  const gre = owner("gre-tun-7", "gre", "down", [
    target("icmp", "down", { address: "10.0.7.1", error: "timeout" }),
  ]);
  const rider = owner("F000001", "realm", "down", [
    tcp("down", "10.0.7.1", { error: "timeout" }),
  ]);
  const ctx = {
    owners: [gre, rider],
    connections: [forward("F000001", "10.0.7.1")],
    resources: [tunnel],
  };
  const cause = causeOf(rider, context(ctx));
  assert.equal(cause.key, "tunnelDown");
  assert.equal(cause.values.name, "GRE 7");
  assert.equal(key(gre, ctx), "farServerDown");
  assert.equal(
    key(gre, { ...ctx, nodes: [node("exit", "198.51.100.70")] }),
    "greBlocked",
  );
});

test("a reverse tunnel waits for its first connection and then can lose it", () => {
  const waiting = owner("gtm-gost-entrance-a", "gost", "unknown", [
    target("service", "up"),
    target("link", "unknown", { port: 8443 }),
  ]);
  assert.equal(key(waiting), "waiting");
  const lost = owner("gtm-gost-entrance-a", "gost", "down", [
    target("service", "up"),
    target("link", "down", {
      port: 8443,
      peer: "198.51.100.23",
      error: "not connected",
    }),
  ]);
  assert.equal(key(lost), "linkLost");
  assert.equal(
    key(lost, { nodes: [node("ist", "198.51.100.23")] }),
    "ipBlocked",
  );
});

test("when nothing answers, this server comes first", () => {
  const owners = ["20", "30", "40"].map((n, i) =>
    owner(`F00000${i + 1}`, "nftables", "down", [
      tcp("down", `198.51.100.${n}`, { error: "timeout" }),
    ]),
  );
  assert.equal(key(owners[0], { owners }), "thisServer");
});

test("a healthy path with poor quality says what is wrong with it", () => {
  const o = (quality) =>
    owner("F000001", "nftables", "up", [tcp("up", "198.51.100.20")], {
      quality,
    });
  assert.equal(
    qualityNote(o({ ping_ms: 50, jitter_ms: 2, loss: 9 }), context()).key,
    "loss",
  );
  assert.equal(
    qualityNote(o({ ping_ms: 50, jitter_ms: 2, loss: 0 }), context()),
    undefined,
  );
  // Without a Node there is no Tunnel Lab to send people to.
  assert.equal(
    qualityNote(o({ ping_ms: 50, jitter_ms: 90, loss: 0 }), context()).fix,
    undefined,
  );
});
