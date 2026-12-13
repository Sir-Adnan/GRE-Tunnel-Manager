import test from "node:test";
import assert from "node:assert/strict";
import {
  engineNotes,
  fitStrategy,
  intentOf,
  moveToEngine,
} from "../src/features/connections/form/engine-change.ts";
import {
  blocker,
  mixedFamilies,
  remoteProblem,
  savedParts,
} from "../src/features/connections/form/checks.ts";

import { forwardEngine } from "../src/lib/kernel-engines.ts";

const caps = {
  nftables: {
    id: "nftables",
    protocols: ["tcp", "udp", "both"],
    strategies: ["single", "random", "roundrobin", "source"],
  },
  iptables: {
    id: "iptables",
    protocols: ["tcp", "udp", "both"],
    strategies: ["single", "random"],
  },
  haproxy: {
    id: "haproxy",
    protocols: ["tcp"],
    strategies: ["single", "roundrobin", "leastconn", "source", "failover"],
  },
  realm: {
    id: "realm",
    protocols: ["tcp", "udp", "both"],
    strategies: ["single", "roundrobin", "source"],
  },
};
const pool = (over = {}) => ({
  id: "F000001",
  name: "haproxy-443",
  engine: "haproxy",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  strategy: "leastconn",
  enabled: true,
  snat: "masquerade",
  interface: "any",
  targets: [
    { ip: "192.0.2.1", port: 443, weight: 3 },
    { ip: "192.0.2.2", port: 8443, weight: 1 },
    { ip: "exit.example.com", port: 443, weight: 1 },
  ],
  options: { maxconn: "0", check_mode: "tcp" },
  revision: "r",
  ...over,
});
const move = (c, engine, over = {}) =>
  moveToEngine(c, caps[engine], {
    intent: intentOf(c),
    defaults: {},
    existing: true,
    ...over,
  });
const ids = (from, to) => engineNotes(from, to).map((n) => n.id);

test("every engine keeps every destination with its port and weight", () => {
  for (const engine of ["nftables", "iptables", "realm"]) {
    const next = move(pool(), engine);
    assert.deepEqual(next.targets, pool().targets, engine);
    assert.equal(next.ports, "443");
    assert.equal(next.id, "F000001");
    assert.ok(caps[engine].strategies.includes(next.strategy));
    assert.notEqual(next.strategy, "single");
    assert.equal(next.name, `${engine}-443`);
  }
  assert.equal(move(pool({ name: "Germany" }), "realm").name, "Germany");
});

test("the nearest balancing method is used, and the chosen one comes back", () => {
  assert.equal(fitStrategy("source", 2, caps.realm), "source");
  assert.equal(fitStrategy("source", 2, caps.iptables), "random");
  assert.equal(fitStrategy("leastconn", 2, caps.nftables), "roundrobin");
  assert.equal(fitStrategy("leastconn", 1, caps.haproxy), "single");
  const start = pool();
  const through = move(start, "iptables");
  const back = moveToEngine(through, caps.haproxy, {
    intent: intentOf(start),
    saved: { options: start.options, routing: start.routing },
    defaults: {},
    existing: true,
  });
  assert.deepEqual(back, { ...start, routing: undefined });
});

test("UDP, routing rules and the PROXY header are named when they are lost", () => {
  const kernel = pool({
    engine: "nftables",
    protocol: "both",
    strategy: "random",
    options: {},
  });
  const relay = move(kernel, "haproxy");
  assert.equal(relay.protocol, "tcp");
  assert.equal(relay.options.check_mode, "tcp");
  assert.ok(ids(kernel, relay).includes("udpLost"));
  const proxied = pool({ options: { proxy: "v1" } });
  const realm = move(proxied, "realm");
  assert.deepEqual(realm.options, {
    send_proxy: "true",
    send_proxy_version: "1",
  });
  assert.ok(!ids(proxied, realm).includes("proxyLost"));
  assert.equal(move(realm, "haproxy").options.proxy, "v1");
  assert.ok(ids(proxied, move(proxied, "nftables")).includes("proxyLost"));
  const routed = pool({ routing: { mode: "sni", rules: [{ target: 3 }] } });
  assert.ok(ids(routed, move(routed, "realm")).includes("routingLost"));
  // Rules of an earlier HAProxy come back only while their destination exists.
  const saved = { options: {}, routing: routed.routing };
  const fewer = { ...move(routed, "realm"), targets: routed.targets.slice(1) };
  assert.equal(move(fewer, "haproxy", { saved }).routing, undefined);
});

test("primary and backup warns, and nothing is said without a change", () => {
  const start = pool({ strategy: "failover" });
  assert.ok(ids(start, move(start, "nftables")).includes("failoverKernel"));
  assert.ok(ids(start, move(start, "realm")).includes("failoverRealm"));
  assert.deepEqual(engineNotes(start, start), []);
  const copied = { ...move(pool(), "realm"), id: "" };
  assert.ok(ids(pool(), move(pool(), "realm")).includes("reconnect"));
  assert.ok(!ids(pool(), copied).includes("reconnect"));
  const off = pool({ enabled: false, targets: pool().targets.slice(0, 1) });
  assert.deepEqual(ids(off, move(off, "realm")), ["keptOne"]);
});

test("kernel forwards listen in the family of their destinations", () => {
  const v6 = pool({ targets: [{ ip: "2001:db8::1", port: 443, weight: 1 }] });
  const next = move(v6, "nftables");
  assert.equal(next.bind, "::");
  assert.ok(ids(v6, next).includes("bindV6"));
  assert.equal(move({ ...next }, "realm").bind, "::");
  // A chosen address stays; an IPv6 domain forward keeps "::".
  assert.equal(move(pool({ bind: "192.0.2.9" }), "nftables").bind, "192.0.2.9");
  const host = pool({ bind: "::", targets: [pool().targets[2]] });
  assert.equal(move(host, "nftables").bind, "::");
  const mixed = pool({ targets: [...v6.targets, ...pool().targets] });
  assert.ok(!mixedFamilies(mixed));
  assert.ok(mixedFamilies(move(mixed, "nftables")));
  assert.equal(blocker(move(mixed, "nftables")).step, 1);
});

test("ports that the new engine cannot take stop the save on their step", () => {
  const range = pool({
    engine: "nftables",
    strategy: "random",
    options: {},
    ports: "2000-2003",
    port_mode: "map",
    remote_ports: "3000-3003",
  });
  assert.equal(savedParts(range), 1);
  assert.equal(blocker(range), undefined);
  // A relay opens the same mapping port by port.
  const relay = move(range, "realm");
  assert.equal(savedParts(relay), 4);
  assert.equal(remoteProblem(relay), "");
  assert.equal(blocker(relay), undefined);
  assert.deepEqual(blocker(move(range, "iptables")), {
    step: 0,
    message: "portsError_mapShift",
  });
  assert.equal(
    blocker(move({ ...range, ports: "2000-2999", port_mode: "same" }, "realm"))
      .message,
    "portsError_relayRange",
  );
  assert.equal(
    blocker(pool({ targets: [{ ip: "", port: 1, weight: 1 }] })).message,
    "targetNoAddress",
  );
});

test("a forward nobody chose an engine for uses the fastest one there is", () => {
  const having = (...ids) => ({
    components: ids.map((id) => ({ id, installed: true })),
  });
  assert.equal(forwardEngine(having("realm", "iptables")), "iptables");
  assert.equal(forwardEngine(having("realm", "nftables")), "nftables");
  assert.equal(forwardEngine(having("realm", "haproxy")), "realm");
  assert.equal(forwardEngine(having()), "nftables");
});
