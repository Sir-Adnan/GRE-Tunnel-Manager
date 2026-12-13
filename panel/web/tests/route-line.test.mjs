import test from "node:test";
import assert from "node:assert/strict";
import {
  answerTime,
  boundAddress,
  isOut,
  pingTone,
  portLabel,
  routeColumns,
  targetStates,
} from "../src/features/connections/route-line.ts";
import { packetSeconds } from "../src/lib/packet-flow.ts";

const target = (ip, port = 443) => ({ ip, port, weight: 1 });
const connection = {
  id: "F000001",
  targets: [target("198.51.100.1"), target("198.51.100.2"), target("::1", 80)],
};
const check = (address, port, status, rtt_ms) => ({
  address,
  port,
  status,
  rtt_ms,
});
const health = (targets, extra = {}) => ({
  settings: { enabled: true },
  owners: [{ owner: "F000001", targets }],
  failover: {},
  ...extra,
});

test("the entrance names its address only when it listens on one", () => {
  for (const all of ["0.0.0.0", "::", "", "*", undefined])
    assert.equal(boundAddress(all), undefined);
  assert.equal(boundAddress("203.0.113.5"), "203.0.113.5");
});

test("a long list of ports keeps its first ones and counts the rest", () => {
  const label = (ports, room) => portLabel(ports, room);
  assert.deepEqual(label("443"), { shown: ["443"], more: 0 });
  assert.deepEqual(label("10000-20000"), { shown: ["10000-20000"], more: 0 });
  assert.deepEqual(label("443, 8443"), { shown: ["443", "8443"], more: 0 });
  assert.deepEqual(label("443,8443,2053,2083"), {
    shown: ["443", "8443"],
    more: 2,
  });
  // One that is too long alone is still shown.
  assert.deepEqual(label("10000-20000,30000"), {
    shown: ["10000-20000"],
    more: 1,
  });
  assert.equal(label("443,8443,2053,2083", Infinity).more, 0);
});

test("a list's columns fit its longest row and leave room for the wire", () => {
  const words = {
    routeAllIPs: "All IPs",
    routeOneTarget: "One destination",
    routeTargets: "{n} destinations",
    source: "Source IP affinity",
  };
  const row = (over) => ({
    bind: "0.0.0.0",
    ports: "443",
    protocol: "tcp",
    strategy: "single",
    targets: [target("198.51.100.1")],
    ...over,
  });
  const width = (rows, end) =>
    parseFloat(routeColumns(rows, (key) => words[key])[`--route-${end}`]);
  const short = [row()];
  const ports = [row(), row({ protocol: "both", ports: "10000-20000" })];
  const pool = [
    row(),
    row({ strategy: "source", targets: Array(6).fill(target("198.51.100.1")) }),
  ];
  assert.ok(width(ports, "from") > width(short, "from"));
  assert.equal(width(ports, "to"), width(short, "to"));
  assert.ok(width(pool, "to") > width(short, "to"));
  const v6 = "2001:db8:1111:2222:3333:4444:5555:6666";
  const huge = [row({ bind: v6, targets: Array(40).fill(target(v6)) })];
  assert.ok(width(huge, "from") <= 10 && width(huge, "to") <= 18);
});

test("each destination gets the state of its own check, in order", () => {
  const states = targetStates(
    connection,
    health([
      check("198.51.100.2", 443, "down", 0),
      check("198.51.100.1", 443, "up", 42),
      // A ping has no port; another port is another service.
      check("::1", undefined, "degraded", 90),
      check("198.51.100.1", 8443, "down"),
    ]),
  );
  assert.deepEqual(
    states.map((s) => s.status),
    ["up", "down", "degraded"],
  );
  assert.deepEqual(
    states.map((s) => s.ms),
    [42, undefined, 90],
  );
});

test("nothing is claimed for a destination nobody checks", () => {
  const unknown = ["unknown", "unknown", "unknown"];
  const of = (h) => targetStates(connection, h).map((s) => s.status);
  const up = [check("198.51.100.1", 443, "up", 10)];
  assert.deepEqual(of(undefined), unknown);
  assert.deepEqual(of(health(up, { settings: { enabled: false } })), unknown);
  assert.deepEqual(
    of(health(up, { settings: { enabled: true, ignore: ["F000001"] } })),
    unknown,
  );
  assert.equal(answerTime(targetStates(connection, undefined)), undefined);
});

test("failover positions count from one and take a destination out", () => {
  const states = targetStates(
    connection,
    health(
      [
        check("198.51.100.1", 443, "up", 12),
        check("198.51.100.2", 443, "up", 30),
      ],
      { failover: { F000001: { excluded: [1] } } },
    ),
  );
  assert.deepEqual(states.map(isOut), [true, false, false]);
  // The time shown is one that new connections can get.
  assert.equal(answerTime(states), 30);
});

test("packets move only with traffic worth drawing, faster as it grows", () => {
  assert.equal(packetSeconds(0), undefined);
  assert.equal(packetSeconds(900), undefined);
  const steps = [2e3, 1e6, 1e7, 2e8].map(packetSeconds);
  assert.deepEqual(
    steps,
    [...steps].sort((a, b) => b - a),
  );
  assert.equal(new Set(steps).size, 4);
});

test("the ping is green, slow or down, and says nothing before a check", () => {
  const up = { status: "up", ms: 42 };
  assert.equal(pingTone([], undefined), undefined);
  assert.equal(pingTone([{ status: "unknown" }]), undefined);
  assert.equal(pingTone([up], "great"), "ok");
  assert.equal(pingTone([up], "good"), "ok");
  assert.equal(pingTone([up], "fair"), "slow");
  // The monitor's own limit counts too, for the destination that answers best.
  assert.equal(pingTone([{ status: "degraded", ms: 400 }], "good"), "slow");
  assert.equal(
    pingTone([{ status: "degraded", ms: 400 }, up], undefined),
    "ok",
  );
  assert.equal(pingTone([{ status: "down" }, { ...up, excluded: true }]), "down");
});
