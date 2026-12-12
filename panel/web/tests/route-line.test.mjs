import test from "node:test";
import assert from "node:assert/strict";
import {
  answerTime,
  entranceText,
  isOut,
  pingTone,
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
  assert.equal(entranceText({ bind: "0.0.0.0", ports: "443" }), ":443");
  assert.equal(entranceText({ bind: "::", ports: "443,8443" }), ":443,8443");
  assert.equal(entranceText({ bind: "", ports: "443" }), ":443");
  assert.equal(
    entranceText({ bind: "203.0.113.5", ports: "80" }),
    "203.0.113.5:80",
  );
  assert.equal(
    entranceText({ bind: "2001:db8::5", ports: "80" }),
    "[2001:db8::5]:80",
  );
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
