import test from "node:test";
import assert from "node:assert/strict";
import { flowRows, portLevel } from "../src/features/health/pressure.ts";
import { comparison } from "../src/features/nodes/servers/comparison.ts";

test("flow volume is separate from NAT counts and missing paused readings", () => {
  const snapshot = {
    destinations: [99, 1, 0, 0],
    traffic: [
      { endpoint: "192.0.2.2:443", out: 40, back: 60 },
      { endpoint: "192.0.2.2:444", out: 10, back: 890, maintenance: "drain" },
      { endpoint: "192.0.2.3:443", maintenance: "off" },
      { endpoint: "192.0.2.4:443", out: 0, back: 0 },
    ],
  };
  const { rows, bytes } = flowRows(snapshot);
  assert.equal(bytes, 1000);
  assert.deepEqual(
    rows.map((r) => r.total),
    [100, 900, undefined, 0],
  );
  assert.deepEqual(
    rows.map((r) => r.flows),
    snapshot.destinations,
  );
});

test("port pressure cutoffs use raw counts before rounding", () => {
  assert.equal(portLevel(51609, 64512).level, "normal");
  assert.equal(portLevel(51610, 64512).level, "warning");
  assert.equal(portLevel(58061, 64512).level, "critical");
  assert.equal(portLevel(64512, 64512).percent, 100);
});

test("server comparison excludes stale and revoked samples and separates missing loss from zero", () => {
  const now = Date.parse("2026-10-10T12:00:00Z");
  const at = new Date(now).toISOString();
  function row(id, flows, age = 0, status = "online", tunnels = []) {
    return {
      node: {
        id,
        status,
        probes: {
          seen: new Date(now - age * 1000).toISOString(),
          report: { tunnels },
        },
      },
      load: { flows, cpu: 70 },
    };
  }
  const list = [
    row("fresh", 0, 180, "online", [{ ok: true, jitter_ms: 1.3 }]),
    row("old", 100, 181),
    row("gone", 90, 0, "revoked"),
    row("bad", 85, 0, "online", [
      { ok: true, loss_percent: 4 },
      { ok: false },
      { ok: true, loss_percent: 1 },
    ]),
    row("offline", 99, 0, "offline"),
    {
      node: { id: "here", local: true, last_seen: at, status: "online" },
      load: { memory: 26 },
    },
  ];
  const result = comparison(list, "flows", now, {
    time: at,
    conntrack_percent: 10,
  });
  assert.deepEqual(
    result.map((r) => r.node.id),
    ["bad", "here", "fresh", "old", "offline"],
  );
  assert.equal(result[0].down, 1);
  assert.equal(result[0].values.loss, 4);
  assert.equal(result[1].values.loss, undefined);
  assert.equal(result[2].values.loss, 0);
  assert.equal(result[3].stale, true);
  assert.equal(result[4].values.flows, undefined);
  assert.equal(list[0].node.id, "fresh");
});
