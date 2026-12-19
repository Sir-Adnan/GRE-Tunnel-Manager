import test from "node:test";
import assert from "node:assert/strict";
import { destinationReport } from "../src/features/health/insights/report.ts";
import { latencyPath } from "../src/features/health/latency.ts";
import { eventTarget } from "../src/features/notifications/catalog.ts";

test("Shared reports count probed paths, not unused or disabled members as healthy", () => {
  const targets = [
    { key: "unit", kind: "service" },
    { key: "fast", kind: "tcp", status: "up", address: "192.0.2.1", port: 443 },
    {
      key: "slow",
      kind: "tcp",
      status: "up",
      address: "2001:db8::1",
      port: 443,
    },
  ];
  const { groups, rows } = destinationReport(
    {
      owners: [{ owner: "A", name: "DE", targets }],
      signals: { repeated: { slow: { count: 3 } } },
    },
    [
      { id: "A", destination_group: "VPN" },
      { id: "B", destination_group: "VPN", enabled: false },
    ],
  );
  assert.deepEqual(groups.get("VPN"), {
    members: 2,
    covered: 1,
    total: 2,
    up: 2,
  });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].label, "[2001:db8::1]:443");
  assert.equal(rows[0].problem, true);
  assert.match(rows[0].search, /vpn/);
  assert.equal(rows[1].problem, false);
});
test("Target history uses an encoded key and signals open Pulse", () => {
  const key = "F000001|tcp|2001:db8::2|443&owner=B";
  const q = new URL(latencyPath("A", "24h", key), "https://example.com")
    .searchParams;
  assert.deepEqual(q.getAll("owner"), ["A"]);
  assert.equal(q.get("target"), key);
  for (const kind of [
    "snat-high",
    "conntrack-high",
    "traffic-dip",
    "traffic-surge",
    "target-unstable",
  ])
    assert.deepEqual(eventTarget({ kind }), {
      page: "health",
      params: { tab: "insights" },
    });
});

test("ICMP hints require a contemporaneous responding port on the same address", () => {
  const ping = {
    kind: "icmp",
    address: "192.0.2.1",
    status: "down",
    checked: "2026-12-01T12:00:00Z",
  };
  const tcp = { ...ping, kind: "tcp", status: "up", port: 443 };
  const hint = (overrides) =>
    destinationReport(
      {
        owners: [{ targets: [ping] }, { targets: [{ ...tcp, ...overrides }] }],
      },
      [],
    ).rows.find((r) => r.target === ping).respondingPort;
  assert.equal(hint({}), 443);
  for (const item of [
    { address: "192.0.2.2" },
    { checked: "2026-12-01T12:01:01Z" },
    { status: "down" },
    { checked: undefined },
    { via: "haproxy" },
  ])
    assert.equal(hint(item), undefined);
});
