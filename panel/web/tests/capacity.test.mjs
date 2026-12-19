import test from "node:test";
import assert from "node:assert/strict";
import { sourceCapacity } from "../src/features/health/capacity.ts";
import { blocker } from "../src/features/connections/form/checks.ts";
import { poolChange } from "../src/features/connections/pool/analysis.ts";
import {
  moveToEngine,
  intentOf,
} from "../src/features/connections/form/engine-change.ts";

const c = {
  engine: "nftables",
  snat: "masquerade",
  ports: "4902",
  protocol: "tcp",
  bind: "0.0.0.0",
  strategy: "stable",
  options: {},
  targets: Array.from({ length: 8 }, (_, i) => ({
    ip: "192.0.2." + (i + 1),
    port: 443,
    weight: 1,
  })),
};
test("single-loss estimate accounts for weights, standby and maintenance", () => {
  const p = sourceCapacity(c, 64512 * 8);
  assert.equal(p.peak, 100);
  assert.ok(Math.abs(p.failure - 800 / 7) < 0.0001);
  assert.equal(sourceCapacity(c, 1000000).recommended, 3);
  const [a, b, d] = c.targets;
  const v = {
    ...c,
    targets: [a, { ...b, weight: 3 }, { ...d, backup: true, weight: 90 }],
  };
  assert.equal(sourceCapacity(v, 64512).peak, 75);
  assert.equal(sourceCapacity(v, 64512).failure, 100);
  assert.equal(
    sourceCapacity({ ...v, targets: [a, { ...b, maintenance: "drain" }] }, 100)
      .failure,
    undefined,
  );
  assert.equal(
    sourceCapacity({ ...v, targets: [a, { ...d, backup: true }] }, 64512)
      .failure,
    100,
  );
  assert.equal(sourceCapacity(c, NaN), undefined);
  assert.equal(
    sourceCapacity({ ...c, targets: [{ ...a, ip: "example.org" }] }, 42),
    undefined,
  );
});
test("pool is counted once and cannot follow an unsupported engine", () => {
  const pool = { ...c, snat_pool: ["192.0.2.98", "192.0.2.99"] };
  assert.equal(sourceCapacity(pool, 64512 * 8).peak, 50);
  assert.equal(blocker(pool), undefined);
  assert.equal(blocker({ ...pool, snat_pool: [] }).step, 1);
  assert.equal(blocker({ ...pool, bind: "::" }).message, "sourceInvalid");
  assert.equal(poolChange(pool, structuredClone(pool)).changed, false);
  assert.deepEqual(poolChange(c, pool).fields, ["snat_pool"]);
  const target = moveToEngine(
    pool,
    { id: "iptables", protocols: ["tcp"], strategies: ["random"] },
    { intent: intentOf(pool), defaults: {}, existing: true },
  );
  assert.equal(target.snat_pool, undefined);
});
