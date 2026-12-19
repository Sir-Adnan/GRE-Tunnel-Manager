import assert from "node:assert/strict";
import test from "node:test";
import {
  eligible,
  estimate,
  movement,
  preview,
  tracked,
  normalizePool,
} from "../src/features/connections/pool/plan.ts";
import {
  distribution,
  rotationPreview,
} from "../src/features/connections/form/affinity.ts";
const row = {
  enabled: true,
  engine: "nftables",
  strategy: "source",
  protocol: "both",
  ports: "4902",
  bind: "0.0.0.0",
  targets: Array.from({ length: 8 }, (_, i) => ({
    ip: "192.0.2." + (i + 1),
    port: 43582,
    weight: 1,
  })),
};
test("eight exits distinguish a seed estimate, actual rotation and drain", () => {
  assert.equal(estimate(row), 0.875);
  assert.equal(preview(row, "rotate", 0, 0).flows, 1);
  assert.equal(preview(row, "drain", 3, 0).flows.toFixed(5), "0.32143");
  assert.equal(row.targets[2].maintenance, undefined);
  assert.equal(movement(row, { ...row, hash_seed: 23 }), undefined);
  assert.equal(eligible({ ...row, destination_group: "DE" }).rotate, false);
  assert.equal(
    eligible({
      ...row,
      targets: row.targets.map((t) => ({ ...t, ip: "192.0.2.1" })),
    }).rotate,
    false,
  );
});
test("partial swaps are reversible and conserve per-host shares", () => {
  const base = { ...row, strategy: "stable" };
  const changed = { ...base, hash_swap: 512 };
  assert.deepEqual(distribution(changed).shares, distribution(base).shares);
  const delta = movement(base, changed);
  assert.ok(delta.flows > 0.1 && delta.flows <= 0.25);
  assert.deepEqual(movement(changed, base), delta);
  assert.equal(movement(changed, changed).flows, 0);
  const cached = rotationPreview(changed);
  for (const swap of [0, 1, 511, 512, 1024, 2048]) {
    assert.deepEqual(
      cached(swap),
      movement(changed, { ...changed, hash_swap: swap }),
    );
  }
  assert.equal(
    distribution({ ...changed, hash_seed: 1 }, base).changed,
    undefined,
  );
  assert.equal(preview(changed, "drain", 3, 512).flows, 538 / 4096);
});
test("counts never turn unavailable values into zero or expand a scope", () => {
  const counts = { "192.0.2.1:43582": [0, 45], "192.0.2.2:43582": [19, 8] };
  assert.equal(tracked(row, counts, 1, "tcp"), 0);
  assert.equal(tracked(row, counts, 2, "both"), 27);
  assert.equal(tracked(row, counts, 2, "udp"), 8);
  assert.equal(tracked(row, counts, 0, "udp"), undefined);
  assert.equal(
    tracked({ ...row, targets: row.targets.slice(0, 2) }, counts, 0, "both"),
    72,
  );
  assert.equal(eligible({ ...row, ports: "4902-4905" }).reset, false);
  assert.equal(eligible({ ...row, enabled: false }).rehash, false);
  assert.equal(
    eligible({ ...row, targets: [{ ip: "example.org" }] }).reset,
    false,
  );
});
test("old methods and incompatible editors cannot retain new controls", () => {
  const modified = { ...row, hash_seed: 234, hash_swap: 42 };
  assert.equal(normalizePool(modified).hash_swap, undefined);
  assert.equal(normalizePool(modified).hash_seed, 234);
  assert.equal(
    normalizePool({ ...modified, engine: "haproxy" }).hash_seed,
    undefined,
  );
  assert.equal(
    normalizePool({ ...modified, strategy: "random" }).hash_seed,
    undefined,
  );
});
