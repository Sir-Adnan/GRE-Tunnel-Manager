import test from "node:test";
import assert from "node:assert/strict";
import {
  preferredTargets,
  durationText,
  policyLabel,
} from "../src/features/connections/nft-policy.ts";
import { distribution } from "../src/features/connections/form/affinity.ts";
import { blocker } from "../src/features/connections/form/checks.ts";
import {
  moveToEngine,
  intentOf,
} from "../src/features/connections/form/engine-change.ts";
const targets = [1, 2, 3].map((i) => ({
  ip: "192.0.2." + i,
  port: 443,
  weight: i,
  backup: i === 3,
}));
const c = {
  engine: "nftables",
  strategy: "random",
  ports: "4902",
  bind: "0.0.0.0",
  protocol: "both",
  sticky_seconds: 1800,
  targets,
  options: {},
};
test("roles survive reorder, drained primaries leave backups eligible", () => {
  assert.deepEqual(preferredTargets(targets), targets.slice(0, 2));
  assert.deepEqual(
    preferredTargets(targets.toReversed()),
    targets.slice(0, 2).reverse(),
  );
  const stable = { ...c, sticky_seconds: undefined, strategy: "stable" };
  const next = {
    ...stable,
    targets: targets.map((t) =>
      t.backup ? t : { ...t, maintenance: "drain" },
    ),
  };
  assert.deepEqual(preferredTargets(next.targets), [targets[2]]);
  assert.deepEqual(distribution(next, stable), {
    shares: [4096],
    changed: 4096,
    changedIPs: 4096,
  });
  assert.equal(distribution(stable, stable).shares.length, 2);
  assert.equal(blocker(next), undefined);
  assert.equal(
    blocker({ ...c, targets: [targets[2], targets[2]] }).message,
    "nftPrimaryRequired",
  );
});
test("timed policy respects ports, addresses, strategy and bounds", () => {
  for (const n of [5, 604800])
    assert.equal(blocker({ ...c, sticky_seconds: n }), undefined);
  for (const n of [0, 3, 604801, 1.5])
    assert.equal(blocker({ ...c, sticky_seconds: n }).message, "nftTTLRange");
  assert.equal(blocker({ ...c, strategy: "stable" }).message, "nftTTLRange");
  assert.equal(
    blocker({ ...c, ports: "4900-4910", port_mode: "same" }).message,
    "nftPorts",
  );
  assert.equal(
    blocker({ ...c, targets: [targets[0], { ...targets[1], ip: "a.example" }] })
      .message,
    "nftLiteral",
  );
  const v6 = {
    ...c,
    bind: "::",
    targets: targets.map((t, i) => ({
      ...t,
      ip: "2001:db8::" + i,
      port: 8000 + i,
    })),
  };
  assert.equal(blocker(v6).message, "nftPorts");
  assert.equal(blocker({ ...v6, port_mode: "same" }), undefined);
});
test("time labels and cross-engine drafts preserve explicit choices", () => {
  const t = (k) => k + " {n}";
  assert.equal(durationText(604800, t), "nftDays 7");
  assert.equal(durationText(123, t), "nftSeconds 123");
  assert.equal(policyLabel(c, t), "random {n} · nftMinutes 30");
  const intent = intentOf(c);
  const cap = {
    id: "iptables",
    protocols: ["both"],
    strategies: ["single", "random"],
  };
  const other = moveToEngine(c, cap, { intent, defaults: {} });
  assert.equal(other.sticky_seconds, undefined);
  const back = moveToEngine(
    other,
    { ...cap, id: "nftables", nft_policy: true },
    { intent, saved: c, defaults: {} },
  );
  assert.equal(back.sticky_seconds, 1800);
});
