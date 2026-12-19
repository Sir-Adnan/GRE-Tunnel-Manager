import test from "node:test";
import assert from "node:assert/strict";
import { distribution } from "../src/features/connections/form/affinity.ts";
import { blocker } from "../src/features/connections/form/checks.ts";

const targets = Array.from({ length: 8 }, (_, i) => ({
  ip: "192.0.2." + (i + 1),
  port: 43582,
  weight: 1,
}));
const base = {
  engine: "nftables",
  strategy: "stable",
  targets,
  bind: "0.0.0.0",
  ports: "4902",
};
const maintenance = (i, maintenance) => ({
  ...base,
  targets: targets.map((t, j) => (j === i ? { ...t, maintenance } : t)),
});

test("same 4096 assignments as the Bash renderer fixture, minimal movement", () => {
  const { shares, changed } = distribution(base, base);
  assert.deepEqual(shares, [500, 526, 538, 530, 497, 489, 504, 512]);
  assert.equal(changed, 0);
  assert.equal(
    distribution({ ...base, targets: targets.toReversed() }, base).changed,
    0,
  );
  for (const mode of ["drain", "off"]) {
    const next = maintenance(2, mode);
    assert.equal(distribution(next, base).changed, 538);
    assert.equal(distribution(base, next).changed, 538);
  }
  const ninth = {
    ...base,
    targets: [...targets, { ip: "192.0.2.9", port: 43582, weight: 1 }],
  };
  const added = distribution(ninth, base);
  assert.equal(added.changed, added.shares.at(-1));
  const heavy = {
    ...base,
    targets: [{ ...targets[0], weight: 7 }, ...targets.slice(1)],
  };
  const weighted = distribution(heavy, base);
  assert.equal(weighted.changed, weighted.shares[0] - 500);
  assert.ok(weighted.shares[0] > 1900 && weighted.shares[0] < 2200);
});

test("preview respects addresses, prefix, mapped ports and legacy migration", () => {
  const v6 = {
    ...base,
    bind: "::",
    targets: targets.map((t, i) => ({ ...t, ip: "2001:db8::" + i })),
  };
  const expanded = {
    ...v6,
    targets: v6.targets.map((t) => ({
      ...t,
      ip: t.ip.replace("db8::", "0DB8:0:0:0:0:0:"),
    })),
  };
  assert.equal(distribution(expanded, v6).changed, 0);
  assert.equal(
    distribution({ ...v6, strategy: "stable64" }, v6).changed,
    undefined,
  );
  assert.equal(
    distribution({ ...base, port_mode: "map", remote_ports: "43582" }, base)
      .changed,
    0,
  );
  assert.equal(
    distribution({ ...base, port_mode: "same" }, base).changed,
    4096,
  );
  assert.equal(
    distribution({
      ...base,
      targets: [{ ip: "a.example", port: 443, weight: 1 }],
    }),
    undefined,
  );
  assert.equal(
    distribution(base, { ...base, strategy: "roundrobin" }).changed,
    undefined,
  );
  const shift = distribution(base, { ...base, strategy: "source" }).changed;
  assert.ok(shift > 3400 && shift < 3750);
});

test("maintenance never silently reactivates the last destination or transfers to other engines", () => {
  const c = maintenance(0, "off");
  assert.equal(blocker(c), undefined);
  assert.equal(
    blocker({ ...c, targets: c.targets.slice(0, 1) }).message,
    "srvTargetActive",
  );
  assert.equal(
    blocker({ ...c, engine: "iptables" }).message,
    "srvTargetEngine",
  );
  assert.equal(
    blocker({ ...c, port_mode: "same", ports: "1-10" }).message,
    "srvTargetPorts",
  );
  assert.equal(
    blocker({ ...c, targets: [...c.targets, { ip: "a.example" }] }).message,
    "srvTargetLiteral",
  );
  assert.equal(
    blocker({ ...c, strategy: "stable64" }).message,
    "srvStableIPv6",
  );
});

test("second ports share each IP's original buckets, including during failover", () => {
  const dual = [...targets, ...targets.map((t) => ({ ...t, port: 43583 }))];
  const { shares } = distribution(base);
  for (const failed of [-1, 2, 10]) {
    const next = distribution(
      {
        ...base,
        targets: dual.map((t, i) =>
          i === failed ? { ...t, maintenance: "off" } : t,
        ),
      },
      base,
    );
    const counts = [...next.shares];
    if (failed >= 0) counts.splice(failed, 0, 0);
    assert.deepEqual(
      shares.map((_, i) => counts[i] + counts[i + 8]),
      shares,
    );
    assert.equal(next.changedIPs, 0);
    assert.ok(next.changed > 0);
  }
});
