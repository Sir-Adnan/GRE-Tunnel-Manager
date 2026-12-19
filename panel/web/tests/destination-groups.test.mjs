import test from "node:test";
import assert from "node:assert/strict";
import {
  groups,
  bulk,
  initial,
  impact,
  problem,
  operation,
  wallTime,
} from "../src/features/connections/groups/plan.ts";

const targets = [1, 2, 3].map((i) => ({
  ip: "192.0.2." + i,
  port: 443,
  weight: i,
}));
const rows = [1, 2, 3].map((i) => ({
  id: "F00000" + i,
  revision: "revision" + i,
  name: "c" + i,
  ports: "490" + i,
  protocol: "both",
  bind: "0.0.0.0",
  strategy: i === 3 ? "single" : "stable",
  engine: "nftables",
  targets: i === 3 ? [targets[0]] : targets,
  destination_group: i === 3 ? undefined : "DE",
}));
test("unfiltered union covers removed and added members", () => {
  const d = initial(rows, "DE");
  d.members = ["F000002", "F000003"];
  d.targets = bulk(targets, "port", 43582);
  const changes = impact(rows, d);
  assert.equal(changes.length, 3);
  assert.equal(changes[0].after.destination_group, undefined);
  assert.equal(changes[0].after.targets[0].port, 443);
  assert.equal(changes[2].after.strategy, "stable");
  assert.equal(changes[2].after.targets[0].port, 43582);
  const job = operation(rows, d, 5);
  assert.equal(job.safe_minutes, 5);
  assert.deepEqual(
    job.selected.map((s) => s.revision),
    rows.map((c) => c.revision),
  );
  assert.equal(groups(rows).get("DE").length, 2);
});
test("templates do not adopt group names and inputs are checked", () => {
  const d = initial(rows, "", "template");
  d.targets = bulk(targets, "reserve");
  assert.equal(d.name, "");
  assert.equal(d.targets[2].backup, true);
  const [{ before, after }] = impact(rows, d);
  assert.equal(before.strategy, "single");
  assert.equal(after.strategy, "stable");
  assert.equal(after.destination_group, undefined);
  assert.equal(after.ports, before.ports);
  assert.equal(problem(rows, d, 0), "");
  assert.equal(
    problem(rows, { ...d, targets: [targets[0], targets[0]] }, 0),
    "dgEndpoint",
  );
  assert.equal(
    problem(rows, { ...d, mode: "group", name: "DE" }, 0),
    "dgNameHint",
  );
  assert.equal(
    problem(
      rows,
      {
        ...d,
        mode: "group",
        name: "DE2",
        window: { index: 1, start: 60, end: 62 },
      },
      0,
    ),
    "dgBadTime",
  );
  assert.ok(wallTime(1800000000).includes("T"));
});
test("dissolving and cancellation release only the scheduled drain", () => {
  const a = rows.slice(0, 2).map((c) => ({
    ...c,
    drain_window: { index: 1, start: 1, end: 65 },
    targets: c.targets.map((t, i) => ({
      ...t,
      maintenance: i === 0 ? undefined : "drain",
    })),
  }));
  for (const mode of ["dissolve", "cancel"]) {
    const change = impact(a, initial(a, "DE", mode))[0].after;
    assert.equal(change.drain_window, undefined);
    assert.equal(change.targets[1].maintenance, undefined);
    assert.equal(change.targets[2].maintenance, "drain");
    assert.equal(
      change.destination_group,
      mode === "cancel" ? "DE" : undefined,
    );
  }
});
