import test from "node:test";
import assert from "node:assert/strict";
import { pairReadiness } from "../src/features/nodes/readiness.ts";

const local = {
  local: true,
  status: "online",
  capabilities: ["connections.pair.v1"],
};
const remote = { ...local, local: false };
const listing = (...nodes) => ({ enabled: true, nodes });

test("loading or unavailable inventory never implies enrollment", () => {
  assert.equal(pairReadiness(undefined), "loading");
  assert.equal(pairReadiness(null), "unavailable");
  assert.equal(pairReadiness({ enabled: false, nodes: [local] }), "controller");
  assert.equal(pairReadiness(listing(local)), "invite");
  assert.equal(
    pairReadiness(listing(local, { ...remote, status: "revoked" })),
    "invite",
  );
});

test("an enrolled peer needs a current report and permission, not another invite", () => {
  for (const status of ["waiting", "degraded", "offline"]) {
    assert.equal(
      pairReadiness(listing(local, { ...remote, status })),
      "offline",
    );
  }
  assert.equal(
    pairReadiness(listing(local, { ...remote, capabilities: [] })),
    "permission",
  );
  assert.equal(pairReadiness(listing(local, remote)), "ready");
  assert.equal(
    pairReadiness(
      listing({ ...local, capabilities: [] }, remote, { ...remote }),
    ),
    "ready",
  );
});
