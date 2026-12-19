import test from "node:test";
import assert from "node:assert/strict";
import {
  releaseState,
  needsReview,
  uses,
  releaseNotes,
} from "../src/features/engines/engine-model.ts";
import { reverseChanges, copyOf } from "../src/features/reverse/form/draft.ts";

test("review highlights actionable changes without treating upstream-only package differences as failures", () => {
  const c = {
    id: "haproxy",
    installed: true,
    version: "2.8.30",
    compatibility: "native_required",
  };
  const r = {
    installed: c.version,
    source: "distribution",
    official: "3.5.1",
    update: false,
  };
  assert.equal(needsReview(c, [], r), false);
  assert.equal(needsReview(c, [], { ...r, update: true }), true);
  assert.equal(needsReview({ ...c, compatibility: "mismatch" }, []), true);
  assert.equal(needsReview({ installed: false }, [{ active: true }]), true);
  assert.equal(needsReview({ installed: false }, []), false);
});

test("release labels distinguish package candidates, pending pins and incomplete checks", () => {
  const c = { id: "nftables", installed: true, version: "1.0.9" };
  const r = {
    installed: c.version,
    source: "distribution",
    official: "1.1.7",
    update: false,
  };
  assert.equal(releaseState(c, r), "engRepo");
  assert.equal(releaseState(c, { ...r, source: "upstream" }), "engPending");
  assert.equal(releaseState(c, { ...r, update: true }), "engUpdate");
  assert.equal(releaseState(c, { ...r, official: "" }), "engUnknown");
  assert.equal(releaseState(c, { ...r, error: "apt" }), "engUnknown");
  assert.equal(releaseState(c, { ...r, installed: "1.0.8" }), "engStale");
  assert.equal(
    releaseNotes({
      ...r,
      id: "nftables",
      url: "https://www.netfilter.org/projects/nftables/downloads.html",
    }),
    "https://www.netfilter.org/projects/nftables/files/changes-nftables-1.1.7.txt",
  );
});
test("usage counts configured kernel forwards separately from disabled rows and counts WSS dependencies", () => {
  const inventory = {
    connections: [
      {
        engine: "nftables",
        enabled: true,
        status: "configured",
        targets: [1, 2],
      },
      { engine: "nftables", enabled: false, targets: [3] },
    ],
    resources: [
      {
        id: "gtm-frp-entrance-a",
        engine: "frp",
        role: "entrance",
        transport: "wss",
        status: "active",
      },
    ],
  };
  assert.deepEqual(
    uses(inventory, "nftables").map((x) => x.active),
    [true, false],
  );
  assert.equal(uses(inventory, "haproxy").length, 1);
  assert.equal(uses(inventory, "frp").length, 1);
});
test("FRP settings stay local and a copy cannot inherit a busy metrics port", () => {
  const before = {
    engine: "frp",
    role: "destination",
    transport: "tcp",
    name: "a",
    token: "",
    key: "",
    mux: true,
  };
  const after = { ...before, wire: "v2", metrics_port: 9091 };
  assert.deepEqual(
    reverseChanges(before, after, (k) => k).map((c) => [c.key, c.shared]),
    [
      ["frpWire", false],
      ["frpMetrics", false],
    ],
  );
  const copy = copyOf({ settings: after }, "secret");
  assert.equal(copy.metrics_port, undefined);
  assert.equal(copy.wire, "v2");
});
