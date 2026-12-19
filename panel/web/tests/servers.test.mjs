import test from "node:test";
import assert from "node:assert/strict";
import {
  listServers,
  serverLoad,
  serverNotes,
  serverTone,
} from "../src/features/nodes/servers/server-model.ts";

const node = (name, extra = {}) => ({
  id: name,
  name,
  local: false,
  status: "online",
  version: "1.9.0",
  capabilities: ["inventory.read", "connections.pair.v1"],
  inventory: {
    host: {
      addresses: ["198.51.100.7"],
      memory_total: 1000,
      memory_available: 750,
    },
    resources: [],
  },
  ...extra,
});
const row = (n) => ({
  node: n,
  tone: serverTone(n),
  notes: serverNotes(n, "1.9.0"),
  load: serverLoad(n),
  links: [],
});

test("a server's load is its last report; the panel's own tells its memory", () => {
  assert.deepEqual(serverLoad(node("a")), {
    cpu: undefined,
    memory: 25,
    memoryUsed: 250,
    memoryTotal: 1000,
    flows: undefined,
  });
  const probes = {
    report: {
      host: {
        cpu_percent: 12,
        memory_total: 2000,
        memory_available: 500,
        conntrack_count: 10,
        conntrack_max: 100,
      },
    },
  };
  assert.deepEqual(serverLoad(node("a", { probes })), {
    cpu: 12,
    memory: 75,
    memoryUsed: 1500,
    memoryTotal: 2000,
    flows: 10,
  });
});

test("notes say what keeps a server from being used", () => {
  const keys = (n) => serverNotes(n, "1.9.0").map((x) => x.key);
  assert.deepEqual(keys(node("a")), []);
  assert.deepEqual(keys(node("a", { version: "1.8.0" })), ["serverOld"]);
  assert.deepEqual(keys(node("a", { capabilities: ["inventory.read"] })), [
    "serverReportsOnly",
  ]);
  assert.deepEqual(
    keys(node("a", { status: "revoked", version: "1.2.0" })),
    [],
  );
  assert.deepEqual(keys(node("a", { local: true, version: "1.2.0" })), []);
});

test("revoked servers show only when asked for", () => {
  const rows = [
    node("b"),
    node("a", { status: "offline" }),
    node("c", { status: "revoked" }),
  ].map(row);
  const names = (filter) => listServers(rows, filter).map((r) => r.node.name);
  assert.deepEqual(names({}), ["b", "a"]);
  assert.deepEqual(names({ state: "revoked" }), ["c"]);
  assert.deepEqual(names({ state: "attention" }), ["a"]);
  assert.deepEqual(names({ sort: "name" }), ["a", "b"]);
  assert.deepEqual(names({ sort: "status" }), ["a", "b"]);
  assert.deepEqual(names({ query: "198.51.100.7" }), ["b", "a"]);
});
