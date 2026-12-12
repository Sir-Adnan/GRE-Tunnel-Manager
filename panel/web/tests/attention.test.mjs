import test from "node:test";
import assert from "node:assert/strict";
import { attentionItems } from "../src/lib/attention.ts";

test("only enabled services in a failing state and missing engines need attention", () => {
  const items = attentionItems({
    connections: [
      {
        id: "H1",
        name: "Edge",
        engine: "haproxy",
        enabled: true,
        status: "failed",
      },
      {
        id: "H2",
        name: "Off",
        engine: "haproxy",
        enabled: false,
        status: "inactive",
      },
      {
        id: "N1",
        name: "Kernel",
        engine: "nftables",
        enabled: true,
        status: "configured",
      },
      {
        id: "R1",
        name: "Relay",
        engine: "realm",
        enabled: true,
        status: "active",
      },
    ],
    resources: [
      { id: "gre-1", name: "GRE 1", status: "inactive", configured: true },
      { id: "gre-2", name: "GRE 2", status: "inactive", configured: false },
      { id: "gre-3", name: "GRE 3", status: "active", configured: true },
    ],
    components: [
      { id: "haproxy", installed: true },
      { id: "realm", installed: false },
    ],
  });
  assert.deepEqual(
    items.map((item) => `${item.kind}:${item.id}:${item.detail}`),
    ["connection:H1:failed", "resource:gre-1:inactive", "engine:realm:realm"],
  );
});

test("a healthy server has nothing to report", () => {
  assert.deepEqual(
    attentionItems({ connections: [], resources: [], components: [] }),
    [],
  );
});

test("failing checks and firewall findings are listed once, after stopped services", () => {
  const items = attentionItems({
    connections: [
      {
        id: "H1",
        name: "Edge",
        engine: "haproxy",
        enabled: true,
        status: "failed",
      },
      {
        id: "N1",
        name: "Kernel",
        engine: "nftables",
        enabled: true,
        status: "configured",
      },
      {
        id: "N2",
        name: "Pool",
        engine: "nftables",
        enabled: true,
        status: "configured",
      },
    ],
    resources: [],
    components: [],
    blocked: [{ id: "N1", name: "Kernel", key: "cbForwardBlocked" }],
    failing: [
      { owner: "H1", name: "Edge", status: "down" },
      { owner: "N1", name: "Kernel", status: "down" },
      { owner: "N2", name: "Pool", status: "degraded" },
    ],
  });
  assert.deepEqual(
    items.map((i) => [i.kind, i.id, i.detail]),
    [
      ["connection", "H1", "failed"],
      ["firewall", "N1", "cbForwardBlocked"],
      ["health", "N2", "degraded"],
    ],
  );
});

test("a busy server comes after the services it may be slowing down", () => {
  const items = attentionItems({
    connections: [],
    resources: [],
    components: [],
    failing: [{ owner: "F1", name: "Reality", status: "down" }],
    load: [{ id: "cpu", name: "CPU", percent: 93.6 }],
  });
  assert.deepEqual(
    items.map((item) => [item.kind, item.id, item.detail]),
    [
      ["health", "F1", "down"],
      ["load", "cpu", "94"],
    ],
  );
});
