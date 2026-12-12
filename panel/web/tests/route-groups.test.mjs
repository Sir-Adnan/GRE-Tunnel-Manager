import test from "node:test";
import assert from "node:assert/strict";
import { routeGroups } from "../src/lib/route-groups.ts";

const tunnel = (id) => ({
  id: `gre-tun-${id}`,
  engine: "gre",
  name: `GRE ${id}`,
  interface: `gre-out-${id}`,
});
const forward = (id, ip) => ({ id, engine: "kernel", targets: [{ ip }] });

test("each tunnel leads its riders; the rest are direct", () => {
  const resources = [tunnel(7), tunnel(8), { id: "frp-1", engine: "frp" }];
  const connections = [
    forward("F1", "10.0.7.1"),
    forward("F2", "203.0.113.9"),
    forward("F3", "10.0.8.2"),
    forward("F4", "10.0.7.2"),
  ];
  const items = ["F1", "F2", "F3", "gre-tun-7", "frp-1", "F4", "gone"];
  const groups = routeGroups(items, (id) => id, resources, connections);
  assert.deepEqual(
    groups.map((g) => [g.tunnel?.id ?? "direct", g.head, g.items]),
    [
      ["gre-tun-7", "gre-tun-7", ["F1", "F4"]],
      ["gre-tun-8", undefined, ["F3"]],
      ["direct", undefined, ["F2", "frp-1", "gone"]],
    ],
  );
});

test("a tunnel with neither a row nor riders in the list is left out", () => {
  const groups = routeGroups(
    ["F2"],
    (id) => id,
    [tunnel(7)],
    [forward("F2", "198.51.100.1")],
  );
  assert.deepEqual(
    groups.map((g) => g.tunnel?.id ?? "direct"),
    ["direct"],
  );
});
