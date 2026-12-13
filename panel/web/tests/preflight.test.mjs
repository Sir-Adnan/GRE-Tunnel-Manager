import test from "node:test";
import assert from "node:assert/strict";
import {
  locksOut,
  portTest,
  testTargets,
} from "../src/features/connections/form/preflight.ts";
const base = {
  id: "",
  engine: "nftables",
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "443",
  port_mode: "",
  targets: [{ ip: "203.0.113.5", port: 8443, weight: 1 }],
};

test("ports are tested only once they are a valid list", () => {
  assert.equal(portTest({ ...base, ports: "" }), undefined);
  assert.equal(portTest({ ...base, ports: "70000" }), undefined);
  assert.equal(portTest(base).ports, "443");
  assert.equal("id" in portTest(base), false);
  assert.equal(portTest({ ...base, id: "CONN1" }).id, "CONN1");
});
test("a destination is tried on the port traffic reaches", () => {
  assert.deepEqual(testTargets(base, {}), [
    { address: "203.0.113.5", port: 8443 },
  ]);
  assert.deepEqual(
    testTargets({ ...base, ports: "2000-2010", port_mode: "same" }, {}),
    [{ address: "203.0.113.5", port: 2000 }],
  );
  assert.deepEqual(
    testTargets(
      {
        ...base,
        ports: "2000-2010",
        port_mode: "map",
        remote_ports: "3000-3010",
      },
      {},
    ),
    [{ address: "203.0.113.5", port: 3000 }],
  );
});
test("domains are tried on their addresses and half-typed ones are skipped", () => {
  const value = {
    ...base,
    targets: [
      { ip: "b.example.com", port: 443, weight: 1 },
      { ip: "", port: 443, weight: 1 },
      { ip: "203.0", port: 443, weight: 1 },
    ],
  };
  assert.deepEqual(testTargets(value, {}), []);
  assert.deepEqual(
    testTargets(value, { "b.example.com": ["203.0.113.1", "2001:db8::1"] }).map(
      (t) => t.address,
    ),
    ["203.0.113.1", "2001:db8::1"],
  );
});
test("only a kernel forward of SSH can lock a person out", () => {
  const ssh = { port: 22, protocol: "tcp", process: "sshd" };
  assert.equal(locksOut("nftables", ssh), true);
  assert.equal(locksOut("haproxy", ssh), false);
  assert.equal(
    locksOut("nftables", { port: 443, protocol: "tcp", process: "nginx" }),
    false,
  );
  assert.equal(
    locksOut("nftables", { port: 2222, protocol: "tcp", process: "sshd" }),
    true,
  );
});
