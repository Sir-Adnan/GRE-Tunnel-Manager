import assert from "node:assert/strict";
import test from "node:test";
import {
  echoProblem,
  parseTrusted,
  withEcho,
} from "../src/features/firewall/echo.ts";
import { sameSettings, wantsRules } from "../src/features/firewall/model.ts";
import {
  failoverSchedule,
  protectionOf,
  sameProtection,
} from "../src/features/connections/protection.ts";

const base = {
  access: [],
  exceptions: [],
  ufw: [],
  smtp: false,
  private_ranges: false,
};
test("echo settings preserve unrelated families, sources and the default", () => {
  const a = withEcho(base, "4", {
    mode: "allow",
    sources: parseTrusted("192.0.2.1،192.0.2.2 192.0.2.1"),
  });
  assert.deepEqual(a.echo[4].sources, ["192.0.2.1", "192.0.2.2"]);
  const b = withEcho(a, "6", { mode: "block", interface: "eth0" });
  assert.equal(wantsRules(b), true);
  assert.equal(echoProblem(b), undefined);
  assert.equal(sameSettings(a, b), false);
  assert.equal(sameSettings(a, withEcho(b, "6")), true);
  assert.equal(sameSettings(base, withEcho(a, "4")), true);
  assert.equal(wantsRules(base), false);
});
test("echo editing rejects empty, mixed-family and out-of-range choices", () => {
  for (const sources of [[], ["2001:db8::1"], ["192.0.2.1", "invalid"]])
    assert.ok(echoProblem(withEcho(base, "4", { mode: "allow", sources })));
  for (const rate of [0, 1001, 1.1, NaN])
    assert.ok(echoProblem(withEcho(base, "6", { mode: "limit", rate })));
});
test("automatic is the legacy choice and only traffic-only checks disable failover", () => {
  const s = {
    enabled: true,
    failover: ["F000001"],
    interval: 30,
    failover_interval: 5,
  };
  const v = protectionOf(s, "F000001");
  assert.ok(sameProtection(v, { ...v, check: { method: "auto" } }));
  const p = protectionOf(
    { ...s, checks: { F000001: { method: "tcp", port: 8443 } } },
    "F000001",
  );
  assert.equal(p.check.port, 8443);
  assert.ok(!sameProtection(v, p));
  assert.ok(!sameProtection(p, { ...p, check: { method: "tcp", port: 443 } }));
  assert.equal(
    failoverSchedule(s, { ...p, check: { method: "passive" } }, true),
    undefined,
  );
  assert.ok(failoverSchedule(s, { ...p, check: { method: "hybrid" } }, true));
});
