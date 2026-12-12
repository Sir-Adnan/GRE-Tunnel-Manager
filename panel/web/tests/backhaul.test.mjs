import test from "node:test";
import assert from "node:assert/strict";
import {
  BACKHAUL_TRANSPORTS,
  GOST_TRANSPORTS,
  backhaulProtocols,
  protocolFor,
  transportLabel,
} from "../src/features/reverse/engines.ts";

test("Backhaul transports carry only the protocols 0.7.2 supports", () => {
  assert.deepEqual(backhaulProtocols("tcp"), ["tcp", "both"]);
  assert.deepEqual(backhaulProtocols("udp"), ["udp"]);
  for (const transport of ["tcpmux", "ws", "wsmux", "wss", "wssmux"])
    assert.deepEqual(backhaulProtocols(transport), ["tcp"]);
  assert.equal(BACKHAUL_TRANSPORTS.length, 7);
});

test("changing the transport keeps a protocol it still carries", () => {
  assert.equal(protocolFor("backhaul", "tcp", "both"), "both");
  assert.equal(protocolFor("backhaul", "wssmux", "both"), "tcp");
  assert.equal(protocolFor("backhaul", "udp", "tcp"), "udp");
  assert.equal(protocolFor("backhaul", "tcp", "udp"), "tcp");
});

test("GOST offers every relay transport once", () => {
  const values = GOST_TRANSPORTS.map((item) => item.value);
  assert.equal(new Set(values).size, 11);
  assert.equal(transportLabel("gost", "mwss"), "WSS mux");
  assert.equal(transportLabel("gost", "unknown"), "unknown");
});
