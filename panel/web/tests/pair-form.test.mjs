import test from "node:test";
import assert from "node:assert/strict";
import {
  PAIR_KINDS,
  missingOn,
  outdatedFor,
  pairPresets,
  pairRequest,
} from "../src/features/nodes/pair-model.ts";
import { transportsOf } from "../src/features/reverse/engines.ts";

const node = (id, version, installed = [], local = false) => ({
  id,
  name: id,
  local,
  version,
  inventory: { components: installed.map((c) => ({ id: c, installed: true })) },
});

test("every method can be paired; rathole TLS only with two servers", () => {
  assert.deepEqual(PAIR_KINDS, ["gre", "backhaul", "gost", "rathole", "frp"]);
  const single = transportsOf("rathole").map((t) => t.value);
  const paired = transportsOf("rathole", true).map((t) => t.value);
  assert.ok(!single.includes("tls") && !single.includes("wss"));
  assert.ok(paired.includes("tls") && paired.includes("wss"));
  // FRP WSS names a local certificate file, so a pair cannot make it.
  assert.ok(!transportsOf("frp", true).some((t) => t.value === "wss"));
  assert.ok(transportsOf("frp").some((t) => t.value === "wss"));
});

test("older Agents block only the engines they cannot pair", () => {
  const servers = [node("here", "1.8.0", [], true), node("old", "1.7.1")];
  assert.deepEqual(
    outdatedFor("gost", servers).map((n) => n.id),
    ["old"],
  );
  assert.deepEqual(outdatedFor("frp", servers), []);
  assert.deepEqual(outdatedFor("gre", servers), []);
  // The local server is always current.
  assert.deepEqual(outdatedFor("rathole", [node("here", "", [], true)]), []);
});

test("servers without the engine are named for the automatic install", () => {
  const servers = [node("a", "1.8.0", ["gost"]), node("b", "1.8.0", [])];
  assert.deepEqual(
    missingOn("gost", servers).map((n) => n.id),
    ["b"],
  );
  assert.deepEqual(missingOn("gre", servers), []);
});

test("paired presets leave out transports a pair cannot make", () => {
  const presets = [
    { id: "frp-tcp", engine: "frp", transport: "tcp" },
    { id: "frp-wss", engine: "frp", transport: "wss" },
    { id: "rathole-tcp", engine: "rathole", transport: "tcp" },
  ];
  assert.deepEqual(
    pairPresets(presets, "frp").map((p) => p.id),
    ["frp-tcp"],
  );
  assert.deepEqual(
    pairPresets(presets, "rathole").map((p) => p.id),
    ["rathole-tcp"],
  );
});

test("the request carries GRE or reverse settings, never both", () => {
  const draft = {
    id: "c".repeat(32),
    name: "  edge ",
    kind: "gre",
    entrance: { id: "local", revision: "", address: " 192.0.2.1 " },
    destination: { id: "n1", revision: "r", address: "198.51.100.2" },
    greID: 3,
    mtu: 1430,
    transport: "tcp",
    protocol: "tcp",
    controlPort: 7000,
    publicPort: 443,
    localIP: "127.0.0.1",
    localPort: 443,
  };
  const gre = pairRequest(draft);
  assert.equal(gre.name, "edge");
  assert.equal(gre.entrance.address, "192.0.2.1");
  assert.equal(gre.gre_id, 3);
  assert.equal(gre.transport, undefined);
  const reverse = pairRequest({ ...draft, kind: "rathole", transport: "tcp" });
  assert.equal(reverse.gre_id, undefined);
  // rathole presets say "tcp" for Noise; the hub gets the real transport.
  assert.equal(reverse.transport, "noise");
  // A reverse destination dials the entrance; its address is not sent.
  assert.equal(reverse.destination.address, "");
  assert.equal(
    pairRequest({ ...draft, kind: "rathole", transport: "wss" }).transport,
    "wss",
  );
});
