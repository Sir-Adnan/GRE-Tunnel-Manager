import test from "node:test";
import assert from "node:assert/strict";
import {
  copyOf,
  newReverse,
  reverseChanges,
  reverseId,
  savedValue,
} from "../src/features/reverse/form/draft.ts";
import { peerSettings, transportsOf } from "../src/features/reverse/engines.ts";
import { peerCode, readPeerCode } from "../src/features/reverse/peer-code.ts";

const word = (key) => key;
const token = "a".repeat(40);
const settings = {
  engine: "backhaul",
  name: "ist",
  role: "entrance",
  host: "203.0.113.10",
  control: 3080,
  public: 443,
  local_ip: "127.0.0.1",
  local_port: 8443,
  protocol: "tcp",
  transport: "wssmux",
  mux: false,
  token: "",
  group: "",
  key: "",
  certificate: "",
  internal: 0,
};
const saved = { id: "x", revision: "r", settings };
const changed = (from, to) =>
  reverseChanges(from, { ...from, ...to }, word).map((c) => [c.key, c.shared]);

test("an edit lists what changes and whether the other server needs it", () => {
  const value = savedValue(saved);
  assert.deepEqual(changed(value, {}), []);
  assert.deepEqual(changed(value, { control: 3090, transport: "tcp" }), [
    ["transport", true],
    ["controlPort", true],
  ]);
  // Backhaul's destination knows neither the public port nor the service.
  assert.deepEqual(changed(value, { public: 444, local_port: 9000 }), [
    ["publicPort", false],
    ["localPort", false],
  ]);
  assert.deepEqual(changed({ ...value, engine: "gost" }, { public: 444 }), [
    ["publicPort", true],
  ]);
  assert.deepEqual(changed(value, { token }), [["token", true]]);
  assert.ok(
    !JSON.stringify(reverseChanges(value, { ...value, token }, word)).includes(
      token,
    ),
    "the review never shows a token",
  );
});

test("an engine change says so, and that the service address moves here", () => {
  const gost = { ...savedValue(saved), engine: "gost", transport: "mwss" };
  const list = reverseChanges(
    gost,
    { ...gost, engine: "backhaul", transport: "tcp" },
    word,
  );
  assert.deepEqual(
    list.map((c) => [c.key, c.from, c.to]),
    [
      ["reverseEngine", "gost", "backhaul"],
      ["transport", "WSS mux", "TCP"],
      ["localIP", "—", "127.0.0.1"],
      ["localPort", "—", "8443"],
    ],
  );
});

test("what a destination does not know stays empty and is never guessed", () => {
  const value = savedValue({
    ...saved,
    unknown: ["public"],
    settings: {
      ...settings,
      engine: "rathole",
      role: "destination",
      transport: "noise",
    },
  });
  assert.equal(value.public, 0);
  assert.deepEqual(changed(value, { key: "k" }), [["noiseKey", false]]);
});

test("a copy has its own name, token and no certificate of another tunnel", () => {
  const copy = copyOf(
    {
      ...saved,
      settings: { ...settings, engine: "rathole", transport: "tls" },
    },
    token,
  );
  assert.equal(copy.name, "");
  assert.equal(copy.token, token);
  assert.equal(copy.transport, "noise");
  assert.equal(reverseId({ ...copy, name: "b" }), "gtm-rathole-entrance-b");
});

test("an edited TLS tunnel keeps its transport on offer, a new one does not", () => {
  const values = (...args) => transportsOf(...args).map((x) => x.value);
  assert.ok(!values("rathole").includes("tls"));
  assert.ok(values("rathole", false, "tls").includes("tls"));
});

test("a new form starts on the first installed engine or the guide's pick", () => {
  const given = {
    installed: new Set(["gost"]),
    presets: [
      { id: "gost-web", engine: "gost", transport: "mwss", protocol: "tcp" },
    ],
    address: "203.0.113.10",
    token,
  };
  assert.equal(newReverse(undefined, given).engine, "gost");
  const start = { engine: "gost", preset: "gost-web", protocol: "both" };
  const value = newReverse(start, given);
  assert.deepEqual([value.transport, value.protocol], ["mwss", "both"]);
});

test("the code of a saved Noise entrance carries its public key", () => {
  const key = "B".repeat(42) + "A=";
  const draft = {
    ...settings,
    engine: "rathole",
    transport: "noise",
    group: "tunnel",
    token,
    key,
  };
  assert.equal(readPeerCode(peerCode(draft)).key, key);
  assert.deepEqual(peerSettings(draft).at(-1), ["noiseKey", key]);
  // Only an entrance has one to give.
  const other = { ...draft, role: "destination" };
  assert.equal(readPeerCode(peerCode(other)).key, undefined);
});

test("a code leaves out what its end does not know", () => {
  const draft = { ...settings, group: "tunnel", token };
  const code = readPeerCode(
    peerCode({ ...draft, unknown: ["public", "protocol"] }),
  );
  assert.ok(code);
  assert.ok(!("public" in code) && !("protocol" in code));
  assert.equal(code.control, 3080);
  assert.equal(readPeerCode(peerCode(draft)).public, 443);
});
