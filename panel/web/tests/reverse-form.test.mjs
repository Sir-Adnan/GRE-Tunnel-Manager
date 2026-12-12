import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  REVERSE_ENGINE_ORDER,
  engineDefaults,
  hexToken,
  matchingPreset,
  normalTransport,
  peerSettings,
  peerSetsTarget,
  preferredEngine,
  protocolsOf,
  targetOn,
  transportsOf,
} from "../src/features/reverse/engines.ts";
import {
  SCENARIOS,
  parseStart,
  pickId,
  startParam,
} from "../src/features/tunnel-wizard/scenarios.ts";

const presets = JSON.parse(
  readFileSync(
    new URL("../../internal/model/presets.json", import.meta.url),
    "utf8",
  ),
);

test("every reverse preset names a transport its engine offers", () => {
  for (const preset of presets.filter((p) =>
    REVERSE_ENGINE_ORDER.includes(p.engine),
  )) {
    const values = transportsOf(preset.engine).map((item) => item.value);
    assert.ok(
      values.includes(normalTransport(preset.engine, preset.transport)),
      preset.id,
    );
    assert.ok(
      protocolsOf(preset.engine, preset.transport).includes(preset.protocol),
      preset.id,
    );
  }
});

test("rathole's older tcp means Noise; plain and WebSocket stay themselves", () => {
  assert.equal(normalTransport("rathole", "tcp"), "noise");
  assert.equal(normalTransport("rathole", ""), "noise");
  assert.equal(normalTransport("rathole", "plain"), "plain");
  assert.equal(normalTransport("rathole", "websocket"), "websocket");
  assert.equal(normalTransport("gost", "tcp"), "tcp");
});

test("settings mark the preset they match, and only that one", () => {
  const settings = (engine, transport, protocol = "tcp", mux = false) => ({
    engine,
    transport,
    protocol,
    mux,
  });
  assert.equal(
    matchingPreset(presets, settings("gost", "mwss"))?.id,
    "gost-mwss",
  );
  assert.equal(matchingPreset(presets, settings("gost", "h2")), undefined);
  // A protocol of the operator's own keeps the preset it was chosen with.
  assert.equal(
    matchingPreset(presets, settings("backhaul", "tcp", "both"))?.id,
    "backhaul-tcp",
  );
  assert.equal(
    matchingPreset(presets, settings("gost", "grpc", "udp"))?.id,
    "gost-grpc",
  );
  assert.equal(
    matchingPreset(presets, settings("rathole", "noise", "both"))?.id,
    "rathole-both",
  );
  // FRP's TCP preset is the multiplexed one.
  assert.equal(
    matchingPreset(presets, settings("frp", "tcp", "tcp", true))?.id,
    "frp-tcp",
  );
  assert.equal(
    matchingPreset(presets, settings("frp", "tcp", "tcp", false)),
    undefined,
  );
});

test("Backhaul sets the target on the entrance, the others on the destination", () => {
  assert.equal(targetOn("backhaul"), "entrance");
  for (const engine of ["gost", "rathole", "frp"])
    assert.equal(targetOn(engine), "destination");
  assert.equal(peerSetsTarget("gost", "entrance"), true);
  assert.equal(peerSetsTarget("gost", "destination"), false);
  assert.equal(peerSetsTarget("backhaul", "destination"), true);
});

test("the other server gets the opposite role and every shared value", () => {
  const draft = {
    engine: "gost",
    role: "entrance",
    host: "192.0.2.10",
    control: 7000,
    public: 443,
    protocol: "both",
    transport: "mwss",
    mux: false,
    token: "x".repeat(32),
    group: "tunnel",
  };
  const rows = Object.fromEntries(peerSettings(draft));
  assert.equal(rows.role, "destination");
  assert.equal(rows.transport, "WSS mux");
  assert.equal(rows.publicPort, "443");
  assert.equal(rows.token, draft.token);
  // A Backhaul destination has no public port or protocol of its own.
  const backhaul = Object.fromEntries(
    peerSettings({ ...draft, engine: "backhaul", role: "entrance" }),
  );
  assert.equal(backhaul.publicPort, undefined);
  assert.equal(backhaul.protocol, undefined);
  const frp = Object.fromEntries(
    peerSettings({ ...draft, engine: "frp", transport: "tcp", mux: true }),
  );
  assert.equal(frp.mux, "on");
  assert.equal(frp.group, "tunnel");
});

test("a new form starts on the first installed engine in order", () => {
  assert.equal(preferredEngine(new Set()), "backhaul");
  assert.equal(preferredEngine(new Set(["frp", "gost"])), "gost");
  assert.deepEqual(engineDefaults("rathole"), {
    transport: "noise",
    mux: false,
    protocol: "tcp",
  });
  assert.equal(hexToken(new Uint8Array([0, 15, 255])), "000fff");
});

test("every method the guide suggests exists", () => {
  const ids = new Set(presets.map((p) => p.id));
  for (const scenario of SCENARIOS) {
    assert.ok(scenario.picks.length > 0, scenario.id);
    const seen = new Set();
    for (const pick of scenario.picks) {
      assert.ok(!seen.has(pickId(pick)), `${scenario.id}: ${pickId(pick)}`);
      seen.add(pickId(pick));
      if (pick.kind === "gre") continue;
      assert.ok(ids.has(pick.preset), pick.preset);
      assert.equal(
        presets.find((p) => p.id === pick.preset).engine,
        pick.engine,
      );
    }
  }
  // Only GRE can keep the client address.
  assert.deepEqual(SCENARIOS.find((s) => s.id === "client_ip").picks, [
    { kind: "gre" },
  ]);
});

test("the prepared form travels in the address and is checked on the way in", () => {
  const pick = SCENARIOS.find((s) => s.id === "udp").picks[1];
  assert.equal(startParam(pick), "backhaul:backhaul-tcp:both");
  assert.deepEqual(parseStart(startParam(pick)), {
    engine: "backhaul",
    preset: "backhaul-tcp",
    protocol: "both",
  });
  assert.deepEqual(parseStart("gost:gost-mwss:"), {
    engine: "gost",
    preset: "gost-mwss",
    protocol: undefined,
  });
  assert.equal(parseStart("<script>:x"), undefined);
  assert.equal(parseStart(null), undefined);
  assert.equal(parseStart("gost:../x:tcp").preset, undefined);
});
