import test from "node:test";
import assert from "node:assert/strict";
import {
  connectLines,
  connectProblem,
  connectRequest,
  defaultPorts,
  takenPort,
} from "../src/features/nodes/connect/connect-model.ts";
import { hubExits } from "../src/features/nodes/hub-model.ts";
import {
  jobCode,
  jobProgress,
  jobsInSight,
} from "../src/features/nodes/jobs/pair-jobs.ts";
import { peerCode, readPeerCode } from "../src/features/reverse/peer-code.ts";

const node = (id, address, extra = {}, inventory = {}) => ({
  id,
  name: id,
  revision: id === "local" ? "" : `rev-${id}`,
  local: id === "local",
  status: "online",
  protocol: 1,
  version: "1.8.1",
  capabilities: ["inventory.read", "connections.pair.v1"],
  inventory: {
    host: { addresses: [address] },
    resources: [],
    connections: [],
    components: [],
    ...inventory,
  },
  ...extra,
});
const here = node("local", "203.0.113.10");
const berlin = node("berlin", "198.51.100.1");
const paris = node("paris", "198.51.100.2");
const exits = hubExits([here, berlin, paris]);
const plan = {
  kind: "backhaul",
  transport: "tcp",
  protocol: "tcp",
  address: " 203.0.113.10 ",
  mtu: 1430,
  control: 7000,
  public: 443,
  localIP: "127.0.0.1",
  localPort: 8443,
  name: "",
};

test("one exit may be named; several take their servers' names", () => {
  const one = connectRequest("a", { ...plan, name: " edge " }, here, [
    exits[0],
  ]);
  assert.equal(one.exits[0].name, "edge");
  const two = connectRequest("a", { ...plan, name: "edge" }, here, exits);
  assert.deepEqual(
    two.exits.map((e) => [e.name, e.control_port, e.public_port]),
    [
      ["berlin", 7000, 443],
      ["paris", 7001, 444],
    ],
  );
});

test("the request carries GRE or reverse settings, never both", () => {
  const reverse = connectRequest(
    "a",
    { ...plan, kind: "rathole", transport: "tcp" },
    here,
    [exits[0]],
  );
  assert.deepEqual(reverse.entrance, {
    id: "local",
    revision: "",
    address: "203.0.113.10",
  });
  // A reverse exit dials the entrance; its address is not sent.
  assert.equal(reverse.exits[0].node.address, "");
  assert.equal(reverse.exits[0].gre_id, 0);
  assert.equal(reverse.mtu, undefined);
  // rathole presets say "tcp" for Noise; the hub gets the real transport.
  assert.equal(reverse.transport, "noise");
  const gre = connectRequest("a", { ...plan, kind: "gre" }, here, exits);
  assert.deepEqual(
    gre.exits.map((e) => [e.gre_id, e.node.address, e.control_port]),
    [
      [1, "198.51.100.1", undefined],
      [2, "198.51.100.2", undefined],
    ],
  );
  assert.equal(gre.kind, undefined);
  assert.equal(gre.mtu, 1430);
});

test("a panel abroad sends itself as the exit of the joined entrance", () => {
  const request = connectRequest(
    "a",
    plan,
    berlin,
    hubExits([here, berlin], berlin),
  );
  assert.deepEqual(request.entrance.id, "berlin");
  assert.equal(request.entrance.revision, "rev-berlin");
  assert.deepEqual(request.exits[0].node, {
    id: "local",
    revision: "",
    address: "",
  });
});

test("default ports skip what the entrance already listens on", () => {
  const busy = node(
    "local",
    "203.0.113.10",
    {},
    {
      resources: [{ role: "entrance", port: 8443, control: 7000 }],
      connections: [{ engine: "nftables", enabled: true, ports: "443" }],
    },
  );
  assert.deepEqual(defaultPorts(busy, 1), { public: 2053, control: 7100 });
  assert.deepEqual(defaultPorts(undefined, 2), { public: 443, control: 7000 });
  assert.equal(takenPort(plan, busy, 1), 443);
  assert.equal(
    takenPort({ ...plan, public: 2053, control: 7100 }, busy, 1),
    undefined,
  );
  assert.equal(takenPort({ ...plan, kind: "gre" }, busy, 1), undefined);
});

test("the form says what stops it", () => {
  const code = (p, e = here, x = exits) => connectProblem(p, e, x)?.code;
  assert.equal(code(plan), undefined);
  assert.equal(code(plan, null), "entrance");
  assert.equal(code(plan, here, []), "exits");
  assert.equal(code({ ...plan, address: " " }), "address");
  assert.equal(code({ ...plan, control: 444 }), "ports");
  assert.equal(code({ ...plan, kind: "gre", mtu: 1500 }), "mtu");
  const old = hubExits([here, { ...berlin, version: "1.7.0" }]);
  assert.equal(code(plan, here, old), "outdated");
  assert.equal(
    connectLines({ ...plan, public: 65535 }, here, exits),
    undefined,
  );
});

test("jobs under way and recent failures stay in sight", () => {
  const now = Date.parse("2026-12-12T12:00:00Z");
  const job = (state, minutes, steps = []) => ({
    id: state + minutes,
    state,
    created: new Date(now - minutes * 60000).toISOString(),
    steps,
  });
  assert.deepEqual(
    jobsInSight(
      [
        job("queued", 90),
        job("succeeded", 1),
        job("rolled_back", 5),
        job("rolled_back", 45),
        job("needs_attention", 600),
      ],
      now,
    ).map((j) => j.id),
    ["queued90", "rolled_back5", "needs_attention600"],
  );
  const steps = [{ result: { state: "prepared" } }, {}];
  assert.ok(
    jobProgress(job("preparing", 1, steps)) >
      jobProgress(job("preparing", 1, [{}, {}])),
  );
  assert.ok(
    jobProgress(job("applying", 1, steps)) <
      jobProgress(job("confirming", 1, [{}, {}])),
  );
  assert.equal(
    jobCode(
      job("rolled_back", 1, [{}, { result: { state: "failed", code: "x" } }]),
    ),
    "x",
  );
});

test("a settings code carries the link to the other panel with the other role", () => {
  const draft = {
    engine: "gost",
    role: "entrance",
    host: "203.0.113.10",
    control: 7000,
    public: 443,
    protocol: "both",
    transport: "mwss",
    mux: false,
    group: "tunnel",
    token: "a".repeat(64),
    name: "tunnel-443",
    local_ip: "127.0.0.1",
    local_port: 8443,
  };
  const code = peerCode(draft);
  assert.match(code, /^gtm-reverse-1\.[A-Za-z0-9_-]+$/);
  const read = readPeerCode(`  ${code}\n`);
  assert.equal(read.role, "destination");
  assert.equal(read.host, "203.0.113.10");
  assert.equal(read.token, draft.token);
  // Each server knows its own service address; it is not handed over.
  assert.equal("local_ip" in read, false);
  assert.equal(
    readPeerCode(peerCode({ ...draft, engine: "rathole", transport: "tcp" }))
      .transport,
    "noise",
  );
});

test("a settings code with anything the form would refuse is refused", () => {
  const pack = (value) =>
    "gtm-reverse-1." + Buffer.from(JSON.stringify(value)).toString("base64url");
  const good = {
    engine: "backhaul",
    role: "destination",
    host: "203.0.113.10",
    control: 7000,
    public: 443,
    protocol: "tcp",
    transport: "wss",
    mux: false,
    group: "tunnel",
    token: "a".repeat(64),
  };
  assert.ok(readPeerCode(pack(good)));
  for (const bad of [
    { engine: "ssh" },
    { role: "admin" },
    { host: "evil.example/x" },
    { control: 0 },
    { public: "443" },
    { transport: "carrier-pigeon" },
    { protocol: "udp" },
    { token: "short" },
    { group: "a b" },
    { name: "x\ny" },
  ])
    assert.equal(
      readPeerCode(pack({ ...good, ...bad })),
      undefined,
      JSON.stringify(bad),
    );
  assert.equal(readPeerCode("hello"), undefined);
  assert.equal(readPeerCode("gtm-reverse-1.%%%"), undefined);
  assert.equal(readPeerCode(pack(null)), undefined);
});
