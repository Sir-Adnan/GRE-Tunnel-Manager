import test from "node:test";
import assert from "node:assert/strict";
import {
  counterpart,
  freeServers,
  linkBlock,
  linkEnds,
  linkFacts,
  linkNotes,
  linkTone,
  listLinks,
  missingSide,
  serverLinks,
  usersPort,
} from "../src/features/nodes/links/link-model.ts";
import {
  canComplete,
  linkAction,
  linkChanges,
  linkDraft,
  linkProblem,
  linkUpdate,
  mtuOnly,
  takenLinkPort,
} from "../src/features/nodes/links/link-edit.ts";
import {
  jobState,
  jobTouches,
  jobWork,
  jobCode,
} from "../src/features/nodes/jobs/pair-jobs.ts";
import { nodesTab, openTunnel } from "../src/features/nodes/tabs.ts";

const base = {
  description: "",
  configured: true,
  status: "active",
  boot: "enabled",
};
const gre = (id, role, bind, remote, extra = {}) => ({
  ...base,
  id: `gre-tun-${id}`,
  engine: "gre",
  name: `GRE ${id}`,
  role,
  bind,
  remote,
  mtu: 1430,
  inner: `10.0.${id}.0`,
  ...extra,
});
const reverse = (engine, role, name, extra = {}) => ({
  ...base,
  id: `gtm-${engine}-${role}-${name}`,
  engine,
  role,
  name,
  ...extra,
});
const node = (id, addresses, resources = [], extra = {}) => ({
  id,
  name: id,
  revision: `rev-${id}`,
  local: id === "local",
  status: "online",
  protocol: 1,
  version: "1.8.1",
  capabilities: ["inventory.read", "connections.pair.v1"],
  inventory: {
    host: { addresses, public_ip: addresses[0] },
    resources,
    connections: [],
    components: [],
  },
  ...extra,
});
const word = (key) => key;

const tehran = node(
  "local",
  ["203.0.113.10"],
  [
    gre(1, "iran", "203.0.113.10", "198.51.100.1", { peer: "10.0.1.1" }),
    gre(2, "iran", "203.0.113.10", "198.51.100.2"),
    gre(9, "iran", "203.0.113.10", "192.0.2.77"),
    reverse("backhaul", "entrance", "par-1a2b3c", {
      bind: "203.0.113.10",
      port: 443,
      control: 7000,
      transport: "wss",
      protocol: "tcp",
      target: "127.0.0.1:8443",
    }),
  ],
);
const berlin = node(
  "berlin",
  ["198.51.100.1"],
  [
    gre(1, "kharej", "198.51.100.1", "203.0.113.10", {
      mtu: 1400,
      peer: "10.0.1.2",
      name: "Berlin main",
    }),
  ],
  {
    probes: {
      seen: "",
      report: {
        host: {},
        tunnels: [{ id: "gre-tun-1", ok: true, up: true, rtt_ms: 41 }],
      },
    },
  },
);
const paris = node(
  "paris",
  ["198.51.100.2"],
  [
    reverse("backhaul", "destination", "par-1a2b3c", {
      remote: "203.0.113.10",
      control: 7000,
      transport: "wss",
    }),
  ],
);
const rome = node(
  "rome",
  ["198.51.100.3"],
  [
    reverse("gost", "destination", "x", {
      remote: "198.51.100.4",
      control: 7000,
      transport: "tcp",
      public: 443,
      target: "127.0.0.1:80",
      protocol: "both",
    }),
  ],
);
const oslo = node(
  "oslo",
  ["198.51.100.4"],
  [
    reverse("gost", "entrance", "x", {
      bind: "198.51.100.4",
      port: 443,
      control: 7000,
      transport: "tcp",
      protocol: "both",
    }),
  ],
);
const lima = node("lima", ["198.51.100.5"]);
const all = [tehran, berlin, paris, rome, oslo, lima];
const links = serverLinks(all);
const by = (exit, engine) =>
  links.find(
    (l) => l.exit.node.id === exit && (!engine || l.engine === engine),
  );

test("every tunnel between joined servers is one link, whoever has the panel", () => {
  assert.deepEqual(
    links
      .map((l) => [
        l.engine,
        l.entrance.node.id,
        l.exit.node.id,
        !missingSide(l),
      ])
      .sort(),
    [
      ["backhaul", "local", "paris", true],
      ["gost", "oslo", "rome", true],
      ["gre", "local", "berlin", true],
      ["gre", "local", "paris", false],
    ],
  );
  // A name given on either server wins over "GRE 1".
  assert.equal(by("berlin").name, "Berlin main");
  assert.equal(new Set(links.map((l) => l.id)).size, links.length);
  assert.equal(counterpart("gtm-frp-entrance-a-b"), "gtm-frp-destination-a-b");
  assert.equal(counterpart("gre-tun-4"), "gre-tun-4");
});

test("a name shared by strangers does not join them", () => {
  const lone = (id, ip, role, remote) =>
    node(id, [ip], [reverse("frp", role, "main", remote ? { remote } : {})]);
  // Two exits that know only the name both belong to the one entrance with it.
  assert.equal(
    serverLinks([
      lone("a", "192.0.2.1", "entrance"),
      lone("b", "192.0.2.2", "destination"),
      lone("c", "192.0.2.3", "destination"),
    ]).filter((l) => l.entrance.node.id === "a").length,
    2,
  );
  // An exit that dials another address is not this entrance's.
  assert.equal(
    serverLinks([
      lone("a", "192.0.2.1", "entrance"),
      lone("b", "192.0.2.2", "destination", "192.0.2.99"),
    ]).length,
    0,
  );
  // A revoked server's last report is history.
  assert.equal(
    serverLinks([tehran, { ...berlin, status: "revoked" }]).length,
    0,
  );
});

test("notes name the server that needs attention, and the tone follows", () => {
  assert.deepEqual(
    linkNotes(by("berlin")).map((n) => [n.key, n.value]),
    [["linkMtuDiffers", "1430 / 1400"]],
  );
  assert.equal(linkTone(by("berlin")), "warn");
  assert.deepEqual(
    linkNotes(by("paris", "gre")).map((n) => [n.key, n.value]),
    [["linkMissing", "paris"]],
  );
  assert.equal(linkTone(by("rome")), "ok");
  const change = (side, extra) => ({
    ...by("rome"),
    [side]: { ...by("rome")[side], end: { ...by("rome")[side].end, ...extra } },
  });
  const off = { status: "inactive", boot: "disabled" };
  assert.equal(linkNotes(change("exit", off))[0].key, "linkOneOff");
  assert.equal(linkTone(change("exit", off)), "warn");
  assert.equal(linkTone(change("exit", { status: "failed" })), "problem");
  const both = change("exit", off);
  assert.equal(
    linkTone({
      ...both,
      entrance: { ...both.entrance, end: { ...both.entrance.end, ...off } },
    }),
    "off",
  );
  const silent = {
    ...berlin,
    probes: {
      seen: "",
      report: { host: {}, tunnels: [{ id: "gre-tun-1", ok: false, up: true }] },
    },
  };
  assert.equal(linkTone(serverLinks([tehran, silent])[0]), "problem");
});

test("facts come from the end that knows them", () => {
  const f = linkFacts(by("paris", "backhaul"));
  assert.deepEqual(
    [f.public, f.control, f.transport, f.targetIP, f.targetPort, f.address],
    [443, 7000, "wss", "127.0.0.1", 8443, "203.0.113.10"],
  );
  assert.equal(usersPort(by("rome")), 443);
  assert.equal(usersPort(by("berlin")), undefined);
  assert.equal(linkEnds(by("berlin")).from.detail, "10.0.1.2");
});

test("the list filters by state, engine and server and finds by address", () => {
  const rows = links.map((link) => ({
    link,
    notes: linkNotes(link),
    tone: linkTone(link),
  }));
  const ids = (filter) =>
    listLinks(rows, filter).map(
      (r) => `${r.link.engine}:${r.link.exit.node.id}`,
    );
  assert.deepEqual(ids({}), [
    "gre:berlin",
    "gre:paris",
    "backhaul:paris",
    "gost:rome",
  ]);
  assert.deepEqual(ids({ state: "ok" }).sort(), [
    "backhaul:paris",
    "gost:rome",
  ]);
  assert.deepEqual(ids({ server: "oslo" }), ["gost:rome"]);
  assert.deepEqual(ids({ engine: "gost" }), ["gost:rome"]);
  assert.deepEqual(ids({ query: "198.51.100.1" }), ["gre:berlin"]);
  assert.equal(listLinks(rows, { sort: "status" })[0].tone, "warn");
  assert.deepEqual(
    freeServers(all, links).map((n) => n.id),
    ["lima"],
  );
});

test("a change needs both servers online, allowed and new enough", () => {
  const swap = (node) => serverLinks([tehran, node])[0];
  assert.equal(linkBlock(by("berlin")), undefined);
  assert.deepEqual(linkBlock(swap({ ...berlin, status: "offline" })), {
    code: "offline",
    server: "berlin",
  });
  assert.equal(
    linkBlock(swap({ ...berlin, capabilities: ["inventory.read"] })).code,
    "readOnly",
  );
  assert.equal(
    linkBlock(swap({ ...berlin, version: "1.8.0" })).code,
    "outdated",
  );
});

test("an edit sends both ends what they must agree on", () => {
  const link = by("paris", "backhaul");
  const draft = {
    ...linkDraft(link),
    kind: "gost",
    transport: "mwss",
    public: "8443",
    name: "Paris",
  };
  assert.equal(linkProblem(link, draft), undefined);
  assert.deepEqual(
    linkChanges(link, draft, word).map((c) => c.key),
    ["reverseEngine", "transport", "pairPublicPort"],
  );
  const body = linkUpdate("id", link, draft);
  assert.deepEqual(body.entrance, {
    node: { id: "local", revision: "", address: "203.0.113.10" },
    service: "gtm-backhaul-entrance-par-1a2b3c",
  });
  assert.deepEqual(body.exit, {
    node: { id: "paris", revision: "rev-paris", address: "" },
    service: "gtm-backhaul-destination-par-1a2b3c",
  });
  assert.deepEqual(
    [
      body.kind,
      body.transport,
      body.control_port,
      body.public_port,
      body.local_port,
    ],
    ["gost", "mwss", 7000, 8443, 8443],
  );
  // Only a new name: no settings travel, so nothing restarts.
  assert.equal(
    linkUpdate("id", link, { ...linkDraft(link), name: "Paris" }).kind,
    undefined,
  );
  assert.deepEqual(linkAction("id", link, "off").action, "off");
});

test("wrong values and taken ports are refused before anything is sent", () => {
  const link = by("paris", "backhaul");
  const draft = linkDraft(link);
  assert.equal(linkProblem(link, { ...draft, name: "پاریس" }), "name");
  assert.equal(linkProblem(link, { ...draft, control: "443" }), "portsEqual");
  assert.equal(linkProblem(link, { ...draft, public: "70000" }), "ports");
  assert.equal(linkProblem(link, { ...draft, serviceIP: "" }), "service");
  const busy = {
    ...tehran,
    inventory: {
      ...tehran.inventory,
      connections: [{ engine: "nftables", enabled: true, ports: "2000-2100" }],
    },
  };
  const there = serverLinks([busy, paris]).find((l) => l.engine === "backhaul");
  assert.equal(takenLinkPort(there, { ...draft, public: "2050" }), 2050);
  // The tunnel's own ports may trade places.
  assert.equal(
    takenLinkPort(there, { ...draft, public: "7000", control: "443" }),
    undefined,
  );
  const g = by("berlin");
  assert.equal(
    linkProblem(g, { ...linkDraft(g), exitAddress: "2001:db8::1" }),
    "family",
  );
  assert.equal(linkProblem(g, { ...linkDraft(g), mtu: "1500" }), "mtu");
});

test("a missing end is made again with the settings of the other", () => {
  const link = by("paris", "gre");
  const body = linkUpdate("id", link, linkDraft(link));
  assert.equal(body.exit.missing, true);
  assert.deepEqual(
    [body.kind, body.mtu, body.exit.service, body.exit.node.address],
    ["gre", 1430, "gre-tun-2", "198.51.100.2"],
  );
  assert.equal(canComplete(link), true);
  const own = {
    ...link,
    entrance: {
      ...link.entrance,
      end: { ...link.entrance.end, inner: "172.16.5.0" },
    },
  };
  assert.equal(canComplete(own), false);
});

test("an older Agent still takes a change of the MTU alone", () => {
  const link = serverLinks([tehran, { ...berlin, version: "1.8.0" }])[0];
  const draft = { ...linkDraft(link), mtu: "1380" };
  assert.deepEqual(mtuOnly("id", link, draft), {
    id: "id",
    gre_id: 1,
    mtu: 1380,
    entrance_old: 1430,
    exit_old: 1400,
    entrance: { id: "local", revision: "", address: "203.0.113.10" },
    exit: { id: "berlin", revision: "rev-berlin", address: "198.51.100.1" },
  });
  assert.equal(
    mtuOnly("id", link, { ...draft, exitAddress: "198.51.100.9" }),
    undefined,
  );
  assert.equal(
    mtuOnly(
      "id",
      serverLinks([tehran, { ...berlin, version: "1.7.0" }])[0],
      draft,
    ),
    undefined,
  );
});

test("a job says what it does, where it failed and what it holds", () => {
  const steps = [
    { node: "local", service: "gtm-gost-entrance-x" },
    { node: "rome", service: "gtm-gost-destination-x" },
  ];
  assert.deepEqual(jobWork({ kind: "link-update", steps }), {
    work: "job_update",
    engine: "gost",
  });
  assert.deepEqual(jobWork({ kind: "frp", steps }), {
    work: "job_create",
    engine: "frp",
  });
  assert.equal(
    jobState({ kind: "link-off", state: "succeeded", steps }),
    "job_succeeded",
  );
  assert.equal(
    jobState({ kind: "gre", state: "succeeded", steps }),
    "pair_succeeded",
  );
  assert.equal(jobCode({ steps, reason: "previous_kept" }), "previous_kept");
  const ends = [{ node: "rome", service: "gtm-gost-destination-x" }];
  assert.equal(jobTouches({ state: "applying", steps }, ends), true);
  assert.equal(jobTouches({ state: "succeeded", steps }, ends), false);
  const mtu = [{ node: "rome", service: "gre-tun-4 mtu 1400 -> 1380" }];
  assert.equal(
    jobTouches({ state: "applying", steps: mtu }, [
      { node: "rome", service: "gre-tun-4" },
    ]),
    true,
  );
});

test("old links open the merged list, and a server proposes its own tunnel", () => {
  assert.deepEqual(["hub", "pairs", "links", "lab", "x", null].map(nodesTab), [
    "links",
    "links",
    "links",
    "lab",
    "servers",
    "servers",
  ]);
  assert.deepEqual(openTunnel(lima, all), {
    kind: "new",
    entrance: "local",
    exits: ["lima"],
  });
  assert.deepEqual(openTunnel(tehran, all), { kind: "new", entrance: "local" });
});
