import test from "node:test";
import assert from "node:assert/strict";
import {
  addressGone,
  farAddress,
  innerHere,
  isOn,
  listTunnels,
  serverNames,
  tunnelColumns,
  tunnelEnds,
  tunnelKind,
  tunnelNotes,
  tunnelTone,
} from "../src/features/tunnels/model.ts";
import { grePeer } from "../src/features/gre/model.ts";

const word = (key) => key;
const gre = {
  id: "gre-tun-7",
  engine: "gre",
  name: "Frankfurt",
  role: "iran",
  status: "active",
  boot: "enabled",
  bind: "203.0.113.10",
  remote: "198.51.100.70",
  peer: "10.0.7.1",
  inner: "10.0.7.0",
  mtu: 1430,
};
const entrance = {
  id: "gtm-backhaul-entrance-ist",
  engine: "backhaul",
  name: "ist",
  role: "entrance",
  status: "active",
  boot: "enabled",
  bind: "203.0.113.10",
  port: 443,
  protocol: "tcp",
  control: 3080,
  transport: "wssmux",
  target: "127.0.0.1:8443",
};
const destination = {
  id: "gtm-gost-destination-de",
  engine: "gost",
  name: "de",
  role: "destination",
  status: "active",
  boot: "enabled",
  remote: "198.51.100.90",
  public: 8443,
  protocol: "both",
  control: 7443,
  transport: "mwss",
  target: "127.0.0.1:443",
};
const ends = (r, peer, names = new Map()) =>
  tunnelEnds(r, { peer, names, word });

test("a tunnel's state is its service first, then its checks", () => {
  assert.equal(tunnelTone(gre), "ok");
  assert.equal(tunnelTone(gre, { status: "degraded" }), "warn");
  assert.equal(tunnelTone(gre, { status: "down" }), "problem");
  assert.equal(tunnelTone({ ...gre, status: "failed" }), "problem");
  // Turned off on purpose: failing checks are no news.
  const off = { ...gre, status: "inactive", boot: "disabled" };
  assert.equal(tunnelTone(off, { status: "down" }), "off");
  assert.equal(isOn(off), false);
  const stopped = { ...gre, status: "inactive" };
  assert.equal(tunnelTone(stopped), "pending");
  assert.equal(tunnelTone(stopped, { status: "down" }), "problem");
  assert.equal(isOn(stopped), true);
});

test("an end on an address the server lost needs attention", () => {
  assert.equal(tunnelTone(gre, undefined, ["192.0.2.1"]), "warn");
  assert.equal(tunnelTone(gre, undefined, ["203.0.113.10"]), "ok");
  // Without a list of addresses nothing is claimed.
  assert.equal(addressGone(gre, []), false);
  assert.deepEqual(
    tunnelNotes(gre, ["192.0.2.1"], []).map((n) => [n.key, n.tone]),
    [["tunnelAddressGone", "warn"]],
  );
});

test("a GRE route runs from this server to the other one", () => {
  const { from, to } = ends(
    gre,
    "198.51.100.70",
    new Map([["198.51.100.70", "fra"]]),
  );
  assert.deepEqual(
    [from.main, from.place, from.detail],
    ["203.0.113.10", "tunnelHere", "10.0.7.2"],
  );
  assert.deepEqual(
    [to.main, to.place, to.detail],
    ["198.51.100.70", "fra", "10.0.7.1"],
  );
  assert.equal(
    innerHere({ inner: "172.16.5.8", role: "kharej" }),
    "172.16.5.9",
  );
  assert.equal(tunnelKind(gre, word), "tunnelNumber 7 · MTU 1430");
});

test("a reverse route always starts at the entrance", () => {
  const here = ends(entrance, "198.51.100.23");
  assert.deepEqual(
    [here.from.main, here.from.place, here.to.main, here.to.detail],
    ["443", "tunnelHere", "198.51.100.23", "127.0.0.1:8443"],
  );
  const waiting = ends(entrance);
  assert.equal(waiting.to.words, true);
  assert.equal(waiting.to.place, "tunnelPeerUnknown");
  const there = ends(destination, "198.51.100.90");
  assert.deepEqual(
    [there.from.main, there.from.place, there.from.detail, there.to.main],
    ["8443", "tunnelThere", "198.51.100.90", "127.0.0.1:443"],
  );
  // rathole's destination knows no public port, Backhaul's no target.
  const blind = { ...destination, public: undefined, target: undefined };
  const { from, to } = ends(blind, "198.51.100.90");
  assert.deepEqual([from.main, from.icon], ["198.51.100.90", "far"]);
  assert.equal(to.place, "tunnelTargetThere");
});

test("the far server is the saved one, or the one that is connected", () => {
  assert.equal(farAddress(gre), "198.51.100.70");
  const owner = { targets: [{ kind: "service" }, { kind: "link", peer: "x" }] };
  assert.equal(farAddress(entrance, owner), "x");
  const names = serverNames([
    { local: true, name: "me", inventory: { host: { addresses: ["1"] } } },
    {
      name: "gone",
      status: "revoked",
      inventory: { host: { addresses: ["2"] } },
    },
    { name: "fra", inventory: { host: { addresses: ["3"], public_ip: "4" } } },
    { name: "new" },
  ]);
  assert.deepEqual(
    [...names],
    [
      ["3", "fra"],
      ["4", "fra"],
    ],
  );
});

test("options and riders are listed under a GRE tunnel", () => {
  const rider = {
    id: "F000001",
    interface: "any",
    targets: [{ ip: "10.0.7.1" }],
  };
  const keys = tunnelNotes(
    { ...gre, boot: "disabled", fou_port: 5507, return_route: true },
    ["203.0.113.10"],
    [rider, { ...rider, targets: [{ ip: "192.0.2.5" }] }],
  ).map((n) => n.key);
  assert.deepEqual(keys, [
    "tunnelNoBoot",
    "greFouOn",
    "greReturnRouteOn",
    "tunnelRiders",
  ]);
});

test("search, filters and sorts only change what is shown", () => {
  const row = (resource, tone, peer) => ({
    resource,
    tone,
    ...ends(resource, peer),
  });
  const rows = [
    row(destination, "off", "198.51.100.90"),
    row(entrance, "problem", "198.51.100.23"),
    row({ ...entrance, id: "x", name: "alpha" }, "ok"),
  ];
  const names = (options) =>
    listTunnels(rows, options).map((r) => r.resource.name);
  assert.deepEqual(names({}), ["de", "ist", "alpha"]);
  assert.deepEqual(names({ sort: "name" }), ["alpha", "de", "ist"]);
  assert.deepEqual(names({ sort: "status" }), ["ist", "alpha", "de"]);
  assert.deepEqual(names({ state: "problem" }), ["ist"]);
  assert.deepEqual(names({ engine: "gost" }), ["de"]);
  assert.deepEqual(names({ query: "100.23" }), ["ist"]);
  assert.deepEqual(names({ query: "7443" }), ["de"]);
  assert.deepEqual(
    rows.map((r) => r.resource.name),
    ["de", "ist", "alpha"],
  );
  const width = tunnelColumns(rows);
  assert.match(width["--route-from"], /^[\d.]+rem$/);
});

test("the other server of a GRE tunnel gets the same link from its side", () => {
  assert.deepEqual(grePeer({ ...gre, fou_port: 5507 }), [
    ["role", "kharej"],
    ["tunnelID", "7"],
    ["greLocalIP", "198.51.100.70"],
    ["peerIP", "203.0.113.10"],
    ["mtu", "1430"],
    ["greFouPort", "5507"],
  ]);
  assert.deepEqual(grePeer({ ...gre, inner: "172.16.5.0" }).at(-1), [
    "greInner",
    "172.16.5.0/30",
  ]);
});
