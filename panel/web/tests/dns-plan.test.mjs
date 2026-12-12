import { test } from "node:test";
import assert from "node:assert/strict";
import {
  planServers,
  refreshMinutes,
  serverRole,
  suggestDNS,
  tlsName,
} from "../src/features/optimize/dns-plan.ts";

const presets = [
  {
    id: "cf",
    name: "Cloudflare",
    group: "global",
    servers: ["1.1.1.1", "1.0.0.1"],
    ipv6: ["2606:4700:4700::1111", "2606:4700:4700::1001"],
    tls: "cloudflare-dns.com",
  },
  {
    id: "q9",
    name: "Quad9",
    group: "global",
    servers: ["9.9.9.9", "149.112.112.112"],
    ipv6: ["2620:fe::fe"],
    tls: "dns.quad9.net",
  },
  {
    id: "od",
    name: "OpenDNS",
    group: "global",
    servers: ["208.67.222.222", "208.67.220.220"],
    ipv6: [],
  },
  {
    id: "el",
    name: "Electro",
    group: "iran",
    servers: ["78.157.42.100", "78.157.42.101"],
    ipv6: [],
  },
  {
    id: "sh",
    name: "Shecan",
    group: "iran",
    servers: ["178.22.122.100", "185.51.200.2"],
    ipv6: [],
  },
];
const probe = (server, rtt_ms, check = "ok") => ({
  server,
  ok: 3,
  tried: 3,
  rtt_ms,
  check,
});
const probes = Object.fromEntries(
  [
    probe("1.1.1.1", 30),
    probe("9.9.9.9", 12),
    probe("208.67.222.222", 5, "nxdomain"),
    probe("78.157.42.100", 9),
    probe("178.22.122.100", 4, "wrong"),
  ].map((p) => [p.server, p]),
);

test("the role comes from GRE tunnels only when it is unambiguous", () => {
  assert.equal(serverRole([{ engine: "gre", role: "iran" }]), "iran");
  assert.equal(
    serverRole([
      { engine: "gre", role: "kharej" },
      { engine: "frp", role: "entrance" },
    ]),
    "abroad",
  );
  assert.equal(
    serverRole([
      { engine: "gre", role: "iran" },
      { engine: "gre", role: "kharej" },
    ]),
    undefined,
  );
  assert.equal(serverRole([]), undefined);
});

test("suggestions skip resolvers that change answers and follow the role", () => {
  // Abroad: the two fastest trustworthy international providers, encrypted.
  assert.deepEqual(suggestDNS("abroad", presets, probes, true), {
    primary: "q9",
    backup: "cf",
    tls: "strict",
  });
  assert.deepEqual(suggestDNS("abroad", presets, probes, false), {
    primary: "q9",
    backup: "cf",
    tls: "off",
  });
  // Iran: international first, a domestic backup, never TLS.
  assert.deepEqual(suggestDNS("iran", presets, probes, true), {
    primary: "q9",
    backup: "el",
    tls: "off",
  });
  const domestic = { "78.157.42.100": probes["78.157.42.100"] };
  assert.deepEqual(suggestDNS("iran", presets, domestic, true), {
    primary: "el",
    backup: undefined,
    tls: "off",
  });
  assert.equal(suggestDNS("abroad", presets, {}, true), undefined);
  // Where TLS works, a faster provider without it is passed over; elsewhere
  // the fastest pair stays plain.
  const mixed = {
    "9.9.9.9": probe("9.9.9.9", 12),
    "208.67.222.222": probe("208.67.222.222", 5),
  };
  assert.deepEqual(suggestDNS("abroad", presets, mixed, true), {
    primary: "q9",
    backup: undefined,
    tls: "strict",
  });
  assert.deepEqual(suggestDNS("abroad", presets, mixed, false), {
    primary: "od",
    backup: "q9",
    tls: "off",
  });
  const plainOnly = { "208.67.222.222": probe("208.67.222.222", 5) };
  assert.equal(suggestDNS("abroad", presets, plainOnly, true).tls, "off");
});

test("planned servers keep a backup provider within four", () => {
  const [cf, q9] = presets;
  assert.deepEqual(planServers(cf), ["1.1.1.1", "1.0.0.1"]);
  assert.deepEqual(planServers(cf, undefined, true), [
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
  ]);
  assert.deepEqual(planServers(cf, q9), [
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
  ]);
  assert.deepEqual(planServers(cf, q9, true), [
    "1.1.1.1",
    "2606:4700:4700::1111",
    "9.9.9.9",
    "2620:fe::fe",
  ]);
  assert.deepEqual(planServers(cf, cf), ["1.1.1.1", "1.0.0.1"]);
  assert.deepEqual(planServers(undefined), []);
});

test("TLS names and refresh intervals", () => {
  assert.equal(tlsName("1.0.0.1", presets), "cloudflare-dns.com");
  assert.equal(tlsName("2620:fe::fe", presets), "dns.quad9.net");
  assert.equal(tlsName("192.0.2.1#dns.example", presets), "dns.example");
  assert.equal(tlsName("78.157.42.100", presets), undefined);
  assert.equal(refreshMinutes(10, 60), 10);
  assert.equal(refreshMinutes(0, 61), 2);
  assert.equal(refreshMinutes(0, 20), 1);
  assert.equal(refreshMinutes(0, 86400), 15);
  assert.equal(refreshMinutes(0), 5);
});
