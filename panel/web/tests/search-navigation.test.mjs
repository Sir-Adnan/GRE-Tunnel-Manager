import test from "node:test";
import assert from "node:assert/strict";
import { searchText, textFilter } from "../src/lib/search-text.ts";
import {
  connectionTerms,
  matchingEndpoint,
  matchCommands,
  moveResult,
  resultPage,
  resultLimit,
  searchQuery,
} from "../src/lib/command-search.ts";
import { filterConnections } from "../src/lib/connection-filters.ts";
import { filterOwners } from "../src/features/health/filter.ts";
import { messages, modules } from "../src/lib/i18n/messages/index.ts";

const pool = {
  name: "آی‌پی کیش",
  id: "F000006",
  ports: "4900-4909",
  engine: "nftables",
  enabled: true,
  protocol: "both",
  destination_group: "DE-x",
  targets: [
    { ip: "203.0.113.20", port: 43582 },
    { ip: "pool.example.com", port: 8000, port_last: 8005 },
  ],
  resolved: [{ ip: "2001:db8::1", port: 443 }],
  options: { secret: "hidden-credential" },
};
const row = (connection) => ({
  label: connection.name,
  group: "Connections",
  connection,
  keywords: connectionTerms(connection),
});

test("both catalogs include every feature key and both columns are present", () => {
  assert.deepEqual(Object.assign({}, ...Object.values(modules)), messages);
  for (const [key, pair] of Object.entries(messages)) {
    assert.equal(pair.length, 2, key);
    for (const text of pair) assert.equal(typeof text, "string", key);
  }
});
test("search folds Arabic characters, diacritics, isolates, digits and joiners", () => {
  assert.equal(searchText(" كِيش ۱۲٣۰٤ \u2066ID\u2069 "), "کیش 12304 id");
  assert.equal(searchText("آی‌پی"), "آیپی");
  assert.ok(textFilter("۰۱۲ سرور")("سرور-012"));
  assert.ok(textFilter("   ")(""));
});
test("the launcher and connection filters agree across fields, ranges and scripts", () => {
  for (const query of [
    "۴۹۰۲ udp",
    "F۰۰۰۰۰۶",
    "nftables كيش",
    "۴۳۵۸۲ DE-x",
    "tcp ٨٠٠٤",
    "۲۰۳.۰.۱۱۳.۲۰:۴۳۵۸۲",
    "[2001:DB8::1]:443",
  ]) {
    assert.deepEqual(filterConnections([pool], { query }), [pool], query);
    assert.equal(matchCommands([row(pool)], query).length, 1, query);
  }
  for (const query of [
    "4910",
    "8006",
    "hidden-credential",
    "F000007",
    "DE-x realm",
  ]) {
    assert.deepEqual(filterConnections([pool], { query }), [], query);
    assert.equal(matchCommands([row(pool)], query).length, 0, query);
  }
});
test("matched endpoint explains a port or address found behind a different listener", () => {
  assert.equal(
    matchingEndpoint(pool, searchQuery("udp ۴۴۳")),
    "[2001:db8::1]:443",
  );
  assert.equal(
    matchingEndpoint(pool, searchQuery("8002")),
    "pool.example.com:8000-8005",
  );
  assert.equal(matchingEndpoint(pool, searchQuery("4902")), undefined);
});
test("exact ID, name and range outrank loose hits without changing saved order", () => {
  const loose = { label: "Relay 4902 F000006", group: "Actions" };
  const other = { label: "4902", group: "Pages" };
  const list = [loose, row(pool), other];
  assert.deepEqual(matchCommands(list, "۴۹۰۲"), [other, list[1], loose]);
  assert.deepEqual(matchCommands(list, "f000006"), [list[1], loose]);
  assert.deepEqual(matchCommands(list, ""), list);
  assert.equal(list[0], loose);
});
test("all commands remain reachable, including the final partial page", () => {
  for (const n of [1, 12, 13, 40, 41, 1001]) {
    let current = 0;
    for (let i = 0; i < n; i++) {
      const { start, end } = resultPage(current, n);
      assert.equal(i, current);
      assert.ok(end - start <= resultLimit && i >= start && i < end);
      current = moveResult("ArrowDown", current, n);
    }
    assert.equal(current, 0);
    assert.equal(moveResult("ArrowUp", 0, n), n - 1);
    assert.equal(resultPage(n + 10, n).current, n - 1);
  }
  assert.deepEqual(resultPage(400, 0), { start: 0, end: 0, current: 0 });
  assert.equal(moveResult("ArrowUp", 0, 0), 0);
  assert.equal(moveResult("PageDown", 0, 42), resultLimit);
  assert.equal(moveResult("PageDown", 40, 42), 41);
  assert.equal(moveResult("PageUp", 1, 42), 0);
});
test("health search combines port and owner while respecting status", () => {
  const owners = [
    {
      name: pool.name,
      owner: pool.id,
      status: "up",
      targets: [{ address: "2001:db8::1", port: 443 }],
    },
  ];
  assert.deepEqual(filterOwners(owners, "all", "۴۴۳ كيش"), owners);
  assert.deepEqual(filterOwners(owners, "problems", "۴۴۳ كيش"), []);
});
