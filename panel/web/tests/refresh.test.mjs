import test from "node:test";
import assert from "node:assert/strict";
import {
  offeredChoices,
  parseRefresh,
  refreshSeconds,
} from "../src/lib/refresh.ts";

test("stored choices are validated per scope and fall back to defaults", () => {
  assert.deepEqual(parseRefresh(null), {
    live: 1,
    usage: "auto",
    health: "auto",
  });
  assert.deepEqual(parseRefresh('{"live":"off","usage":900,"health":3}'), {
    live: "off",
    usage: 900,
    health: "auto",
  });
  assert.deepEqual(parseRefresh("not json"), {
    live: 1,
    usage: "auto",
    health: "auto",
  });
});

test("the earlier dashboard interval is kept once", () => {
  assert.equal(parseRefresh(null, "5").live, 5);
  assert.equal(parseRefresh(null, "7").live, 1);
  assert.equal(parseRefresh('{"live":15}', "5").live, 15);
});

test("a page never refreshes faster than the server produces data", () => {
  assert.equal(refreshSeconds("auto", 60), 60);
  assert.equal(refreshSeconds(300, 60), 300);
  assert.equal(refreshSeconds(300, 600), 600);
  assert.equal(refreshSeconds("off", 60), 0);
  assert.equal(refreshSeconds(2), 2);
});

test("only choices slower than the server cadence are offered", () => {
  assert.deepEqual(offeredChoices("usage", 60), ["auto", 300, 900, "off"]);
  assert.deepEqual(offeredChoices("usage", 300), ["auto", 900, "off"]);
  assert.deepEqual(offeredChoices("live"), [1, 2, 5, 15, "off"]);
});
