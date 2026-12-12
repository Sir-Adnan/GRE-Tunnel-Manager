import test from "node:test";
import assert from "node:assert/strict";
import { backLayers } from "../src/lib/back-layers.ts";

// A browser history in memory. Steps land later, as in a real browser.
function fake() {
  const entries = [{ url: "#/connections", state: null }];
  let at = 0;
  const queue = [];
  const b = {
    entries,
    position: () => at,
    page: () => entries[at].url,
    travel(delta) {
      at += delta;
      layers.moved();
    },
    step: () => queue.shift()(),
    flush() {
      while (queue.length) queue.shift()();
    },
  };
  const add = (url, state) => {
    entries.splice(at + 1);
    entries.push({ url, state });
    at++;
  };
  const layers = backLayers(
    {
      state: () => entries[at].state,
      address: () => entries[at].url,
      push: (state) => add(entries[at].url, state),
      replace: (url) => (entries[at] = { url, state: null }),
      open: (url) => add(url, null),
      go: (delta) => queue.push(() => b.travel(delta)),
      later: (run) => queue.push(run),
    },
    100,
  );
  b.layers = layers;
  return b;
}
/** A window that closes when asked, unless `stays`. */
function win(b, stays = () => false) {
  const w = { open: true, asked: 0 };
  const end = b.layers.add(() => {
    w.asked++;
    if (!stays()) w.close();
  });
  w.close = () => {
    w.open = false;
    end();
  };
  return w;
}

test("Back closes the window and stays on the page", () => {
  const b = fake();
  const w = win(b);
  assert.equal(b.entries.length, 2);
  b.travel(-1);
  b.flush();
  assert.equal(w.open, false);
  assert.equal(b.position(), 0);
  assert.equal(b.page(), "#/connections");
});

test("closing it another way leaves no empty step behind", () => {
  const b = fake();
  win(b).close();
  b.flush();
  assert.equal(b.position(), 0);
});

test("a window that may not close yet stays, and Back asks again", () => {
  const b = fake();
  let saving = true;
  const w = win(b, () => saving);
  b.travel(-1);
  b.flush();
  assert.equal(w.open, true);
  assert.equal(b.position(), 1);
  saving = false;
  b.travel(-1);
  b.flush();
  assert.equal(w.open, false);
  assert.equal(w.asked, 2);
  assert.equal(b.position(), 0);
});

test("Back on a draft asks first; Back again closes only the question", () => {
  const b = fake();
  let question;
  const form = win(b, () => {
    question = win(b);
    return true;
  });
  b.travel(-1);
  b.flush();
  assert.equal(question.open, true);
  b.travel(-1);
  b.flush();
  assert.equal(question.open, false);
  assert.equal(form.open, true);
  assert.equal(form.asked, 1);
  assert.equal(b.position(), 1);
  // Discarding closes both at once.
  b.travel(-1);
  b.flush();
  question.close();
  form.close();
  b.flush();
  assert.equal(b.position(), 0);
});

test("a page opened from a window takes its step over", () => {
  const b = fake();
  const menu = win(b);
  b.layers.open("#/health");
  menu.close();
  b.flush();
  assert.equal(b.page(), "#/health");
  assert.equal(b.entries.length, 2);
  b.travel(-1);
  b.flush();
  assert.equal(b.page(), "#/connections");
});

test("a page opened while our step back is under way opens after it", () => {
  const b = fake();
  win(b).close();
  b.step(); // the step back is asked for, but has not landed
  b.layers.open("#/nodes");
  assert.equal(b.page(), "#/connections");
  b.flush();
  assert.equal(b.page(), "#/nodes");
  assert.equal(b.entries.length, 2);
});

test("without a window pages open as usual", () => {
  const b = fake();
  b.layers.open("#/nodes");
  b.travel(-1);
  b.flush();
  assert.equal(b.page(), "#/connections");
});
