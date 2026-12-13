import test from "node:test";
import assert from "node:assert/strict";
import { isolateRuns, stripIsolates } from "../src/lib/i18n/bidi.ts";

const wrap = (text) => `\u2066${text}\u2069`;
const first = (text) => `\u2068${text}\u2069`;

test("Latin runs in Persian text are isolated without their sentence punctuation", () => {
  assert.equal(
    isolateRuns("خالی یعنی 10.0.ID.0. اگر 10.0.x استفاده شده"),
    `خالی یعنی ${wrap("10.0.ID.0")}. اگر ${wrap("10.0.x")} استفاده شده`,
  );
  assert.equal(
    isolateRuns("شبکهٔ /30 داخل تونل"),
    `شبکهٔ ${wrap("/30")} داخل تونل`,
  );
  assert.equal(
    isolateRuns("(مثلاً 172.16.5.0) بدهید"),
    `(مثلاً ${wrap("172.16.5.0")}) بدهید`,
  );
  assert.equal(
    isolateRuns("دستور sudo gtm update را بزنید."),
    `دستور ${wrap("sudo gtm update")} را بزنید.`,
  );
  assert.equal(
    isolateRuns("از IPv4، IPv6 یا (TCP) استفاده کنید"),
    `از ${wrap("IPv4")}، ${wrap("IPv6")} یا (${wrap("TCP")}) استفاده کنید`,
  );
});

test("placeholders are isolated; symbols and Persian text stay as they are", () => {
  assert.equal(
    isolateRuns("سرور {name} آماده است"),
    `سرور ${first("{name}")} آماده است`,
  );
  // A bracket that opens Persian text belongs to it, not to the Latin run before.
  assert.equal(
    isolateRuns("پورت UDP (روی هر دو سرور)"),
    `پورت ${wrap("UDP")} (روی هر دو سرور)`,
  );
  for (const text of ["خاموش · بعد از ریبوت", "می‌شود", "Plain English text."])
    assert.equal(
      isolateRuns(text),
      text.includes("English") ? wrap("Plain English text") + "." : text,
    );
  assert.equal(
    isolateRuns("بین 1280 و {max}"),
    `بین ${wrap("1280")} و ${first("{max}")}`,
  );
});

test("copied and searched text loses the marks again", () => {
  const text = isolateRuns("دستور sudo gtm update");
  assert.equal(stripIsolates(text), "دستور sudo gtm update");
});
