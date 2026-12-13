import test from "node:test";
import assert from "node:assert/strict";
import { number, uptime } from "../src/lib/format.ts";

test("system-generated digits stay Latin in both languages while labels localize",()=>{
 assert.equal(number(123,'fa'),'123');assert.equal(number(123,'en'),'123');
 assert.equal(uptime('4h15m0s','fa'),'4 ساعت · 15 دقیقه');assert.equal(uptime('4h15m0s','en'),'4 h · 15 m');
});
