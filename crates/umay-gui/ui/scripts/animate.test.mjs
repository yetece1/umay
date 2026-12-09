// Unit tests of the pure motion decisions (src/lib/animate.ts).
import assert from "node:assert/strict";
import { test } from "node:test";

import { mayAnimate, motionAllowed, requestSweep, staggerDelay, takeSweep } from "../src/lib/animate.ts";

test("staggerDelay steps by 40 ms and caps at 400 ms", () => {
  assert.equal(staggerDelay(0), 0);
  assert.equal(staggerDelay(1), 40);
  assert.equal(staggerDelay(10), 400);
  assert.equal(staggerDelay(499), 400);
  assert.equal(staggerDelay(-3), 0);
});

test("mayAnimate only when lively and motion is not reduced", () => {
  assert.equal(mayAnimate("lively", false), true);
  assert.equal(mayAnimate("lively", true), false);
  assert.equal(mayAnimate("calm", false), false);
  assert.equal(mayAnimate("calm", true), false);
});

test("motionAllowed is false without a document", () => {
  assert.equal(motionAllowed(), false);
});

test("a sweep request is taken once and expires", () => {
  assert.equal(takeSweep(0), false);
  requestSweep(1000);
  assert.equal(takeSweep(1500), true);
  assert.equal(takeSweep(1600), false);
  requestSweep(1000);
  assert.equal(takeSweep(5000), false);
});
