// Unit tests of the unlock / lock wing animation timing (src/lib/motion.ts),
// run with Node's built-in test runner (`node --test`; Node strips the TS
// types). Timers are faked, so "by 500 ms" is exact, not a race.
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { WING_MS, playWing, skip } from "../src/lib/motion.ts";

/** A stand-in for the overlay element: only `dataset` is used. */
function fakeEl() {
  return { dataset: {} };
}

/** Lets pending promise callbacks run (no timer moves). */
async function flush() {
  for (let i = 0; i < 5; i++) await Promise.resolve();
}

function track(promise) {
  const t = { done: false };
  promise.then(() => (t.done = true));
  return t;
}

test("unlock_animation_is_skippable_and_non_blocking", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  assert.ok(WING_MS <= 500, "the animation lasts at most 500 ms");

  // Lively: plays, marks the element, and is over by 500 ms.
  const el = fakeEl();
  const lively = track(playWing(el, "open", "lively"));
  await flush();
  assert.equal(lively.done, false, "still running right after it starts");
  assert.equal(el.dataset.wing, "open", "the element carries the running kind");
  t.mock.timers.tick(500);
  await flush();
  assert.equal(lively.done, true, "resolved by 500 ms");
  assert.equal(el.dataset.wing, undefined, "the mark is removed at the end");

  // skip() ends a running animation at once (no timer moves).
  const el2 = fakeEl();
  const skipped = track(playWing(el2, "fold", "lively"));
  await flush();
  assert.equal(skipped.done, false);
  skip();
  await flush();
  assert.equal(skipped.done, true, "skip() resolves it immediately");
  assert.equal(el2.dataset.wing, undefined);

  // Calm: nothing plays; resolved by the next microtask.
  const el3 = fakeEl();
  const calm = track(playWing(el3, "open", "calm"));
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(calm.done, true, "calm resolves at once");
  assert.equal(el3.dataset.wing, undefined, "calm never marks the element");

  // skip() with nothing running is harmless.
  skip();
});

test("a key or a pointer press anywhere skips it", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const win = new EventTarget();
  globalThis.window = win;
  try {
    for (const type of ["keydown", "pointerdown"]) {
      const el = fakeEl();
      const run = track(playWing(el, "open", "lively"));
      await flush();
      assert.equal(run.done, false);
      win.dispatchEvent(new Event(type));
      await flush();
      assert.equal(run.done, true, `${type} skips`);
      assert.equal(el.dataset.wing, undefined);
    }
  } finally {
    delete globalThis.window;
  }
});

test("a new animation ends the one still running", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const a = fakeEl();
  const b = fakeEl();
  const first = track(playWing(a, "open", "lively"));
  const second = track(playWing(b, "fold", "lively"));
  await flush();
  assert.equal(first.done, true, "the first one is over");
  assert.equal(a.dataset.wing, undefined);
  assert.equal(second.done, false);
  assert.equal(b.dataset.wing, "fold");
  t.mock.timers.tick(WING_MS);
  await flush();
  assert.equal(second.done, true);
  // A finished animation's own timer firing late must not end a newer one.
  const c = fakeEl();
  const third = track(playWing(c, "open", "lively"));
  t.mock.timers.tick(WING_MS - 1);
  await flush();
  assert.equal(third.done, false);
  t.mock.timers.tick(1);
  await flush();
  assert.equal(third.done, true);
});
