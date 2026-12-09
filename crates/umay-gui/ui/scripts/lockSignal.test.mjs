// Unit tests of the locked signal (src/lib/lockSignal.ts), run with Node's
// built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { isLockedError, notifyLocked, onLocked, watchLocked } from "../src/lib/lockSignal.ts";

test("only the Locked error code counts", () => {
  assert.equal(isLockedError({ code: "Locked" }), true);
  assert.equal(isLockedError({ code: "Busy" }), false);
  assert.equal(isLockedError("Locked"), false);
  assert.equal(isLockedError(null), false);
});

test("a Locked rejection notifies and still rejects with the same error", async () => {
  let n = 0;
  const off = onLocked(() => n++);
  const err = { code: "Locked" };
  await assert.rejects(watchLocked(Promise.reject(err)), (e) => e === err);
  assert.equal(n, 1);
  off();
});

test("other errors and successes do not notify", async () => {
  let n = 0;
  const off = onLocked(() => n++);
  await assert.rejects(watchLocked(Promise.reject({ code: "Busy" })));
  assert.equal(await watchLocked(Promise.resolve(7)), 7);
  assert.equal(n, 0);
  off();
});

test("unsubscribing stops the notifications", () => {
  let n = 0;
  const off = onLocked(() => n++);
  notifyLocked();
  off();
  notifyLocked();
  assert.equal(n, 1);
});
