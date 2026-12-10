// Unit tests of the pairing code input helpers (src/lib/pairing.ts), run with
// Node's built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { codeComplete, normalizeCode } from "../src/lib/pairing.ts";

test("keeps digits only, at most six", () => {
  assert.equal(normalizeCode("12 34-56"), "123456");
  assert.equal(normalizeCode("1234567"), "123456");
  assert.equal(normalizeCode("123 456"), "123456");
  assert.equal(normalizeCode("ab"), "");
  assert.equal(normalizeCode(""), "");
});

test("a code is complete at exactly six digits", () => {
  assert.equal(codeComplete("123456"), true);
  assert.equal(codeComplete("12345"), false);
  assert.equal(codeComplete("1234567"), false);
  assert.equal(codeComplete("12345a"), false);
});

import { CLOSED, dialogOpen, nextDialogState } from "../src/lib/pairing.ts";

const a = { token: "a", label: "A" };
const b = { token: "b", label: "B" };

test("a replaced request keeps its message above the newer one until answered", () => {
  let s = nextDialogState({ ...CLOSED, pending: a }, { kind: "outcome", outcome: "Gone", next: b });
  assert.deepEqual(s, { pending: b, gone: true, result: null });
  s = nextDialogState(s, { kind: "poll", next: b });
  assert.equal(s.gone, true);
  s = nextDialogState(s, { kind: "answer" });
  assert.equal(s.gone, false);
  s = nextDialogState(s, { kind: "outcome", outcome: "Connected", next: null });
  assert.deepEqual(s, CLOSED);
  assert.equal(dialogOpen(s), false);
});

test("a gone request with no newer one stays open until dismissed", () => {
  let s = nextDialogState({ ...CLOSED, pending: a }, { kind: "outcome", outcome: "Gone", next: null });
  assert.equal(dialogOpen(s), true);
  s = nextDialogState(s, { kind: "poll", next: null });
  assert.equal(dialogOpen(s), true);
  s = nextDialogState(s, { kind: "dismiss" });
  assert.deepEqual(s, CLOSED);
});

test("a result clears the old message for good", () => {
  const gone = { pending: b, gone: true, result: null };
  let s = nextDialogState(gone, { kind: "outcome", outcome: "CodesDiffer", next: null });
  assert.deepEqual(s, { pending: b, gone: false, result: "CodesDiffer" });
  s = nextDialogState(s, { kind: "dismiss" });
  assert.deepEqual(s, CLOSED);
  s = nextDialogState(gone, { kind: "outcome", outcome: "TooMany", next: null });
  assert.equal(s.gone, false);
});

test("a poll without a request closes the dialog when no message waits", () => {
  const s = nextDialogState({ ...CLOSED, pending: a }, { kind: "poll", next: null });
  assert.deepEqual(s, CLOSED);
});

test("a different request from a poll resets the result", () => {
  const s = nextDialogState({ pending: a, gone: false, result: "CodesDiffer" }, { kind: "poll", next: b });
  assert.deepEqual(s, { pending: b, gone: false, result: null });
});
