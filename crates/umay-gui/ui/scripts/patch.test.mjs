// Unit tests of the form model's patch rules (src/lib/patch.ts), run with
// Node's built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { formFromView, isDirty, newKey, secretChange, toPatch, totpChange } from "../src/lib/patch.ts";

function loginView() {
  return {
    id: "ab".repeat(16),
    revision: 3,
    revId: "cd".repeat(16),
    kind: "login",
    trashed: false,
    title: "Mail",
    favourite: false,
    tags: ["work"],
    createdAt: 1,
    modifiedAt: 2,
    conflictOf: null,
    body: {
      kind: "login",
      username: "alice",
      hasPassword: true,
      urls: [{ text: "mail.test", host: "mail.test", openable: true, punycode: false }],
      totp: { issuer: null, account: null },
      historyCount: 0,
    },
    custom: [],
  };
}

test("blank URL and tag rows are not a change", () => {
  const m = formFromView(loginView());
  m.urls.items.push({ key: newKey(), value: "" });
  m.tags.items.push({ key: newKey(), value: "   " });
  const p = toPatch(m);
  assert.equal(p.body.urls, undefined);
  assert.equal(p.tags, undefined);
  assert.equal(isDirty(m), false);
});

test("an edited list is sent without its blank rows", () => {
  const m = formFromView(loginView());
  m.urls.items.push({ key: newKey(), value: " " }, { key: newKey(), value: "b.test" });
  m.tags.items.unshift({ key: newKey(), value: "" });
  m.tags.items.push({ key: newKey(), value: "home" });
  const p = toPatch(m);
  assert.deepEqual(p.body.urls, ["mail.test", "b.test"]);
  assert.deepEqual(p.tags, ["work", "home"]);
});

test("emptying a list is still a change", () => {
  const m = formFromView(loginView());
  m.tags.items = [{ key: newKey(), value: "" }];
  assert.deepEqual(toPatch(m).tags, []);
});

test("a whitespace-only typed secret keeps the stored one", () => {
  for (const value of ["", " ", " \t "]) {
    assert.equal(secretChange({ stored: true, state: "changed", value }), null);
  }
  assert.deepEqual(secretChange({ stored: true, state: "changed", value: " x " }), { op: "set", value: " x " });
  const m = formFromView(loginView());
  m.password.state = "changed";
  m.password.value = "   ";
  assert.equal(toPatch(m).body.password, undefined);
  assert.equal(isDirty(m), false);
});

test("a whitespace-only TOTP replacement keeps the stored one", () => {
  for (const value of ["", "  "]) {
    assert.equal(totpChange({ stored: true, mode: "replace", value }), null);
  }
  assert.deepEqual(totpChange({ stored: true, mode: "replace", value: " JBSWY3DP " }), {
    op: "set",
    value: "JBSWY3DP",
  });
});
