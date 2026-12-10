// Unit tests of the Secret Key display grouping (src/lib/secretKey.ts), run
// with Node's built-in test runner (`node --test`; Node strips the TS types).
// The grouping is for display only: it never validates (Rust parses the key).
import assert from "node:assert/strict";
import { test } from "node:test";

import { caretAfterGrouping, groupSecretKey } from "../src/lib/secretKey.ts";

test("groups a pasted key with spaces and lowercase", () => {
  assert.equal(
    groupSecretKey("u1 abcdef ghjkm npqrs tvwxy z0123 45"),
    "U1-ABCDEF-GHJKM-NPQRS-TVWXY-Z0123-45",
  );
  assert.equal(
    groupSecretKey("u1abcdefghjkmnpqrstvwxyz012345"),
    "U1-ABCDEF-GHJKM-NPQRS-TVWXY-Z0123-45",
  );
});

test("keeps an already grouped key as it is", () => {
  const key = "U1-ABCDEF-GHJKM-NPQRS-TVWXY-Z0123-45";
  assert.equal(groupSecretKey(key), key);
});

test("groups partial input without a trailing hyphen", () => {
  assert.equal(groupSecretKey(""), "");
  assert.equal(groupSecretKey("u"), "U");
  assert.equal(groupSecretKey("u1"), "U1");
  assert.equal(groupSecretKey("u1a"), "U1-A");
  assert.equal(groupSecretKey("U1-ABCDEF"), "U1-ABCDEF");
  assert.equal(groupSecretKey("U1-ABCDEF-"), "U1-ABCDEF");
  assert.equal(groupSecretKey("U1-ABCDEFG"), "U1-ABCDEF-G");
});

test("groups a key typed without the prefix", () => {
  assert.equal(groupSecretKey("abcdefg"), "ABCDEF-G");
  assert.equal(groupSecretKey("abcdefghjkmnpqrstvwxyz012345"), "ABCDEF-GHJKM-NPQRS-TVWXY-Z0123-45");
});

test("keeps characters beyond the key in the last group (Rust rejects them)", () => {
  assert.equal(
    groupSecretKey("U1ABCDEFGHJKMNPQRSTVWXYZ012345XYZ"),
    "U1-ABCDEF-GHJKM-NPQRS-TVWXY-Z0123-45XYZ",
  );
});

test("ignores hyphens and spaces in odd places", () => {
  assert.equal(groupSecretKey("U-1AB-CD-EFGH"), "U1-ABCDEF-GH");
  assert.equal(groupSecretKey("--u1--  ab"), "U1-AB");
  assert.equal(groupSecretKey(" - - "), "");
  assert.equal(groupSecretKey("U1\tAB\nCD"), "U1-ABCD");
});

test("never drops other characters: validation is Rust's", () => {
  assert.equal(groupSecretKey("u1-ab!c"), "U1-AB!C");
  assert.equal(groupSecretKey("u1 ilo"), "U1-ILO");
});

test("the caret stays after the same typed character", () => {
  // Typing the 7th body character: the hyphen is inserted before it.
  const raw = "U1-ABCDEFG";
  const grouped = groupSecretKey(raw);
  assert.equal(grouped, "U1-ABCDEF-G");
  assert.equal(caretAfterGrouping(raw, raw.length, grouped), grouped.length);
  // A caret in the middle of the text follows the character before it.
  assert.equal(caretAfterGrouping("u1abc", 3, groupSecretKey("u1abc")), 4); // after "A" in "U1-ABC"
  assert.equal(caretAfterGrouping("u1abc", 0, groupSecretKey("u1abc")), 0);
  // Deleting a hyphen leaves the caret where it was in the regrouped text.
  assert.equal(caretAfterGrouping("U1-ABCDEFG", 9, "U1-ABCDEF-G"), 9);
});
