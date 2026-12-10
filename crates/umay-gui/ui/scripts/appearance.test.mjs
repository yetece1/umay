// Unit tests of the appearance engine (src/lib/appearance.ts), run with
// Node's built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { daypart, effectiveDecor, greetingKey, resolveTheme } from "../src/lib/appearance.ts";

test("resolves the theme preference against the system", () => {
  const table = [
    ["system", false, "light"],
    ["system", true, "dark"],
    ["light", false, "light"],
    ["light", true, "light"],
    ["dark", false, "dark"],
    ["dark", true, "dark"],
  ];
  for (const [pref, systemDark, want] of table) {
    assert.equal(resolveTheme(pref, systemDark), want, `${pref} ${systemDark}`);
  }
});

test("daypart boundaries", () => {
  const table = [
    [0, "night"],
    [4, "night"],
    [5, "dawn"],
    [9, "dawn"],
    [10, "day"],
    [16, "day"],
    [17, "dusk"],
    [20, "dusk"],
    [21, "night"],
    [23, "night"],
  ];
  for (const [hour, want] of table) {
    assert.equal(daypart(hour), want, String(hour));
  }
});

test("reduce-motion forces calm", () => {
  assert.equal(effectiveDecor("lively", true), "calm");
  assert.equal(effectiveDecor("calm", true), "calm");
  assert.equal(effectiveDecor("lively", false), "lively");
  assert.equal(effectiveDecor("calm", false), "calm");
});

test("greeting key per daypart", () => {
  assert.equal(greetingKey(daypart(6)), "greeting.morning");
  assert.equal(greetingKey(daypart(12)), "greeting.day");
  assert.equal(greetingKey(daypart(18)), "greeting.evening");
  assert.equal(greetingKey(daypart(23)), "greeting.night");
  assert.equal(greetingKey(daypart(3)), "greeting.night");
});
