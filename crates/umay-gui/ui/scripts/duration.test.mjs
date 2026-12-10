// Unit tests of the settings' duration text (src/lib/duration.ts), run with
// Node's built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { formatDuration, parseDuration } from "../src/lib/duration.ts";

test("parses seconds, minutes, hours and plain seconds", () => {
  assert.equal(parseDuration("90s"), 90);
  assert.equal(parseDuration("10m"), 600);
  assert.equal(parseDuration("2h"), 7200);
  assert.equal(parseDuration("600"), 600);
  assert.equal(parseDuration(" 10m "), 600);
});

test("rejects zero, negative, fractional and other text", () => {
  for (const bad of ["0m", "-1m", "abc", "", "0", "1.5h", "10 m", "10mm", "m", "1d", "+5m", "0x10", "1e3"]) {
    assert.equal(parseDuration(bad), null, JSON.stringify(bad));
  }
});

test("rejects numbers too large to be exact", () => {
  assert.equal(parseDuration("99999999999999999999h"), null);
});

test("formats with the largest exact unit", () => {
  assert.equal(formatDuration(600), "10m");
  assert.equal(formatDuration(90), "90s");
  assert.equal(formatDuration(7200), "2h");
  assert.equal(formatDuration(3660), "61m");
  assert.equal(formatDuration(1), "1s");
});

test("round trips the bounds", () => {
  for (const secs of [60, 3600, 86400]) {
    assert.equal(parseDuration(formatDuration(secs)), secs);
  }
  assert.equal(formatDuration(86400), "24h");
});
