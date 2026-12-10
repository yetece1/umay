import assert from "node:assert/strict";
import test from "node:test";
import en from "../src/locales/en.ts";
import tr from "../src/locales/tr.ts";
import { detectLang } from "../src/lib/i18n.ts";

const placeholders = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

test("catalogues_have_same_keys", () => {
  assert.deepEqual(Object.keys(tr).sort(), Object.keys(en).sort());
});

test("no_empty_strings", () => {
  for (const [name, cat] of [["en", en], ["tr", tr]]) {
    for (const [k, v] of Object.entries(cat)) assert.ok(typeof v === "string" && v.trim() !== "", `${name}.${k}`);
  }
});

test("detect_lang", () => {
  for (const l of ["tr-TR", "tr", "TR"]) assert.equal(detectLang(l), "tr", l);
  for (const l of ["en-US", "de", ""]) assert.equal(detectLang(l), "en", l);
});

test("placeholders_match", () => {
  for (const k of Object.keys(en)) assert.deepEqual(placeholders(tr[k]), placeholders(en[k]), k);
});

test("no_backticks", () => {
  for (const [name, cat] of [["en", en], ["tr", tr]]) {
    for (const [k, v] of Object.entries(cat)) assert.ok(!v.includes("`"), `${name}.${k}`);
  }
});
