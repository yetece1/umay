// Language preference resolution (src/lib/lang.ts, re-exported by i18n.ts).
import assert from "node:assert/strict";
import { test } from "node:test";

import { resolveLang } from "../src/lib/lang.ts";

test("system follows the navigator language", () => {
  assert.equal(resolveLang("system", "tr-TR"), "tr");
  assert.equal(resolveLang("system", "en-US"), "en");
  assert.equal(resolveLang("system", "de-DE"), "en");
});

test("an explicit preference wins over the navigator language", () => {
  assert.equal(resolveLang("en", "tr-TR"), "en");
  assert.equal(resolveLang("tr", "en-US"), "tr");
});
