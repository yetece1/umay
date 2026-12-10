import assert from "node:assert/strict";
import test from "node:test";
import { pageInfo } from "../src/lib/page.ts";

test("page_info_cases", () => {
  const a = pageInfo("https://github.com/login");
  assert.deepEqual(a, { url: "https://github.com/login", origin: "https://github.com", host: "github.com", https: true, punycode: false, fillable: true });
  const b = pageInfo("http://example.com/");
  assert.equal(b.https, false);
  assert.equal(b.fillable, true);
  assert.equal(pageInfo("https://xn--bcher-kva.de/").punycode, true);
  assert.equal(pageInfo("https://www.xn--bcher-kva.de/").punycode, true);
  for (const u of ["chrome://settings", "file:///x", "about:blank"]) assert.equal(pageInfo(u)?.fillable ?? false, false, u);
  assert.equal(pageInfo("not a url"), null);
});
