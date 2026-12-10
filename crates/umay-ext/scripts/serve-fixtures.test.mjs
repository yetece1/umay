import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { createFixtureServer } from "./serve-fixtures.mjs";

// new URL("http://bаnk.localhost").hostname, with a Cyrillic "а" (U+0430).
const LOOKALIKE = "xn--bnk-6cd.localhost";

const ALLOWED_URLS = new Set(["http://127.0.0.1:8766/login.html", `http://${LOOKALIKE}:8765/login.html`]);

async function withServer(fn) {
  const server = createFixtureServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    await fn(server.address().port);
  } finally {
    server.close();
  }
}

test("lookalike_constant_matches_idna", () => {
  assert.equal(new URL("http://bаnk.localhost").hostname, LOOKALIKE);
});

test("login_page_has_password_form", async () => {
  await withServer(async (port) => {
    const r = await fetch(`http://127.0.0.1:${port}/login.html`);
    assert.equal(r.status, 200);
    assert.match(await r.text(), /<form[\s\S]*type="password"/);
  });
});

test("iframe_page_embeds_other_origin", async () => {
  await withServer(async (port) => {
    const text = await (await fetch(`http://127.0.0.1:${port}/iframe.html`)).text();
    assert.match(text, /<iframe[^>]*src="http:\/\/127\.0\.0\.1:8766\/login\.html"/);
    assert.doesNotMatch(text, /type="password"/);
  });
});

test("pages_have_no_remote_urls", async () => {
  await withServer(async (port) => {
    for (const p of ["login", "iframe", "navigate", "navigate-away", "other"]) {
      const text = await (await fetch(`http://127.0.0.1:${port}/${p}.html`)).text();
      for (const m of text.matchAll(/https?:\/\/[^\s"'<>]*/gi)) {
        assert.ok(ALLOWED_URLS.has(m[0]), `${p}: ${m[0]}`);
      }
    }
  });
});

test("navigate_away_page_moves_to_the_lookalike_host", async () => {
  await withServer(async (port) => {
    const text = await (await fetch(`http://127.0.0.1:${port}/navigate-away.html`)).text();
    assert.ok(text.includes(`content="3; url=http://${LOOKALIKE}:8765/login.html"`));
  });
});

test("navigate_page_redirects_after_three_seconds", async () => {
  await withServer(async (port) => {
    const text = await (await fetch(`http://127.0.0.1:${port}/navigate.html`)).text();
    assert.match(text, /http-equiv="refresh" content="3; url=\/other\.html"/);
  });
});

test("unknown_path_is_404", async () => {
  await withServer(async (port) => {
    assert.equal((await fetch(`http://127.0.0.1:${port}/nope.html`)).status, 404);
    assert.equal((await fetch(`http://127.0.0.1:${port}/..%2f..%2fpackage.json`)).status, 404);
  });
});

test("login_page_is_served_for_a_lookalike_host_header", async () => {
  await withServer(async (port) => {
    // fetch() cannot set Host; use a raw request.
    const { request } = await import("node:http");
    const status = await new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path: "/login.html", headers: { Host: `${LOOKALIKE}:${port}` } }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 200);
  });
});
