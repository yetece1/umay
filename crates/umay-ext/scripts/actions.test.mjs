import assert from "node:assert/strict";
import test from "node:test";
import { handle, senderAllowed } from "../src/background/actions.ts";
import { parseIntent } from "../src/lib/messages.ts";
import { fromB64, toB64 } from "../src/lib/b64.ts";
import { signedMessage } from "../src/lib/sigmsg.ts";

const ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";
const V = "11".repeat(16);
const I = "22".repeat(16);
const I2 = "33".repeat(16);
const PAGE = "https://example.com/login";

async function memKeys(keyId = "aa".repeat(16)) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const k = {
    id: keyId,
    keyPair: async () => pair,
    publicKeyB64: async () => toB64(raw),
    keyId: async () => k.id,
    setKeyId: async (id) => { k.id = id; },
  };
  return k;
}

// A scripted native host. `answer(req, port)` returns the raw JSON reply.
// Signed requests are verified with WebCrypto over signedMessage().
function host(keys, answer) {
  const h = { ports: [], connects: 0, sigFailures: 0, log: [] };
  h.connect = () => {
    h.connects++;
    const port = { sent: [], closed: false, nonce: null, msg: [], dis: [] };
    port.postMessage = (m) => {
      port.sent.push(m);
      h.log.push(m);
      queueMicrotask(async () => {
        let reply;
        if (m.type === "challenge") {
          port.nonce = crypto.getRandomValues(new Uint8Array(32));
          reply = { type: "challenge", nonce: toB64(port.nonce) };
        } else if (["matches", "fill", "copy"].includes(m.type)) {
          const op =
            m.type === "matches"
              ? { kind: "matches", url: m.url }
              : { kind: m.type, vaultId: m.vault_id, itemId: m.item_id, url: m.url, allowHttp: m.allow_http, field: m.field };
          const msg = port.nonce && signedMessage(port.nonce, ORIGIN, op);
          const pub = await crypto.subtle.importKey("raw", fromB64(await keys.publicKeyB64()), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
          const ok = msg && (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, fromB64(m.signature), msg));
          if (!ok) {
            h.sigFailures++;
            reply = { type: "error", code: "malformed", message: "" };
          }
        }
        reply ??= answer(m, port);
        port.msg.forEach((f) => f(reply));
      });
    };
    port.disconnect = () => { port.closed = true; };
    port.onMessage = { addListener: (f) => port.msg.push(f) };
    port.onDisconnect = { addListener: (f) => port.dis.push(f) };
    h.ports.push(port);
    return port;
  };
  return h;
}

const match = (over = {}) => ({
  vault_id: V, vault_name: "Personal", item_id: I, title: "Example", username: "bob",
  has_totp: false, strength: "exact", downgrade: false, ...over,
});
const err = (code) => ({ type: "error", code, message: "x" });

function deps(keys, h, over = {}) {
  const d = {
    keys, connect: h.connect, origin: ORIGIN, label: "Test",
    url: PAGE,
    activeTabUrl: async () => d.url,
    injected: [],
    inject: async (url, u, p) => { d.injected.push([url, u, p]); return "filled"; },
    ...over,
  };
  return d;
}

test("unpaired_without_key_id", async () => {
  const keys = await memKeys(null);
  const h = host(keys, () => assert.fail("no traffic"));
  assert.deepEqual(await handle({ kind: "state" }, deps(keys, h)), { state: "unpaired" });
  assert.equal(h.connects, 0);
});

test("pair_start_sends_public_key_and_label", async () => {
  const keys = await memKeys(null);
  const h = host(keys, () => ({ type: "pair_code", code: "123456" }));
  const out = await handle({ kind: "pair_start" }, deps(keys, h));
  assert.deepEqual(out, { result: "pair", state: "code", code: "123456" });
  assert.deepEqual(h.log, [{ type: "pair_request", public_key: await keys.publicKeyB64(), label: "Test" }]);
  assert.equal(h.ports[0].closed, true);
});

test("pair_poll_paired_stores_key_id", async () => {
  const keys = await memKeys(null);
  const kid = "cc".repeat(16);
  const h = host(keys, () => ({ type: "pair_state", state: "paired", key_id: kid }));
  const out = await handle({ kind: "pair_poll" }, deps(keys, h));
  assert.deepEqual(out, { result: "pair", state: "paired" });
  assert.equal(keys.id, kid);
  assert.deepEqual(h.log, [{ type: "pair_poll", public_key: await keys.publicKeyB64() }]);
});

test("pair_poll_pending_stores_nothing", async () => {
  const keys = await memKeys(null);
  const h = host(keys, () => ({ type: "pair_state", state: "pending", key_id: null }));
  assert.deepEqual(await handle({ kind: "pair_poll" }, deps(keys, h)), { result: "pair", state: "pending" });
  assert.equal(keys.id, null);
});

test("state_lists_matches", async () => {
  const keys = await memKeys();
  const h = host(keys, () => ({ type: "matches", matches: [match()], truncated: false }));
  const out = await handle({ kind: "state" }, deps(keys, h));
  assert.equal(out.state, "list");
  assert.equal(out.matches.length, 1);
  assert.equal(out.matches[0].itemId, I);
  assert.equal(out.truncated, false);
  assert.equal(out.page.host, "example.com");
  assert.equal(h.sigFailures, 0);
  assert.deepEqual(h.log.map((m) => m.type), ["challenge", "matches"]);
  assert.equal(h.log[1].url, PAGE);
  assert.equal(h.ports[0].closed, true);
});

test("state_no_page_for_chrome_urls", async () => {
  const keys = await memKeys();
  const h = host(keys, () => assert.fail("no traffic"));
  for (const url of ["chrome://extensions", "about:blank", "moz-extension://x/popup.html", null]) {
    assert.deepEqual(await handle({ kind: "state" }, deps(keys, h, { activeTabUrl: async () => url })), { state: "no_page" });
  }
  assert.equal(h.connects, 0);
});

test("fill_uses_url_read_at_click", async () => {
  const keys = await memKeys();
  const h = host(keys, (m) => (m.type === "matches" ? { type: "matches", matches: [], truncated: false } : { type: "credential", username: "u", password: "p" }));
  const d = deps(keys, h);
  await handle({ kind: "state" }, d);
  d.url = "https://example.com/other";
  const out = await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d);
  assert.deepEqual(out, { result: "filled" });
  const fill = h.log.find((m) => m.type === "fill");
  assert.equal(fill.url, "https://example.com/other");
  assert.equal(h.sigFailures, 0);
  assert.deepEqual(d.injected, [["https://example.com/other", "u", "p"]]);
});

test("fill_reply_has_no_secret", async () => {
  const keys = await memKeys();
  const h = host(keys, () => ({ type: "credential", username: "alice-user", password: "hunter2-pass" }));
  const d = deps(keys, h);
  const out = await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d);
  const s = JSON.stringify(out);
  assert.ok(!s.includes("alice-user") && !s.includes("hunter2-pass"));
  assert.deepEqual(d.injected, [[PAGE, "alice-user", "hunter2-pass"]]);
});

test("fill_passes_inject_result_through", async () => {
  const keys = await memKeys();
  const h = host(keys, () => ({ type: "credential", username: "u", password: "p" }));
  for (const r of ["nothing", "origin_changed"]) {
    const d = deps(keys, h, { inject: async () => r });
    assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d), { result: r });
  }
});

test("downgrade_needs_consent", async () => {
  const keys = await memKeys();
  const h = host(keys, (m) => (m.allow_http ? { type: "credential", username: "u", password: "p" } : err("not_found")));
  const d = deps(keys, h, { activeTabUrl: async () => "http://example.com/login" });
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d), { result: "needs_http_consent" });
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: true }, d), { result: "filled" });
  assert.equal(h.sigFailures, 0);
});

test("not_found_on_https_is_not_found", async () => {
  const keys = await memKeys();
  const h = host(keys, () => err("not_found"));
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, deps(keys, h)), { result: "not_found" });
  // with consent given, a missing login is just missing, even over http
  const d = deps(keys, h, { activeTabUrl: async () => "http://example.com/" });
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: true }, d), { result: "not_found" });
});

test("copy_returns_clear_secs", async () => {
  const keys = await memKeys();
  const h = host(keys, () => ({ type: "copied", clear_secs: 30 }));
  const out = await handle({ kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "totp" }, deps(keys, h));
  assert.deepEqual(out, { result: "copied", clearSecs: 30 });
  assert.equal(h.sigFailures, 0);
  assert.equal(h.log.find((m) => m.type === "copy").field, "totp");
});

test("actions_use_separate_ports", async () => {
  const keys = await memKeys();
  const h = host(keys, (m) => ({ type: "credential", username: `user-${m.item_id}`, password: "p" }));
  const d = deps(keys, h);
  const [a, b] = await Promise.all([
    handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d),
    handle({ kind: "fill", vaultId: V, itemId: I2, allowHttp: false }, d),
  ]);
  assert.deepEqual([a, b], [{ result: "filled" }, { result: "filled" }]);
  assert.equal(h.connects, 2);
  assert.ok(h.ports.every((p) => p.sent.length === 2 && p.closed));
  assert.deepEqual(d.injected.map((x) => x[1]).sort(), [`user-${I}`, `user-${I2}`].sort());
  assert.equal(h.sigFailures, 0);
});

test("not_paired_forgets_key_id", async () => {
  const keys = await memKeys();
  const h = host(keys, () => err("not_paired"));
  assert.deepEqual(await handle({ kind: "state" }, deps(keys, h)), { state: "unpaired" });
  assert.equal(keys.id, null);
  const keys2 = await memKeys();
  const h2 = host(keys2, () => err("not_paired"));
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, deps(keys2, h2)), { result: "view", view: { state: "unpaired" } });
  assert.equal(keys2.id, null);
});

test("error_mapping_table", async () => {
  const cases = [
    ["locked", { state: "locked" }],
    ["version_mismatch", { state: "version_mismatch" }],
    ["malformed", { state: "error" }],
    ["internal", { state: "error" }],
    ["copy_unavailable", { state: "error" }],
    ["not_found", { state: "error" }],
  ];
  for (const [code, view] of cases) {
    const keys = await memKeys();
    const h = host(keys, () => err(code));
    assert.deepEqual(await handle({ kind: "state" }, deps(keys, h)), view, `state/${code}`);
  }
  const fillCases = [
    ["locked", { result: "view", view: { state: "locked" } }],
    ["version_mismatch", { result: "view", view: { state: "version_mismatch" } }],
    ["malformed", { result: "view", view: { state: "error" } }],
    ["internal", { result: "view", view: { state: "error" } }],
    ["copy_unavailable", { result: "copy_unavailable" }],
    ["not_found", { result: "not_found" }],
  ];
  for (const [code, out] of fillCases) {
    const keys = await memKeys();
    const h = host(keys, () => err(code));
    const intent = { kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "password" };
    assert.deepEqual(await handle(intent, deps(keys, h)), out, `copy/${code}`);
  }
  // wrong reply type for the request
  const keys = await memKeys();
  const h = host(keys, () => ({ type: "copied", clear_secs: 1 }));
  assert.deepEqual(await handle({ kind: "state" }, deps(keys, h)), { state: "error" });
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, deps(keys, h)), { result: "view", view: { state: "error" } });
});

test("unreachable_when_connect_throws", async () => {
  const keys = await memKeys();
  const d = deps(keys, { connect: null }, { connect: () => { throw new Error("no host"); } });
  assert.deepEqual(await handle({ kind: "state" }, d), { state: "unreachable" });
  assert.deepEqual(await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, d), { result: "view", view: { state: "unreachable" } });
  assert.deepEqual(await handle({ kind: "pair_start" }, d), { result: "view", view: { state: "unreachable" } });
});

test("unreachable_when_port_disconnects", async () => {
  const keys = await memKeys();
  const h = host(keys, () => null);
  const connect = () => {
    const p = h.connect();
    const post = p.postMessage;
    p.postMessage = () => queueMicrotask(() => p.dis.forEach((f) => f()));
    void post;
    return p;
  };
  assert.deepEqual(await handle({ kind: "state" }, deps(keys, h, { connect })), { state: "unreachable" });
});

test("parse_intent_accepts_and_rejects", () => {
  assert.deepEqual(parseIntent({ kind: "state" }), { kind: "state" });
  assert.deepEqual(parseIntent({ kind: "pair_start" }), { kind: "pair_start" });
  assert.deepEqual(parseIntent({ kind: "pair_poll" }), { kind: "pair_poll" });
  assert.deepEqual(parseIntent({ kind: "fill", vaultId: V, itemId: I, allowHttp: true }), { kind: "fill", vaultId: V, itemId: I, allowHttp: true });
  assert.deepEqual(
    parseIntent({ kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "totp" }),
    { kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "totp" },
  );
});

test("parse_intent_rejects", () => {
  const bad = [
    null, "state", 5, [], {}, { kind: "nope" }, { kind: 1 },
    { kind: "state", extra: 1 },
    { kind: "pair_start", url: "x" },
    { kind: "fill", vaultId: V, itemId: I },
    { kind: "fill", vaultId: V, itemId: I, allowHttp: "yes" },
    { kind: "fill", vaultId: V, itemId: I, allowHttp: false, url: "https://evil" },
    { kind: "fill", vaultId: "zz".repeat(16), itemId: I, allowHttp: false },
    { kind: "fill", vaultId: V, itemId: "11".repeat(15), allowHttp: false },
    { kind: "fill", vaultId: "AB".repeat(16), itemId: I, allowHttp: false },
    { kind: "copy", vaultId: V, itemId: I, allowHttp: false },
    { kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "pin" },
  ];
  for (const b of bad) assert.equal(parseIntent(b), null, JSON.stringify(b));
});

test("sender_checks", () => {
  const url = (p) => `chrome-extension://myid/${p}`;
  const ok = (s) => senderAllowed(s, "myid", url);
  assert.equal(ok({ id: "myid", url: url("popup.html") }), true);
  assert.equal(ok({ id: "myid", url: url("pair.html") }), true);
  assert.equal(ok({ id: "other", url: url("popup.html") }), false);
  assert.equal(ok({ id: "myid", url: "https://evil.example/popup.html" }), false);
  assert.equal(ok({ id: "myid", url: url("popup.html?x") }), false);
  assert.equal(ok({ id: "myid", url: url("popup.html#x") }), false);
  assert.equal(ok({ id: "myid" }), false);
  assert.equal(ok({ url: url("popup.html") }), false);
  assert.equal(ok({}), false);
});
