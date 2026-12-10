import assert from "node:assert/strict";
import test from "node:test";
import { viewFromReply } from "../src/lib/ui.ts";
import { handle } from "../src/background/actions.ts";
import { toB64 } from "../src/lib/b64.ts";

// Literal objects as returned by handle() in src/background/actions.ts.
const LIST = {
  state: "list",
  page: { url: "https://example.com/login", origin: "https://example.com", host: "example.com", https: true, punycode: false, fillable: true },
  matches: [{ vaultId: "11".repeat(16), vaultName: "Personal", itemId: "22".repeat(16), title: "Example", username: "me", hasTotp: false, strength: "exact", downgrade: false }],
  truncated: false,
};

test("view_from_bare_state_view", () => {
  assert.deepEqual(viewFromReply(LIST), LIST);
  for (const state of ["unpaired", "locked", "unreachable", "version_mismatch", "no_page", "error"]) {
    assert.deepEqual(viewFromReply({ state }), { state });
  }
});

test("view_from_wrapped_outcome", () => {
  assert.deepEqual(viewFromReply({ result: "view", view: { state: "locked" } }), { state: "locked" });
});

test("view_from_garbage_is_error", () => {
  for (const g of [undefined, null, 3, "x", [], {}, { state: "bogus" }, { result: "view", view: { state: "bogus" } }, { result: "filled" }]) {
    assert.deepEqual(viewFromReply(g), { state: "error" });
  }
});

test("view_rejects_malformed_list", () => {
  const bad = [
    { state: "list" },
    { ...LIST, page: undefined },
    { ...LIST, matches: "x" },
    { ...LIST, matches: [{ title: "t" }] },
    { ...LIST, truncated: "no" },
    { ...LIST, page: { ...LIST.page, host: 3 } },
  ];
  for (const b of bad) assert.deepEqual(viewFromReply(b), { state: "error" });
  assert.deepEqual(viewFromReply({ result: "view", view: { state: "list" } }), { state: "error" });
});

// Real handle() with a scripted host: background and popup must agree on shapes.
const V = "11".repeat(16);
const I = "22".repeat(16);
const err = (code) => ({ type: "error", code, message: "x" });

function deps(answer, { keyId = "aa".repeat(16), url = "https://example.com/login" } = {}) {
  const keys = {
    keyPair: async () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]),
    publicKeyB64: async () => "AAAA",
    keyId: async () => keyId,
    setKeyId: async () => {},
  };
  return {
    keys,
    origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
    label: "Test",
    activeTabUrl: async () => url,
    inject: async () => "filled",
    connect: () => {
      const msg = [];
      const port = {
        postMessage(m) {
          const reply = m.type === "challenge" ? { type: "challenge", nonce: toB64(new Uint8Array(32)) } : answer(m);
          queueMicrotask(() => msg.forEach((f) => f(reply)));
        },
        disconnect() {},
        onMessage: { addListener: (f) => msg.push(f) },
        onDisconnect: { addListener() {} },
      };
      return port;
    },
  };
}

const matchesReply = {
  type: "matches",
  truncated: false,
  matches: [{ vault_id: V, vault_name: "Personal", item_id: I, title: "Example", username: "bob", has_totp: true, strength: "exact", downgrade: false }],
};

test("real_handle_state_views_parse", async () => {
  const list = viewFromReply(await handle({ kind: "state" }, deps(() => matchesReply)));
  assert.equal(list.state, "list");
  assert.equal(list.matches[0].title, "Example");
  assert.deepEqual(viewFromReply(await handle({ kind: "state" }, deps(() => assert.fail(), { keyId: null }))), { state: "unpaired" });
  assert.deepEqual(viewFromReply(await handle({ kind: "state" }, deps(() => err("locked")))), { state: "locked" });
  assert.deepEqual(viewFromReply(await handle({ kind: "state" }, deps(() => matchesReply, { url: "about:blank" }))), { state: "no_page" });
});

test("real_handle_action_outcomes_parse", async () => {
  // locked during a fill: Outcome wrapping a view
  const locked = await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, deps(() => err("locked")));
  assert.deepEqual(viewFromReply(locked), { state: "locked" });
  const filled = await handle({ kind: "fill", vaultId: V, itemId: I, allowHttp: false }, deps(() => ({ type: "credential", username: "u", password: "p" })));
  assert.deepEqual(filled, { result: "filled" });
  const copied = await handle({ kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "totp" }, deps(() => ({ type: "copied", clear_secs: 30 })));
  assert.deepEqual(copied, { result: "copied", clearSecs: 30 });
  const unavail = await handle({ kind: "copy", vaultId: V, itemId: I, allowHttp: false, field: "password" }, deps(() => err("copy_unavailable")));
  assert.deepEqual(unavail, { result: "copy_unavailable" });
});

// Kanat look: tokens, dark theme, reduced motion, emblem and the experimental note.
import { readFileSync } from "node:fs";
import en from "../src/locales/en.ts";
import tr from "../src/locales/tr.ts";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");

test("kanat_css_tokens_and_media_blocks", () => {
  const css = read("../src/ui.css");
  assert.match(css, /--accent-a:/);
  assert.match(css, /@media \(prefers-color-scheme: dark\)/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.ok(!/style=/.test(css));
});

test("kanat_popup_has_emblem_and_experimental_note", () => {
  const popup = read("../src/popup/Popup.svelte");
  const pair = read("../src/pair/Pair.svelte");
  const emblem = read("../src/lib/Emblem.svelte");
  assert.match(emblem, /wing-left/);
  assert.match(emblem, /wing-right/);
  for (const [name, src] of [["popup", popup], ["pair", pair]]) {
    assert.match(src, /<Emblem/, name);
    assert.match(src, /popup\.experimental/, name);
  }
});

test("experimental_key_in_both_locales", () => {
  assert.equal(en["popup.experimental"], "Experimental version · may contain bugs");
  assert.equal(tr["popup.experimental"], "Deneysel sürüm · hata içerebilir");
});
