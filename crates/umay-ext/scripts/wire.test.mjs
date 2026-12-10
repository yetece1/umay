import assert from "node:assert/strict";
import test from "node:test";
import { fromB64, hexToBytes, toB64 } from "../src/lib/b64.ts";
import { parseReply, signedRequest } from "../src/lib/wire.ts";

const id = "ab".repeat(16);
const enc = (s) => new TextEncoder().encode(s);

test("b64_rfc4648_vectors", () => {
  const cases = [["", ""], ["f", "Zg=="], ["fo", "Zm8="], ["foo", "Zm9v"], ["foob", "Zm9vYg=="], ["fooba", "Zm9vYmE="], ["foobar", "Zm9vYmFy"]];
  for (const [plain, b64] of cases) {
    assert.equal(toB64(enc(plain)), b64);
    assert.deepEqual(fromB64(b64), enc(plain));
  }
  assert.equal(fromB64("Zm9v!"), null);
  assert.equal(fromB64("Zg"), null);
  assert.equal(hexToBytes("AB", 1)[0], 0xab);
  assert.equal(hexToBytes("abc", 1), null);
  assert.equal(hexToBytes("zz", 1), null);
});

const match = {
  vault_id: id, vault_name: "Personal", item_id: "cd".repeat(16), title: "GitHub",
  username: null, has_totp: true, strength: "exact", downgrade: false,
};

test("parse_reply_each_type", () => {
  assert.deepEqual(parseReply({ type: "pair_code", code: "123456" }), { type: "pair_code", code: "123456" });
  assert.deepEqual(parseReply({ type: "pair_state", state: "paired", key_id: id }), { type: "pair_state", state: "paired", keyId: id });
  assert.deepEqual(parseReply({ type: "pair_state", state: "pending", key_id: null }), { type: "pair_state", state: "pending", keyId: null });
  const nonce = new Uint8Array(32).fill(9);
  assert.deepEqual(parseReply({ type: "challenge", nonce: toB64(nonce) }), { type: "challenge", nonce });
  assert.deepEqual(parseReply({ type: "matches", matches: [match], truncated: false }), {
    type: "matches",
    matches: [{ vaultId: id, vaultName: "Personal", itemId: "cd".repeat(16), title: "GitHub", username: null, hasTotp: true, strength: "exact", downgrade: false }],
    truncated: false,
  });
  assert.deepEqual(parseReply({ type: "credential", username: "u", password: null }), { type: "credential", username: "u", password: null });
  assert.deepEqual(parseReply({ type: "copied", clear_secs: 30 }), { type: "copied", clearSecs: 30 });
  assert.deepEqual(parseReply({ type: "error", code: "locked", message: "vault is locked" }), { type: "error", code: "locked" });
});

test("parse_reply_rejects", () => {
  const bad = [
    { type: "nope" },
    { type: "pair_code", code: "1", extra: 1 },
    { type: "challenge", nonce: "Zm9v!" },
    { type: "challenge", nonce: toB64(new Uint8Array(31)) },
    { type: "pair_state", state: "paired", key_id: "ab".repeat(15) },
    { type: "pair_state", state: "weird", key_id: null },
    { type: "matches", matches: [{ ...match, strength: "loose" }], truncated: false },
    { type: "matches", matches: [{ ...match, extra: 1 }], truncated: false },
    { type: "matches", matches: [match] },
    { type: "copied", clear_secs: -1 },
    { type: "copied", clear_secs: 1.5 },
    { type: "error", code: "bogus", message: "x" },
    { type: "credential", username: 1, password: null },
    "str", 5, null, [], [{ type: "pair_code", code: "1" }],
  ];
  for (const b of bad) assert.equal(parseReply(b), null, JSON.stringify(b));
});

test("signed_request_json_shapes", () => {
  const sig = new Uint8Array(64).fill(1);
  const s = toB64(sig);
  const keys = (o) => Object.keys(o).sort();
  const m = signedRequest({ kind: "matches", url: "https://x/" }, id, sig);
  assert.deepEqual(m, { type: "matches", key_id: id, signature: s, url: "https://x/" });
  const f = signedRequest({ kind: "fill", vaultId: id, itemId: id, url: "https://x/", allowHttp: true }, id, sig);
  assert.deepEqual(keys(f), ["allow_http", "item_id", "key_id", "signature", "type", "url", "vault_id"]);
  const c = signedRequest({ kind: "copy", vaultId: id, itemId: id, url: "https://x/", allowHttp: false, field: "totp" }, id, sig);
  assert.deepEqual(keys(c), ["allow_http", "field", "item_id", "key_id", "signature", "type", "url", "vault_id"]);
  assert.equal(c.field, "totp");
  for (const o of [m, f, c]) assert.equal("origin" in o, false);
});
