import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { hexToBytes } from "../src/lib/b64.ts";
import { signedMessage } from "../src/lib/sigmsg.ts";

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../docs/test-vectors/v1/ext-signature.json", import.meta.url)), "utf8"),
);
const hex = (b) => Buffer.from(b).toString("hex");
const fromHex = (s) => new Uint8Array(Buffer.from(s, "hex"));

function opOf(o) {
  if (o.type === "matches") return { kind: "matches", url: o.url };
  const base = { vaultId: o.vault_id_hex, itemId: o.item_id_hex, url: o.url, allowHttp: o.allow_http };
  return o.type === "fill" ? { kind: "fill", ...base } : { kind: "copy", ...base, field: o.field };
}

test("sigmsg_matches_vectors", async () => {
  const key = await crypto.subtle.importKey("raw", fromHex(file.public_key_hex), { name: "ECDSA", namedCurve: "P-256" }, false, [
    "verify",
  ]);
  assert.equal(file.vectors.length, 3);
  for (const v of file.vectors) {
    const msg = signedMessage(fromHex(v.nonce_hex), v.origin, opOf(v.op));
    assert.equal(hex(msg), v.message_hex);
    assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, fromHex(v.signature_hex), msg), true);
  }
});

test("sigmsg_round_trip_webcrypto", async () => {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const nonce = new Uint8Array(32).fill(7);
  const mk = (url) => signedMessage(nonce, "umay-extension@umay.app", { kind: "matches", url });
  const alg = { name: "ECDSA", hash: "SHA-256" };
  const sig = new Uint8Array(await crypto.subtle.sign(alg, kp.privateKey, mk("https://a.example/")));
  assert.equal(sig.length, 64);
  assert.equal(await crypto.subtle.verify(alg, kp.publicKey, sig, mk("https://a.example/")), true);
  assert.equal(await crypto.subtle.verify(alg, kp.publicKey, sig, mk("https://b.example/")), false);
});

test("sigmsg_rejects_bad_ids", () => {
  const nonce = new Uint8Array(32);
  const id = "11".repeat(16);
  const fill = (vaultId, itemId) => ({ kind: "fill", vaultId, itemId, url: "https://x/", allowHttp: false });
  assert.notEqual(signedMessage(nonce, "o", fill(id, id)), null);
  assert.equal(signedMessage(nonce, "o", fill("1".repeat(31), id)), null);
  assert.equal(signedMessage(nonce, "o", fill(id, "zz".repeat(16))), null);
  assert.equal(signedMessage(new Uint8Array(31), "o", { kind: "matches", url: "https://x/" }), null);
  assert.ok(hexToBytes(id, 16));
});
