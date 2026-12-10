// The exact bytes the extension signs; mirrors crates/umay-agent/src/extsig.rs
// and docs/test-vectors/v1/ext-signature.json.

import { hexToBytes } from "./b64.ts";

export type Op =
  | { kind: "matches"; url: string }
  | { kind: "fill"; vaultId: string; itemId: string; url: string; allowHttp: boolean }
  | {
      kind: "copy";
      vaultId: string;
      itemId: string;
      url: string;
      allowHttp: boolean;
      field: "username" | "password" | "totp";
    };

const enc = new TextEncoder();
const DOMAIN = enc.encode("umay-ext-v1\0");
const COPY_FIELD = { username: 1, password: 2, totp: 3 } as const;

function lp(s: string): Uint8Array {
  const b = enc.encode(s);
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Returns null when the nonce is not 32 bytes or an id is not 32 hex digits. */
export function signedMessage(nonce: Uint8Array, origin: string, op: Op): Uint8Array | null {
  if (!(nonce instanceof Uint8Array) || nonce.length !== 32) return null;
  const head = [DOMAIN, nonce, lp(origin)];
  if (op.kind === "matches") {
    return concat([...head, Uint8Array.of(0x01), lp(op.url)]);
  }
  const vault = hexToBytes(op.vaultId, 16);
  const item = hexToBytes(op.itemId, 16);
  if (!vault || !item) return null;
  const http = Uint8Array.of(op.allowHttp ? 1 : 0);
  if (op.kind === "fill") {
    return concat([...head, Uint8Array.of(0x02), vault, item, http, lp(op.url)]);
  }
  const field = COPY_FIELD[op.field];
  if (field === undefined) return null;
  return concat([...head, Uint8Array.of(0x03), vault, item, http, Uint8Array.of(field), lp(op.url)]);
}
