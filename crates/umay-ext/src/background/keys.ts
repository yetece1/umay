// The pairing key pair and key id. The private key is a non-extractable
// CryptoKey in IndexedDB; only the background ever touches it. `ext` and
// `indexedDB` are used lazily so this module loads under node.

import { toB64 } from "../lib/b64.ts";
import { ext } from "../lib/api.ts";

export interface KeyStore {
  keyPair(): Promise<CryptoKeyPair>;
  publicKeyB64(): Promise<string>;
  keyId(): Promise<string | null>;
  setKeyId(id: string | null): Promise<void>;
}

const DB = "umay";
const STORE = "keys";
const SLOT = "pair";

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function openDb(): Promise<IDBDatabase> {
  const open = indexedDB.open(DB, 1);
  open.onupgradeneeded = () => open.result.createObjectStore(STORE);
  return req(open);
}

async function loadOrCreate(): Promise<CryptoKeyPair> {
  const db = await openDb();
  try {
    const found = (await req(db.transaction(STORE).objectStore(STORE).get(SLOT))) as CryptoKeyPair | undefined;
    if (found) return found;
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    await req(db.transaction(STORE, "readwrite").objectStore(STORE).put(pair, SLOT));
    return pair;
  } finally {
    db.close();
  }
}

export function idbKeyStore(): KeyStore {
  let pair: Promise<CryptoKeyPair> | null = null;
  const keyPair = () => (pair ??= loadOrCreate());
  return {
    keyPair,
    async publicKeyB64() {
      const p = await keyPair();
      return toB64(new Uint8Array(await crypto.subtle.exportKey("raw", p.publicKey)));
    },
    async keyId() {
      const got = (await ext.storage.local.get("keyId")) as { keyId?: unknown };
      return typeof got.keyId === "string" ? got.keyId : null;
    },
    async setKeyId(id) {
      if (id === null) await ext.storage.local.remove("keyId");
      else await ext.storage.local.set({ keyId: id });
    },
  };
}
