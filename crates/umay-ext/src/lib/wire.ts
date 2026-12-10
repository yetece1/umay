// Host JSON (crates/umay-app/src/native/msg.rs): strict reply parsing and
// request building. The error reply's human message is dropped on purpose.

import { fromB64, hexToBytes, toB64 } from "./b64.ts";
import type { Op } from "./sigmsg.ts";

export type Match = {
  vaultId: string;
  vaultName: string;
  itemId: string;
  title: string;
  username: string | null;
  hasTotp: boolean;
  strength: "exact" | "host" | "domain";
  downgrade: boolean;
};
export type ErrorCode =
  | "locked"
  | "not_paired"
  | "not_found"
  | "version_mismatch"
  | "malformed"
  | "copy_unavailable"
  | "internal";
export type Reply =
  | { type: "pair_code"; code: string }
  | { type: "pair_state"; state: "pending" | "paired" | "rejected" | "expired"; keyId: string | null }
  | { type: "challenge"; nonce: Uint8Array }
  | { type: "matches"; matches: Match[]; truncated: boolean }
  | { type: "credential"; username: string | null; password: string | null }
  | { type: "copied"; clearSecs: number }
  | { type: "error"; code: ErrorCode };

const ERROR_CODES: readonly string[] = [
  "locked",
  "not_paired",
  "not_found",
  "version_mismatch",
  "malformed",
  "copy_unavailable",
  "internal",
];
const STATES: readonly string[] = ["pending", "paired", "rejected", "expired"];
const STRENGTHS: readonly string[] = ["exact", "host", "domain"];

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** True when `o` has exactly the keys in `keys`. */
function exactKeys(o: Obj, keys: string[]): boolean {
  const have = Object.keys(o);
  return have.length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
}

const isHexId = (v: unknown): v is string => typeof v === "string" && hexToBytes(v, 16) !== null;
const optStr = (v: unknown): v is string | null => v === null || typeof v === "string";

function parseMatch(raw: unknown): Match | null {
  if (!isObj(raw)) return null;
  if (
    !exactKeys(raw, [
      "vault_id",
      "vault_name",
      "item_id",
      "title",
      "username",
      "has_totp",
      "strength",
      "downgrade",
    ])
  )
    return null;
  const { vault_id, vault_name, item_id, title, username, has_totp, strength, downgrade } = raw;
  if (
    !isHexId(vault_id) ||
    typeof vault_name !== "string" ||
    !isHexId(item_id) ||
    typeof title !== "string" ||
    !optStr(username) ||
    typeof has_totp !== "boolean" ||
    typeof strength !== "string" ||
    !STRENGTHS.includes(strength) ||
    typeof downgrade !== "boolean"
  )
    return null;
  return {
    vaultId: vault_id,
    vaultName: vault_name,
    itemId: item_id,
    title,
    username,
    hasTotp: has_totp,
    strength: strength as Match["strength"],
    downgrade,
  };
}

export function parseReply(raw: unknown): Reply | null {
  if (!isObj(raw) || typeof raw.type !== "string") return null;
  switch (raw.type) {
    case "pair_code":
      return exactKeys(raw, ["type", "code"]) && typeof raw.code === "string"
        ? { type: "pair_code", code: raw.code }
        : null;
    case "pair_state": {
      if (!exactKeys(raw, ["type", "state", "key_id"])) return null;
      const { state, key_id } = raw;
      if (typeof state !== "string" || !STATES.includes(state)) return null;
      if (key_id !== null && !isHexId(key_id)) return null;
      return { type: "pair_state", state: state as "pending", keyId: key_id };
    }
    case "challenge": {
      if (!exactKeys(raw, ["type", "nonce"]) || typeof raw.nonce !== "string") return null;
      const nonce = fromB64(raw.nonce);
      return nonce && nonce.length === 32 ? { type: "challenge", nonce } : null;
    }
    case "matches": {
      if (!exactKeys(raw, ["type", "matches", "truncated"])) return null;
      if (!Array.isArray(raw.matches) || typeof raw.truncated !== "boolean") return null;
      const matches: Match[] = [];
      for (const m of raw.matches) {
        const p = parseMatch(m);
        if (!p) return null;
        matches.push(p);
      }
      return { type: "matches", matches, truncated: raw.truncated };
    }
    case "credential":
      return exactKeys(raw, ["type", "username", "password"]) && optStr(raw.username) && optStr(raw.password)
        ? { type: "credential", username: raw.username, password: raw.password }
        : null;
    case "copied":
      return exactKeys(raw, ["type", "clear_secs"]) &&
        typeof raw.clear_secs === "number" &&
        Number.isSafeInteger(raw.clear_secs) &&
        raw.clear_secs >= 0
        ? { type: "copied", clearSecs: raw.clear_secs }
        : null;
    case "error": {
      if (!exactKeys(raw, ["type", "code", "message"])) return null;
      if (typeof raw.code !== "string" || !ERROR_CODES.includes(raw.code) || typeof raw.message !== "string")
        return null;
      return { type: "error", code: raw.code as ErrorCode };
    }
    default:
      return null;
  }
}

/** The snake_case JSON request of msg.rs. It never carries an origin. */
export function signedRequest(op: Op, keyId: string, signature: Uint8Array): object {
  const base = { key_id: keyId, signature: toB64(signature) };
  if (op.kind === "matches") return { type: "matches", ...base, url: op.url };
  const ids = {
    vault_id: op.vaultId,
    item_id: op.itemId,
    url: op.url,
    allow_http: op.allowHttp,
  };
  if (op.kind === "fill") return { type: "fill", ...base, ...ids };
  return { type: "copy", ...base, ...ids, field: op.field };
}
