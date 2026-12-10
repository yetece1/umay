// Popup / pair page -> background messages. Pure types and strict parsing;
// imports nothing that touches browser globals.

import type { Match } from "./wire.ts";
import type { PageInfo } from "./page.ts";

export type Intent =
  | { kind: "state" }
  | { kind: "fill"; vaultId: string; itemId: string; allowHttp: boolean }
  | { kind: "copy"; vaultId: string; itemId: string; allowHttp: boolean; field: "username" | "password" | "totp" }
  | { kind: "pair_start" }
  | { kind: "pair_poll" };

export type View =
  | { state: "unpaired" }
  | { state: "unreachable" }
  | { state: "locked" }
  | { state: "version_mismatch" }
  | { state: "error" }
  | { state: "no_page" }
  | { state: "list"; page: PageInfo; matches: Match[]; truncated: boolean };

export type Outcome =
  | { result: "filled" | "nothing" | "origin_changed" | "needs_http_consent" | "not_found" | "copy_unavailable" }
  | { result: "copied"; clearSecs: number }
  | { result: "pair"; state: "code"; code: string }
  | { result: "pair"; state: "pending" | "paired" | "rejected" | "expired" }
  | { result: "view"; view: View };

type Obj = Record<string, unknown>;

const hexId = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{32}$/.test(v);

function hasKeys(o: Obj, keys: string[]): boolean {
  const have = Object.keys(o);
  return have.length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
}

/** Strict: exact key sets, lowercase 32-hex ids, boolean flags. Null otherwise. */
export function parseIntent(raw: unknown): Intent | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const o = raw as Obj;
  switch (o.kind) {
    case "state":
    case "pair_start":
    case "pair_poll":
      return hasKeys(o, ["kind"]) ? ({ kind: o.kind } as Intent) : null;
    case "fill":
      return hasKeys(o, ["kind", "vaultId", "itemId", "allowHttp"]) &&
        hexId(o.vaultId) &&
        hexId(o.itemId) &&
        typeof o.allowHttp === "boolean"
        ? { kind: "fill", vaultId: o.vaultId, itemId: o.itemId, allowHttp: o.allowHttp }
        : null;
    case "copy":
      return hasKeys(o, ["kind", "vaultId", "itemId", "allowHttp", "field"]) &&
        hexId(o.vaultId) &&
        hexId(o.itemId) &&
        typeof o.allowHttp === "boolean" &&
        (o.field === "username" || o.field === "password" || o.field === "totp")
        ? { kind: "copy", vaultId: o.vaultId, itemId: o.itemId, allowHttp: o.allowHttp, field: o.field }
        : null;
    default:
      return null;
  }
}
