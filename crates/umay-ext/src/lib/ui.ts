// Shared by the popup and the pair page: send an intent to the background.
import { ext } from "./api.ts";
import type { Intent, View } from "./messages.ts";

export function send(intent: Intent): Promise<unknown> {
  return ext.runtime.sendMessage(intent);
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const SIMPLE_STATES = ["unpaired", "unreachable", "locked", "version_mismatch", "error", "no_page"];

const isStr = (v: unknown): v is string => typeof v === "string";

function isPage(v: unknown): boolean {
  return (
    isObject(v) &&
    isStr(v.url) &&
    isStr(v.origin) &&
    isStr(v.host) &&
    typeof v.https === "boolean" &&
    typeof v.punycode === "boolean" &&
    typeof v.fillable === "boolean"
  );
}

function isMatch(v: unknown): boolean {
  return (
    isObject(v) &&
    isStr(v.vaultId) &&
    isStr(v.vaultName) &&
    isStr(v.itemId) &&
    isStr(v.title) &&
    (v.username === null || isStr(v.username)) &&
    typeof v.hasTotp === "boolean" &&
    isStr(v.strength) &&
    typeof v.downgrade === "boolean"
  );
}

/** Structural check: enough that rendering a View cannot throw. */
function isView(v: unknown): v is View {
  if (!isObject(v) || !isStr(v.state)) return false;
  if (SIMPLE_STATES.includes(v.state)) return true;
  return (
    v.state === "list" &&
    isPage(v.page) &&
    Array.isArray(v.matches) &&
    v.matches.every(isMatch) &&
    typeof v.truncated === "boolean"
  );
}

/**
 * The background answers `state` with a bare View and action intents with an
 * Outcome that may wrap a View as {result:"view", view}. Accept both; anything
 * else is the generic error view.
 */
export function viewFromReply(reply: unknown): View {
  if (isView(reply)) return reply;
  if (isObject(reply) && reply.result === "view" && isView(reply.view)) return reply.view;
  return { state: "error" };
}
