// Background logic: pairing, list, fill, copy. Each signed action uses its
// own native port (the host keeps the challenge on the connection):
// challenge -> sign -> signed request -> close. Imports no browser globals at
// module load; everything real comes in through `Deps`.

import type { Intent, Outcome, View } from "../lib/messages.ts";
import { pageInfo, type PageInfo } from "../lib/page.ts";
import { Session, Unreachable, type PortLike } from "../lib/session.ts";
import { signedMessage, type Op } from "../lib/sigmsg.ts";
import { signedRequest, type ErrorCode, type Reply } from "../lib/wire.ts";
import type { KeyStore } from "./keys.ts";

export type Deps = {
  keys: KeyStore;
  connect(): PortLike;
  activeTabUrl(): Promise<string | null>;
  inject(url: string, username: string | null, password: string | null): Promise<"filled" | "nothing" | "origin_changed">;
  origin: string;
  label: string;
};

/** Only the extension's own popup and pair page may talk to the background. */
export function senderAllowed(
  sender: { id?: string; url?: string },
  runtimeId: string,
  pageUrl: (p: string) => string,
): boolean {
  if (sender.id === undefined || sender.id !== runtimeId || sender.url === undefined) return false;
  return sender.url === pageUrl("popup.html") || sender.url === pageUrl("pair.html");
}

/** A host error reply, carried out of the request helpers. */
class HostError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode) {
    super(code);
    this.code = code;
  }
}

class BadReply extends Error {}

function openSession(deps: Deps): Session {
  let port: PortLike;
  try {
    port = deps.connect();
  } catch {
    throw new Unreachable("native host unreachable");
  }
  return new Session(port);
}

/** One port, one request. Throws HostError, Unreachable or BadReply. */
async function oneShot(deps: Deps, req: object): Promise<Reply> {
  const session = openSession(deps);
  try {
    return unwrap(await session.call(req));
  } finally {
    session.close();
  }
}

function unwrap(r: Reply): Reply {
  if (r.type === "error") throw new HostError(r.code);
  return r;
}

/** challenge -> sign -> signed request on a fresh port. */
async function signedCall(deps: Deps, keyId: string, op: Op): Promise<Reply> {
  const session = openSession(deps);
  try {
    const ch = unwrap(await session.call({ type: "challenge" }));
    if (ch.type !== "challenge") throw new BadReply();
    const msg = signedMessage(ch.nonce, deps.origin, op);
    if (!msg) throw new BadReply();
    const pair = await deps.keys.keyPair();
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, msg.slice()));
    return unwrap(await session.call(signedRequest(op, keyId, sig)));
  } finally {
    session.close();
  }
}

/** Errors that change what the popup shows. */
async function errorView(e: unknown, deps: Deps): Promise<View> {
  if (e instanceof Unreachable) return { state: "unreachable" };
  if (e instanceof HostError) {
    switch (e.code) {
      case "locked":
        return { state: "locked" };
      case "version_mismatch":
        return { state: "version_mismatch" };
      case "not_paired":
        await deps.keys.setKeyId(null);
        return { state: "unpaired" };
      default:
        return { state: "error" };
    }
  }
  return { state: "error" };
}

async function activePage(deps: Deps): Promise<PageInfo | null> {
  const url = await deps.activeTabUrl();
  const page = url === null ? null : pageInfo(url);
  return page && page.fillable ? page : null;
}

export async function handle(intent: Intent, deps: Deps): Promise<View | Outcome> {
  switch (intent.kind) {
    case "state":
      return state(deps);
    case "pair_start":
      return pairStart(deps);
    case "pair_poll":
      return pairPoll(deps);
    default:
      return act(intent, deps);
  }
}

async function pairStart(deps: Deps): Promise<Outcome> {
  try {
    const publicKey = await deps.keys.publicKeyB64();
    const r = await oneShot(deps, { type: "pair_request", public_key: publicKey, label: deps.label });
    if (r.type !== "pair_code") throw new BadReply();
    return { result: "pair", state: "code", code: r.code };
  } catch (e) {
    return { result: "view", view: await errorView(e, deps) };
  }
}

async function pairPoll(deps: Deps): Promise<Outcome> {
  try {
    const publicKey = await deps.keys.publicKeyB64();
    const r = await oneShot(deps, { type: "pair_poll", public_key: publicKey });
    if (r.type !== "pair_state") throw new BadReply();
    if (r.state === "paired") {
      if (r.keyId === null) throw new BadReply();
      await deps.keys.setKeyId(r.keyId);
    }
    return { result: "pair", state: r.state };
  } catch (e) {
    return { result: "view", view: await errorView(e, deps) };
  }
}

async function state(deps: Deps): Promise<View> {
  try {
    const keyId = await deps.keys.keyId();
    if (keyId === null) return { state: "unpaired" };
    const page = await activePage(deps);
    if (!page) return { state: "no_page" };
    const r = await signedCall(deps, keyId, { kind: "matches", url: page.url });
    if (r.type !== "matches") throw new BadReply();
    return { state: "list", page, matches: r.matches, truncated: r.truncated };
  } catch (e) {
    return errorView(e, deps);
  }
}

async function act(intent: Extract<Intent, { kind: "fill" | "copy" }>, deps: Deps): Promise<Outcome> {
  try {
    const keyId = await deps.keys.keyId();
    if (keyId === null) return { result: "view", view: { state: "unpaired" } };
    // The URL is read now, never taken from the popup.
    const page = await activePage(deps);
    if (!page) return { result: "view", view: { state: "no_page" } };
    const base = { vaultId: intent.vaultId, itemId: intent.itemId, url: page.url, allowHttp: intent.allowHttp };
    const op: Op = intent.kind === "fill" ? { kind: "fill", ...base } : { kind: "copy", ...base, field: intent.field };
    const r = await signedCall(deps, keyId, op);
    if (intent.kind === "copy") {
      if (r.type !== "copied") throw new BadReply();
      return { result: "copied", clearSecs: r.clearSecs };
    }
    if (r.type !== "credential") throw new BadReply();
    let username = r.username;
    let password = r.password;
    try {
      return { result: await deps.inject(page.url, username, password) };
    } finally {
      // The credential lives here for one fill only.
      username = "";
      password = "";
      (r as { username: string | null; password: string | null }).username = "";
      (r as { username: string | null; password: string | null }).password = "";
    }
  } catch (e) {
    if (e instanceof HostError) {
      if (e.code === "copy_unavailable" && intent.kind === "copy") return { result: "copy_unavailable" };
      if (e.code === "not_found") {
        // R4: a missing login over plain http may be a scheme downgrade that
        // needs explicit consent.
        const page = await activePage(deps).catch(() => null);
        return { result: !intent.allowHttp && page !== null && !page.https ? "needs_http_consent" : "not_found" };
      }
    }
    return { result: "view", view: await errorView(e, deps) };
  }
}
