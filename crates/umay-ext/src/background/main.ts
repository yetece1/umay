// Wires the background logic to the real browser APIs. This and idbKeyStore
// are the only places that touch `ext`.

import { ext } from "../lib/api.ts";
import { parseIntent } from "../lib/messages.ts";
import { fillPage } from "../fill.ts";
import { handle, senderAllowed, type Deps } from "./actions.ts";
import { idbKeyStore } from "./keys.ts";

const HOST = "app.umay.host";

/** Chromium: `chrome-extension://<id>/` as is. Firefox: the add-on id. */
function signedOrigin(): string {
  const url = ext.runtime.getURL("");
  return url.startsWith("chrome-extension:") ? url : ext.runtime.id;
}

function browserLabel(): string {
  const nav = navigator as Navigator & { userAgentData?: { brands?: { brand: string }[] } };
  const brands = (nav.userAgentData?.brands ?? []).map((b) => b.brand);
  const ua = navigator.userAgent;
  let name = "Browser";
  if (ua.includes("Firefox/")) name = "Firefox";
  else if (brands.includes("Brave")) name = "Brave";
  else if (brands.includes("Microsoft Edge") || ua.includes("Edg/")) name = "Edge";
  else if (brands.includes("Google Chrome") || ua.includes("Chrome/")) name = "Chrome";
  let os = "unknown OS";
  if (/Windows/.test(ua)) os = "Windows";
  else if (/Mac OS X|Macintosh/.test(ua)) os = "macOS";
  else if (/Android/.test(ua)) os = "Android";
  else if (/Linux|X11/.test(ua)) os = "Linux";
  return `${name} on ${os}`.slice(0, 64);
}

async function activeTab(): Promise<ExtTab | undefined> {
  const tabs = await ext.tabs.query({ active: true, lastFocusedWindow: true });
  return tabs[0];
}

// Set by activeTabUrl() in the same action, consumed by inject().
let claimedTab: ExtTab | undefined;

const deps: Deps = {
  keys: idbKeyStore(),
  connect: () => ext.runtime.connectNative(HOST),
  async activeTabUrl() {
    const tab = await activeTab();
    claimedTab = tab;
    return tab?.url ?? null;
  },
  async inject(url, username, password) {
    try {
      // The tab whose URL was signed is the tab that gets the credential.
      const tabId = claimedTab?.url === url ? claimedTab.id : undefined;
      if (tabId === undefined) return "nothing";
      // Top frame only; fillPage re-checks the origin inside the page.
      const results = await ext.scripting.executeScript({
        target: { tabId, frameIds: [0] },
        func: fillPage,
        args: [username, password, new URL(url).origin],
      });
      const r = results.find((x) => x.frameId === 0)?.result;
      return r === "filled" || r === "origin_changed" ? r : "nothing";
    } catch {
      // Injection forbidden on this page, or the tab is gone.
      return "nothing";
    }
  },
  origin: signedOrigin(),
  label: browserLabel(),
};

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Refused senders and unparseable intents get no reply at all.
  if (!senderAllowed(sender, ext.runtime.id, (p) => ext.runtime.getURL(p))) return undefined;
  const intent = parseIntent(message);
  if (!intent) return undefined;
  handle(intent, deps).then(sendResponse, () => sendResponse({ result: "view", view: { state: "error" } }));
  // Keeps the channel open for the async reply (Chromium and Firefox).
  return true;
});
