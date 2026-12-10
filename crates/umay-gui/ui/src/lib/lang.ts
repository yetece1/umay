// Pure language resolution, kept apart from i18n.ts so Node tests can load it
// without the message catalogues.
import type { Lang, LanguagePref } from "./api";

export function detectLang(navigatorLang: string): Lang {
  return navigatorLang.toLowerCase().startsWith("tr") ? "tr" : "en";
}

/** "system" follows the navigator language; "tr" and "en" are fixed. */
export function resolveLang(pref: LanguagePref, navigatorLang: string): Lang {
  return pref === "system" ? detectLang(navigatorLang) : pref;
}
