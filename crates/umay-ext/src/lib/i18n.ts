// Translations. The language follows the browser (`tr*` is Turkish, else
// English); resolved lazily so importing this module touches no globals.
import en from "../locales/en.ts";
import tr from "../locales/tr.ts";

export type Lang = "en" | "tr";
export type MessageKey = keyof typeof en;

const catalogues: Record<Lang, Record<MessageKey, string>> = { en, tr };

export function detectLang(navigatorLang: string): Lang {
  return navigatorLang.toLowerCase().startsWith("tr") ? "tr" : "en";
}

export function t(key: MessageKey, vars?: Record<string, string | number>): string {
  const lang = detectLang(typeof navigator === "undefined" ? "" : navigator.language);
  const template = catalogues[lang][key];
  if (vars === undefined) return template;
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.hasOwn(vars, name) ? String(vars[name]) : whole,
  );
}
