// Translations. Every user-visible string is a key in locales/en.json and
// locales/tr.json (the same files feed the tray menu in Rust).
import { derived, get, writable } from "svelte/store";
import { setUiLanguage, type Lang, type LanguagePref } from "./api";
import { detectLang, resolveLang } from "./lang";
import en from "../locales/en.json";
import tr from "../locales/tr.json";

export type { Lang };
export { detectLang, resolveLang };
export type MessageKey = keyof typeof en;

/** Keys that have `<base>.one` and `<base>.other` forms. */
export type PluralKey = MessageKey extends infer K
  ? K extends `${infer B}.one`
    ? B
    : never
  : never;

type Params = Record<string, string | number>;

// `satisfies` makes a key missing from tr.json a type error, not a runtime hole.
const catalogues = { en, tr } satisfies Record<Lang, Record<MessageKey, string>>;

function format(template: string, params?: Params): string {
  if (params === undefined) {
    return template;
  }
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.hasOwn(params, name) ? String(params[name]) : whole,
  );
}

/** A message in a given language (for helpers that take the language as an argument). */
export function translate(lang: Lang, key: MessageKey, params?: Params): string {
  return format(catalogues[lang][key], params);
}

function translatePlural(lang: Lang, key: PluralKey, count: number): string {
  const form: MessageKey = count === 1 ? `${key}.one` : `${key}.other`;
  return translate(lang, form, { count });
}

const current = writable<Lang>("en");

export const lang = { subscribe: current.subscribe };

/** Change the UI language and tell the Rust side (tray labels follow). */
export async function setLang(next: Lang): Promise<void> {
  current.set(next);
  // Case mapping (CSS `text-transform`) and hyphenation follow the page language.
  document.documentElement.lang = next;
  try {
    await setUiLanguage(next);
  } catch {
    // Only the tray labels depend on this call; the UI itself already switched.
  }
}

/** Pick the language from the saved preference and the browser setting. */
export function initLang(navigatorLang: string, pref: LanguagePref = "system"): Promise<void> {
  return setLang(resolveLang(pref, navigatorLang));
}

export function t(key: MessageKey, params?: Params): string {
  return translate(get(current), key, params);
}

export function tn(key: PluralKey, count: number): string {
  return translatePlural(get(current), key, count);
}

/** Reactive variants for components: `$i18n.t("key")` re-renders on change. */
export const i18n = derived(current, ($lang) => ({
  t: (key: MessageKey, params?: Params) => translate($lang, key, params),
  tn: (key: PluralKey, count: number) => translatePlural($lang, key, count),
}));
