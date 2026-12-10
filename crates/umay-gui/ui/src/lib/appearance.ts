// The appearance engine: turns the device's look preferences and the system
// state (colour scheme, reduced motion, window visibility, local clock) into
// data attributes on <html>. tokens.css derives every value from them, so the
// CSP needs no inline style. The clock is read on this device only.
import { get, writable } from "svelte/store";
import type { Appearance, Decoration, Theme } from "./api";
import type { MessageKey } from "./i18n";

export type ResolvedTheme = "light" | "dark";
export type Daypart = "dawn" | "day" | "dusk" | "night";

const DARK_QUERY = "(prefers-color-scheme: dark)";
const REDUCE_QUERY = "(prefers-reduced-motion: reduce)";
const DAYPART_EVERY_MS = 10 * 60 * 1000;

/** Until the app status arrives: follow the system, gold, lively. */
export const DEFAULT_APPEARANCE: Appearance = {
  theme: "system",
  accent: "gold",
  decoration: "lively",
  language: "system",
  disclaimerAck: 0,
};

/** The current preferences, as last applied. */
export const appearance = writable<Appearance>(DEFAULT_APPEARANCE);

/** The daypart on <html> (data-daypart); the unlock greeting follows it. */
export const currentDaypart = writable<Daypart>(daypart(new Date().getHours()));

/** "system" follows the OS colour scheme; light and dark are fixed. */
export function resolveTheme(pref: Theme, systemDark: boolean): ResolvedTheme {
  if (pref === "system") return systemDark ? "dark" : "light";
  return pref;
}

/** 5–9 dawn, 10–16 day, 17–20 dusk, otherwise night (local hour 0–23). */
export function daypart(hour: number): Daypart {
  if (hour >= 5 && hour <= 9) return "dawn";
  if (hour >= 10 && hour <= 16) return "day";
  if (hour >= 17 && hour <= 20) return "dusk";
  return "night";
}

const GREETINGS: Record<Daypart, MessageKey> = {
  dawn: "greeting.morning",
  day: "greeting.day",
  dusk: "greeting.evening",
  night: "greeting.night",
};

/** The greeting for a daypart. */
export function greetingKey(part: Daypart): MessageKey {
  return GREETINGS[part];
}

/** Reduced motion always wins: it forces Calm whatever the preference. */
export function effectiveDecor(pref: Decoration, reduceMotion: boolean): Decoration {
  return reduceMotion ? "calm" : pref;
}

function matches(query: string): boolean {
  return typeof matchMedia === "function" && matchMedia(query).matches;
}

/** Writes the attributes for `a` and the current system state onto <html>. */
function render(a: Appearance): void {
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(a.theme, matches(DARK_QUERY));
  root.dataset.accent = a.accent;
  root.dataset.decor = effectiveDecor(a.decoration, matches(REDUCE_QUERY));
  const part = daypart(new Date().getHours());
  root.dataset.daypart = part;
  currentDaypart.set(part);
  root.toggleAttribute("data-hidden", document.hidden);
}

/** Stores the preferences and applies them at once. */
export function applyAppearance(a: Appearance): void {
  appearance.set(a);
  render(a);
}

/** Applies the defaults synchronously (before mounting: no light/dark flash). */
export function applyInitial(): void {
  render(get(appearance));
}

/**
 * Re-applies on a system colour-scheme or reduced-motion change, on window
 * visibility changes, and every ten minutes for the daypart. Returns the
 * unsubscribe.
 */
export function watchSystem(): () => void {
  const update = (): void => render(get(appearance));
  const queries = [DARK_QUERY, REDUCE_QUERY]
    .filter(() => typeof matchMedia === "function")
    .map((q) => matchMedia(q));
  for (const q of queries) q.addEventListener("change", update);
  document.addEventListener("visibilitychange", update);
  const timer = setInterval(update, DAYPART_EVERY_MS);
  return () => {
    for (const q of queries) q.removeEventListener("change", update);
    document.removeEventListener("visibilitychange", update);
    clearInterval(timer);
  };
}
