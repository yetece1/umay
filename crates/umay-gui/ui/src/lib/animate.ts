// Pure motion decisions shared by the components: how long to wait before an
// item animates in, and whether animation is allowed at all.
import type { Decoration } from "./api";

export const STAGGER_STEP_MS = 40;
export const STAGGER_CAP_MS = 400;

/** Delay for the index-th item of a staggered entrance. */
export function staggerDelay(index: number): number {
  if (!(index > 0)) return 0;
  return Math.min(index * STAGGER_STEP_MS, STAGGER_CAP_MS);
}

/** Animation runs only for the lively look and without reduced motion. */
export function mayAnimate(decor: Decoration, reducedMotion: boolean): boolean {
  return decor === "lively" && !reducedMotion;
}

/** Reads the live document; false when there is none (tests, SSR). */
export function motionAllowed(): boolean {
  if (typeof document === "undefined") return false;
  const decor: Decoration =
    document.documentElement.dataset.decor === "lively" ? "lively" : "calm";
  const reduced =
    typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  return mayAnimate(decor, reduced);
}
