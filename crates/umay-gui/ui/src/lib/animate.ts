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
    typeof matchMedia === "function" &&
    matchMedia("(prefers-reduced-motion: reduce)").matches;
  return mayAnimate(decor, reduced);
}

/** Length of the vault switch sweep (CSS uses the same value). */
export const SWEEP_MS = 620;
const SWEEP_TTL_MS = 3000;
let sweepAskedAt: number | null = null;

/** Marks that the next vault screen to mount follows a vault switch. */
export function requestSweep(now: number = Date.now()): void {
  sweepAskedAt = now;
}

/** True once per request, and only shortly after it (never a stale one). */
export function takeSweep(now: number = Date.now()): boolean {
  const asked = sweepAskedAt;
  sweepAskedAt = null;
  return asked !== null && now - asked >= 0 && now - asked <= SWEEP_TTL_MS;
}
