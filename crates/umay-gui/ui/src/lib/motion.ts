// Timing of the unlock / lock wing animation.
//
// `playWing` marks the overlay element with `data-wing="open|fold"`; CSS
// (App.svelte, Emblem.svelte) draws the animation from that attribute with
// `transform` and `opacity` only. The caller never awaits it before enabling
// input: the next screen is already mounted under a `pointer-events: none`
// overlay. Any key or pointer press anywhere ends it at once, and Calm (which
// reduced motion forces) plays nothing.
import type { Decoration } from "./api";

export type WingKind = "open" | "fold";

/** Length of the animation; CSS uses the same value as `--t-wing`. */
export const WING_MS = 480;

/** Ends the running animation, if any. */
let finishRunning: (() => void) | null = null;

/** Ends the running animation at once (its promise resolves). */
export function skip(): void {
  finishRunning?.();
}

const SKIP_EVENTS = ["pointerdown", "keydown"] as const;

/**
 * Plays the wing animation on `el`. Resolves when it is over: after
 * `WING_MS`, on `skip()`, on any key or pointer press, or when a new one
 * starts; at once for Calm.
 */
export function playWing(el: HTMLElement, kind: WingKind, decor: Decoration): Promise<void> {
  skip();
  if (decor === "calm") {
    return Promise.resolve();
  }
  // Absent under Node (unit tests) only.
  const target = typeof window === "undefined" ? null : window;
  return new Promise((resolve) => {
    const finish = (): void => {
      if (finishRunning !== finish) {
        return;
      }
      finishRunning = null;
      clearTimeout(timer);
      for (const type of SKIP_EVENTS) {
        target?.removeEventListener(type, skip, true);
      }
      delete el.dataset.wing;
      resolve();
    };
    finishRunning = finish;
    const timer = setTimeout(finish, WING_MS);
    // Capture and passive: the press is only observed, never stopped, so the
    // key or click still reaches the screen under the overlay.
    for (const type of SKIP_EVENTS) {
      target?.addEventListener(type, skip, { capture: true, passive: true });
    }
    el.dataset.wing = kind;
  });
}
