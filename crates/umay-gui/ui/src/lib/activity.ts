// Input activity in the window (THREAT_MODEL.md D2, decision 2): the TOTP
// code refreshes itself only while the user is at the window, so an open
// item does not keep renewing the agent's idle timer forever.

/** How recent the last key press or pointer use must be for a refresh. */
export const ACTIVE_WINDOW_MS = 120_000;

// Opening the app counts as input: the user just unlocked or switched to it.
let last = Date.now();

function mark(): void {
  last = Date.now();
}

if (typeof window !== "undefined") {
  for (const type of ["keydown", "pointerdown", "pointermove"] as const) {
    // Capture phase: a handler that stops propagation still counts as input.
    window.addEventListener(type, mark, { capture: true, passive: true });
  }
}

/** Time of the last `keydown`, `pointerdown` or `pointermove` (ms since the epoch). */
export function lastInputAt(): number {
  return last;
}

/** Whether there was input in the last [`ACTIVE_WINDOW_MS`]. */
export function recentlyActive(now: number = Date.now()): boolean {
  return now - lastInputAt() < ACTIVE_WINDOW_MS;
}
