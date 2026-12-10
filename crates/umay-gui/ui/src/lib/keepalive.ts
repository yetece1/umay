// Keep-alive while an edit form is open. Typing in a form
// does not reach the agent, so its idle lock could fire mid-edit and the
// reload on lock would lose the edits. While a form is mounted and the user
// used the window in the last minute, the vault's idle timer is renewed at
// most once a minute. No input, no keep-alive: the normal idle lock applies.
import { lastInputAt } from "./activity";
import { keepAlive } from "./api";

/** How often the form checks whether to renew. */
export const CHECK_EVERY_MS = 15_000;
/** Input must be this recent for a renewal. */
export const INPUT_WITHIN_MS = 60_000;
/** Least time between two renewals. */
export const MIN_GAP_MS = 60_000;

/** Starts the checks for `vaultId`; returns the function that stops them. */
export function startKeepAlive(vaultId: string): () => void {
  let lastCall = Number.NEGATIVE_INFINITY;
  const timer = setInterval(() => {
    const now = Date.now();
    if (now - lastInputAt() < INPUT_WITHIN_MS && now - lastCall >= MIN_GAP_MS) {
      lastCall = now;
      // Errors are ignored: a locked vault reloads the page anyway.
      keepAlive(vaultId).catch(() => undefined);
    }
  }, CHECK_EVERY_MS);
  return () => clearInterval(timer);
}
