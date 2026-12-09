// One place that learns the vault is locked. Any command that fails with
// `Locked` (the agent locked it behind the app's back: screen lock, idle
// timeout, `umay lock`) notifies the subscriber, which re-reads the status
// and routes to the unlock screen.

/** Whether `e` is the command error `Locked`. */
export function isLockedError(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as { code?: unknown }).code === "Locked";
}

const listeners = new Set<() => void>();

/** Subscribes to "the vault was found locked"; returns the unsubscribe. */
export function onLocked(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Tells every subscriber that the vault was found locked. */
export function notifyLocked(): void {
  for (const l of [...listeners]) {
    l();
  }
}

/** Passes the rejection of a command through, notifying first if it is `Locked`. */
export function watchLocked<T>(call: Promise<T>): Promise<T> {
  return call.catch((e: unknown) => {
    if (isLockedError(e)) {
      notifyLocked();
    }
    throw e;
  });
}
