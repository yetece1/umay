// Durations as the settings screen shows and reads them: `90s`, `10m`, `2h`,
// or plain seconds. The bounds are checked by the caller (and again in Rust).

const UNITS = { s: 1, m: 60, h: 3600 } as const;

// At most 9 digits: every product with an hour stays an exact integer.
const PATTERN = /^(\d{1,9})([smh]?)$/;

/** Seconds for `"90s"`, `"10m"`, `"2h"` or `"600"`; `null` for anything else or zero. */
export function parseDuration(s: string): number | null {
  const m = PATTERN.exec(s.trim());
  if (m === null) {
    return null;
  }
  const count = Number(m[1]);
  const unit = (m[2] === "" ? "s" : m[2]) as keyof typeof UNITS;
  const secs = count * UNITS[unit];
  return secs > 0 ? secs : null;
}

/** `secs` in the largest unit that divides it: `600` → `"10m"`, `90` → `"90s"`, `7200` → `"2h"`. */
export function formatDuration(secs: number): string {
  if (!Number.isSafeInteger(secs) || secs <= 0) {
    return `${secs}s`;
  }
  if (secs % UNITS.h === 0) {
    return `${secs / UNITS.h}h`;
  }
  if (secs % UNITS.m === 0) {
    return `${secs / UNITS.m}m`;
  }
  return `${secs}s`;
}
