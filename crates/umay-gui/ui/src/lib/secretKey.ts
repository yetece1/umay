// Display grouping of a Secret Key typed or pasted into the enroll form:
// `U1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC`. Display only: nothing is validated
// here (Rust parses the key, with its check characters and Crockford
// aliases), and no character other than spacing and hyphens is dropped.

/** Body group sizes after the `U1` prefix; the check characters (and anything extra) follow. */
const GROUPS = [6, 5, 5, 5, 5] as const;

/** Upper case, without spacing and hyphens (which the parser ignores). */
function compact(input: string): string {
  return input.replace(/[\s-]/g, "").toUpperCase();
}

/**
 * `input` regrouped as the Recovery Kit shows the key. A hyphen is placed
 * only before a following character, so typing and deleting never fight a
 * trailing hyphen. `U` is not in the key's alphabet: a leading `U` starts
 * the two-character prefix; without it the body is grouped alone.
 */
export function groupSecretKey(input: string): string {
  let rest = compact(input);
  const parts: string[] = [];
  if (rest.startsWith("U")) {
    parts.push(rest.slice(0, 2));
    rest = rest.slice(2);
  }
  for (const size of GROUPS) {
    if (rest === "") {
      break;
    }
    parts.push(rest.slice(0, size));
    rest = rest.slice(size);
  }
  if (rest !== "") {
    parts.push(rest);
  }
  return parts.join("-");
}

/**
 * Where the caret goes in `grouped` (from `groupSecretKey(raw)`) so it stays
 * after the same typed character it followed at `caret` in `raw`.
 */
export function caretAfterGrouping(raw: string, caret: number, grouped: string): number {
  let wanted = compact(raw.slice(0, caret)).length;
  if (wanted === 0) {
    return 0;
  }
  for (let i = 0; i < grouped.length; i++) {
    if (grouped[i] !== "-") {
      wanted--;
      if (wanted === 0) {
        return i + 1;
      }
    }
  }
  return grouped.length;
}
