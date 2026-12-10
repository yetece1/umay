// The pairing code as the dialog reads it: six ASCII digits.

const CODE_LEN = 6;

/** What was typed, reduced to its ASCII digits, at most six. */
export function normalizeCode(input: string): string {
  return input.replace(/[^0-9]/g, "").slice(0, CODE_LEN);
}

/** The code has exactly six digits. */
export function codeComplete(code: string): boolean {
  return /^[0-9]{6}$/.test(code);
}

/** The waiting request as the dialog knows it. */
export interface PairingRef {
  token: string;
  /** The browser's own claim: shown as text only. */
  label: string;
}

/** What the dialog shows: a request, the "expired or replaced" message, a result. */
export interface DialogState {
  pending: PairingRef | null;
  /** "This request expired or was replaced" is waiting to be read. */
  gone: boolean;
  /** An answer that ended the request, shown until dismissed. */
  result: "CodesDiffer" | "TooMany" | null;
}

export type DialogEvent =
  | { kind: "poll"; next: PairingRef | null }
  | { kind: "answer" }
  | { kind: "outcome"; outcome: "Connected" | "CodesDiffer" | "TooMany" | "Gone"; next: PairingRef | null }
  | { kind: "dismiss" };

export const CLOSED: DialogState = { pending: null, gone: false, result: null };

/** The dialog is on screen: a request or a message is there to read. */
export function dialogOpen(s: DialogState): boolean {
  return s.pending !== null || s.gone;
}

function polled(s: DialogState, next: PairingRef | null): DialogState {
  if (next === null) {
    // `gone` stays: its message is read before the dialog goes.
    return { pending: null, gone: s.gone, result: null };
  }
  if (s.pending !== null && s.pending.token === next.token) {
    return s;
  }
  // A request that follows the message keeps showing it.
  return { pending: next, gone: s.gone && s.pending === null, result: null };
}

/** The dialog's one transition function. A new answer supersedes any old message. */
export function nextDialogState(s: DialogState, e: DialogEvent): DialogState {
  switch (e.kind) {
    case "poll":
      return polled(s, e.next);
    case "answer":
      return { ...s, gone: false };
    case "dismiss":
      return CLOSED;
    case "outcome":
      switch (e.outcome) {
        case "Connected":
          return CLOSED;
        case "Gone":
          return polled({ pending: null, gone: true, result: null }, e.next);
        default:
          return { pending: s.pending, gone: false, result: e.outcome };
      }
  }
}
