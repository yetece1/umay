// Pure helpers shared by the screens: routing from the status snapshot and
// mapping of command errors and notices to translation keys.
import type { AppStatus, BreachStatus, CmdError, ItemKind, ItemSummary, NoticeDto } from "./api";
// The extension lets Node load this module in the unit tests (scripts/).
import { needsDisclaimer } from "./disclaimer.ts";
import type { MessageKey, PluralKey } from "./i18n";

export type Route =
  | "disclaimer"
  | "welcome"
  | "noVault"
  | "kitGate"
  | "mismatch"
  | "unreachable"
  | "unlocked"
  | "unlock";

/**
 * The screen for `status`. `kitDeferred`: the user chose "continue without
 * the kit" at the gate after the kit could not be shown (this app run only;
 * the kit stays pending on disk and the gate returns at the next start).
 */
export function route(status: AppStatus, kitDeferred = false): Route {
  // The experimental-version notice comes before anything else, once per
  // device: before the first vault is created, or before the next unlock
  // for a profile from before it existed.
  if (needsDisclaimer(status.appearance.disclaimerAck)) {
    return "disclaimer";
  }
  if (!status.hasProfile) {
    return "welcome";
  }
  if (status.vaults.length === 0) {
    return "noVault";
  }
  // An unconfirmed Recovery Kit comes before anything else.
  if (status.kitPending && !kitDeferred) {
    return "kitGate";
  }
  switch (status.agent.state) {
    case "OtherBuild":
      return "mismatch";
    case "Unreachable":
      return "unreachable";
    case "Running":
      if (status.current !== null && status.agent.unlocked.includes(status.current)) {
        return "unlocked";
      }
      return "unlock";
    case "NotRunning":
      return "unlock";
  }
}

/**
 * Kit gate errors that still let the user try again (a typo in the
 * password, a moment later). Any other failure to show the kit offers
 * "continue without the kit for now", so the gate is never a dead end.
 */
export function kitGateRetryable(e: CmdError): boolean {
  return e.code === "WrongPassword" || e.code === "InvalidArgument" || e.code === "Busy";
}

/**
 * The profile's date as the saved kit file shows it: the UTC day,
 * `YYYY-MM-DD` (Rust `umay_app::time::format_date`). Empty if out of range.
 */
export function kitDate(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  if (!Number.isFinite(d.getTime())) {
    return "";
  }
  const y = d.getUTCFullYear();
  if (y < 0 || y > 9999) {
    return "";
  }
  const pad = (n: number, w: number): string => String(n).padStart(w, "0");
  return `${pad(y, 4)}-${pad(d.getUTCMonth() + 1, 2)}-${pad(d.getUTCDate(), 2)}`;
}

/**
 * After a failed create, enroll or add: whether this device is set up as it
 * was when the flow started (same route, profile and vaults). A create can
 * fail after it wrote the profile or even the vault; then the flow is
 * dropped and the app goes where the fresh status says.
 */
export function sameSetup(before: AppStatus, after: AppStatus): boolean {
  return (
    route(before) === route(after) &&
    before.hasProfile === after.hasProfile &&
    before.kitPending === after.kitPending &&
    before.vaults.length === after.vaults.length &&
    before.vaults.every((v) => after.vaults.some((w) => w.id === v.id))
  );
}

// Every code of the `CmdError` union, exactly once: `satisfies` makes tsc
// fail when a code is missing here (or one is here that the union lacks),
// so a new Rust code cannot silently reach the UI as `Internal`.
const CODE_TABLE = {
  NoProfile: true,
  NoVault: true,
  VaultNotFound: true,
  VaultFileMissing: true,
  SecretKeyMissing: true,
  WrongPassword: true,
  Refused: true,
  Locked: true,
  ItemNotFound: true,
  AgentOtherBuild: true,
  AgentUnreachable: true,
  AgentStartFailed: true,
  OutcomeUnknown: true,
  Busy: true,
  ItemChanged: true,
  NoSuchField: true,
  NoTotp: true,
  ClipboardFailed: true,
  UrlNotOpenable: true,
  OpenFailed: true,
  InvalidArgument: true,
  InvalidValue: true,
  Conflict: true,
  CustomFieldsChanged: true,
  TooLarge: true,
  NoPassword: true,
  TooWeak: true,
  RollbackSuspected: true,
  NoPathPicked: true,
  FileExists: true,
  DirectoryMissing: true,
  AlreadyEnrolled: true,
  SecretKeyMalformed: true,
  SecretKeyTypo: true,
  KeyringUnavailable: true,
  KeyringDenied: true,
  VaultsRegistered: true,
  PathRefused: true,
  KitHoldExpired: true,
  ImportFormatUnknown: true,
  ImportEncrypted: true,
  ImportMalformed: true,
  TooManyItems: true,
  SourceChanged: true,
  BackupNotOpened: true,
  HomeUnknown: true,
  CliMissing: true,
  Internal: true,
} satisfies Record<CmdError["code"], true>;

const CODES = new Set<string>(Object.keys(CODE_TABLE));

/** Form fields an `InvalidValue` error may name (Rust `CmdError::InvalidValue`). */
export const INVALID_VALUE_FIELDS = [
  "title",
  "username",
  "password",
  "notes",
  "body",
  "cardholder",
  "number",
  "cvv",
  "pin",
  "expiry",
  "totp",
  "url",
  "tag",
  "custom",
  "identity",
  "length",
  "words",
  "separator",
  "classes",
  "autolock",
  "clipboard",
  "new",
  "backupPassword",
] as const;

export type InvalidValueField = (typeof INVALID_VALUE_FIELDS)[number];

const INVALID_VALUE_SET = new Set<string>(INVALID_VALUE_FIELDS);

function isInvalidValueField(field: string): field is InvalidValueField {
  return INVALID_VALUE_SET.has(field);
}
const START_FAILURES = new Set<string>(["CliMissing", "TestBuild", "Timeout", "Other"]);

/** Any thrown value as a `CmdError`; an unexpected shape becomes `Internal`. */
export function toCmdError(e: unknown): CmdError {
  if (typeof e === "object" && e !== null && "code" in e) {
    const code = (e as { code: unknown }).code;
    if (typeof code === "string" && CODES.has(code)) {
      if (code === "AgentStartFailed") {
        const reason = (e as { reason?: unknown }).reason;
        return typeof reason === "string" && START_FAILURES.has(reason)
          ? ({ code, reason } as CmdError)
          : { code: "AgentStartFailed", reason: "Other" };
      }
      if (code === "TooWeak") {
        const score = (e as { score?: unknown }).score;
        return { code, score: typeof score === "number" ? score : 0 };
      }
      if (code === "InvalidArgument" || code === "InvalidValue") {
        const field = (e as { field?: unknown }).field;
        return { code, field: typeof field === "string" ? field : "" };
      }
      return { code } as CmdError;
    }
  }
  return { code: "Internal" };
}

export function errorMessage(e: CmdError): { key: MessageKey; params?: Record<string, string> } {
  switch (e.code) {
    case "AgentStartFailed":
      return { key: `error.AgentStartFailed.${e.reason}` };
    case "InvalidArgument":
      return { key: "error.InvalidArgument", params: { field: e.field } };
    case "InvalidValue":
      return {
        key: isInvalidValueField(e.field)
          ? `error.InvalidValue.${e.field}`
          : "error.InvalidValue.other",
      };
    default:
      return { key: `error.${e.code}` };
  }
}

export type NoticeText =
  | { key: MessageKey; params?: Record<string, string | number> }
  | { pluralKey: "notice.MergedConcurrentWrite"; count: number };

export function noticeText(n: NoticeDto): NoticeText {
  switch (n.code) {
    case "MergedConflictCopy":
      return {
        key: "notice.MergedConflictCopy",
        params: { name: n.name, changed: n.changed, conflicts: n.conflicts },
      };
    case "LeftConflictCopy":
      return { key: "notice.LeftConflictCopy", params: { name: n.name, reason: n.reason } };
    case "MergedConcurrentWrite":
      return { pluralKey: "notice.MergedConcurrentWrite", count: n.items };
    case "MarkNotRecorded":
      return { key: "notice.MarkNotRecorded", params: { reason: n.reason } };
    case "MoveFailed":
      return { key: "notice.MoveFailed", params: { from: n.from, to: n.to, reason: n.reason } };
    case "Divergence":
      return { key: "notice.Divergence" };
    case "InvalidMarkReplaced":
      return { key: "notice.InvalidMarkReplaced" };
  }
}

/** A translated message, as shown by the screens. */
export type Message = ReturnType<typeof errorMessage>;

/** The list views of the sidebar. */
export type ListView = "all" | ItemKind | "trash";

export const LIST_VIEWS: readonly ListView[] = [
  "all",
  "login",
  "note",
  "card",
  "identity",
  "totp",
  "trash",
];

/** The kind filter of a view (`undefined`: every kind). */
export function viewKind(view: ListView): ItemKind | undefined {
  return view === "all" || view === "trash" ? undefined : view;
}

// The agent's list summaries name an item without a title "(untitled)" (the
// CLI's text); the item view sends "". Both are shown as the localized
// "Untitled".
const AGENT_UNTITLED = "(untitled)";

/** The title to show, or `null` for "Untitled". */
export function shownTitle(title: string): string | null {
  return title === "" || title === AGENT_UNTITLED ? null : title;
}

/** Case-insensitive filter of loaded rows by title and subtitle (Trash view). */
export function filterRows(rows: ItemSummary[], query: string): ItemSummary[] {
  const q = query.trim().toLocaleLowerCase();
  if (q === "") {
    return rows;
  }
  return rows.filter(
    (r) => r.title.toLocaleLowerCase().includes(q) || r.subtitle.toLocaleLowerCase().includes(q),
  );
}

/** The Rust side refuses longer search queries. */
export const MAX_QUERY_BYTES = 256;

export function queryTooLong(query: string): boolean {
  return new TextEncoder().encode(query).length > MAX_QUERY_BYTES;
}

/** Card expiry as `MM/YYYY`; a missing part is shown as `--`. */
export function formatExpiry(month: number | null, year: number | null): string {
  const m = month === null ? "--" : String(month).padStart(2, "0");
  const y = year === null ? "--" : String(year);
  return `${m}/${y}`;
}

/** A unix time (seconds) as a local date and time, or `null` if out of range. */
export function formatTime(unixSecs: number, lang: string): string | null {
  const d = new Date(unixSecs * 1000);
  if (!Number.isFinite(d.getTime())) {
    return null;
  }
  return new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" }).format(d);
}

/** What the unlocked vault's main area shows. */
export type Screen = "items" | "generator" | "audit" | "transfer" | "settings";

/**
 * The line for a breach check result. `unknown` never reads as safe: the
 * check failed, nothing is known about the password.
 */
export function breachText(
  b: BreachStatus,
): { key: MessageKey } | { pluralKey: PluralKey; count: number } {
  switch (b.status) {
    case "breached":
      return { pluralKey: "breach.found", count: b.count };
    case "notFound":
      return { key: "breach.notFound" };
    case "unknown":
      return { key: "breach.unknown" };
  }
}

/** The master password limit of the Rust side, in bytes. */
export const MAX_PASSWORD_BYTES = 1024;

export function passwordTooLong(password: string): boolean {
  return new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES;
}
