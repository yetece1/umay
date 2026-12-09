// The only module that talks to Tauri. One typed wrapper per command; the
// shapes mirror the serde (camelCase) DTOs of the Rust side.
import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { watchLocked } from "./lockSignal.ts";

/** Every command goes through here: a `Locked` failure reaches `onLocked`. */
function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return watchLocked(tauriInvoke<T>(cmd, args));
}

export type Lang = "en" | "tr";

export type Theme = "system" | "light" | "dark";
export type Accent = "gold" | "rose" | "lavender" | "sea" | "sage";
export type Decoration = "lively" | "calm";
export type LanguagePref = "system" | "tr" | "en";
export type VaultColor = "gold" | "rose" | "lavender" | "sea" | "sage" | "clay";
export type VaultIcon = "wing" | "home" | "work" | "star" | "heart" | "shield" | "key" | "leaf";

/** This device's look and the disclaimer acknowledgement (local state only). */
export interface Appearance {
  theme: Theme;
  accent: Accent;
  decoration: Decoration;
  language: LanguagePref;
  /** Version of the disclaimer acknowledged; 0 means none yet. */
  disclaimerAck: number;
}

export interface VaultDto {
  id: string;
  name: string;
  isDefault: boolean;
  /** Absolute path of the vault file, for display. */
  path: string;
  color: VaultColor;
  icon: VaultIcon;
}

export type AgentState =
  | { state: "NotRunning" }
  | { state: "OtherBuild" }
  | { state: "Unreachable" }
  | { state: "Running"; unlocked: string[] };

export interface AppStatus {
  hasProfile: boolean;
  /** The profile's Recovery Kit was never confirmed: the kit gate comes first. */
  kitPending: boolean;
  vaults: VaultDto[];
  agent: AgentState;
  current: string | null;
  appearance: Appearance;
}

export type NoticeDto =
  | { code: "Divergence" }
  | { code: "InvalidMarkReplaced" }
  | { code: "MergedConflictCopy"; name: string; changed: number; conflicts: number }
  | { code: "LeftConflictCopy"; name: string; reason: string }
  | { code: "MergedConcurrentWrite"; items: number }
  | { code: "MarkNotRecorded"; reason: string }
  | { code: "MoveFailed"; from: string; to: string; reason: string };

export type UnlockOutcome =
  | { outcome: "Unlocked"; notices: NoticeDto[] }
  | {
      outcome: "RollbackSuspected";
      seen: number;
      found: number;
      writtenBy: string;
      writtenAt: number;
    };

export type AgentStartFailure = "CliMissing" | "TestBuild" | "Timeout" | "Other";

export type CmdError =
  | { code: "NoProfile" }
  | { code: "NoVault" }
  | { code: "VaultNotFound" }
  | { code: "VaultFileMissing" }
  | { code: "SecretKeyMissing" }
  | { code: "WrongPassword" }
  | { code: "Refused" }
  | { code: "Locked" }
  | { code: "ItemNotFound" }
  | { code: "AgentOtherBuild" }
  | { code: "AgentUnreachable" }
  | { code: "AgentStartFailed"; reason: AgentStartFailure }
  | { code: "OutcomeUnknown" }
  | { code: "Busy" }
  | { code: "ItemChanged" }
  | { code: "NoSuchField" }
  | { code: "NoTotp" }
  | { code: "ClipboardFailed" }
  | { code: "UrlNotOpenable" }
  | { code: "OpenFailed" }
  | { code: "InvalidArgument"; field: string }
  | { code: "InvalidValue"; field: string }
  | { code: "Conflict" }
  | { code: "CustomFieldsChanged" }
  | { code: "TooLarge" }
  | { code: "NoPassword" }
  | { code: "TooWeak"; score: number }
  | { code: "RollbackSuspected" }
  | { code: "NoPathPicked" }
  | { code: "FileExists" }
  | { code: "DirectoryMissing" }
  | { code: "AlreadyEnrolled" }
  | { code: "SecretKeyMalformed" }
  | { code: "SecretKeyTypo" }
  | { code: "KeyringUnavailable" }
  | { code: "KeyringDenied" }
  | { code: "VaultsRegistered" }
  | { code: "PathRefused" }
  | { code: "KitHoldExpired" }
  | { code: "ImportFormatUnknown" }
  | { code: "ImportEncrypted" }
  | { code: "ImportMalformed" }
  | { code: "TooManyItems" }
  | { code: "SourceChanged" }
  | { code: "BackupNotOpened" }
  | { code: "HomeUnknown" }
  | { code: "CliMissing" }
  | { code: "Internal" };

export interface UnlockRequest {
  vaultId: string;
  password: string;
  acceptRollback: boolean;
}

export function appStatus(): Promise<AppStatus> {
  return invoke<AppStatus>("app_status");
}

export function unlock(req: UnlockRequest): Promise<UnlockOutcome> {
  return invoke<UnlockOutcome>("unlock", { req });
}

export function lock(): Promise<void> {
  return invoke<void>("lock");
}

export function stopOtherAgent(): Promise<void> {
  return invoke<void>("stop_other_agent");
}

export function setUiLanguage(lang: Lang): Promise<void> {
  return invoke<void>("set_ui_language", { lang });
}

export type ItemKind = "login" | "note" | "card" | "identity" | "totp";

export interface ItemSummary {
  id: string;
  kind: ItemKind;
  title: string;
  subtitle: string;
  favourite: boolean;
}

export interface UrlInfo {
  text: string;
  host: string | null;
  openable: boolean;
  punycode: boolean;
}

export interface TotpInfo {
  issuer?: string;
  account?: string;
  algorithm: "SHA1" | "SHA256" | "SHA512";
  digits: number;
  period: number;
}

export interface ExpiryView {
  month: number | null;
  year: number | null;
}

export interface IdentityFieldView {
  name: string;
  value: string;
}

// Optional keys are left out of the JSON when unset (never sent as null).
export type BodyView =
  | {
      kind: "login";
      username?: string;
      hasPassword: boolean;
      urls: UrlInfo[];
      totp: TotpInfo | null;
      notes?: string;
      historyCount: number;
    }
  | { kind: "note"; body: string }
  | {
      kind: "card";
      cardholder?: string;
      /** A non-empty number is stored. */
      hasNumber: boolean;
      /** Last four digits; absent for a number of four digits or fewer. */
      numberLast4?: string;
      expiry?: ExpiryView;
      hasCvv: boolean;
      hasPin: boolean;
      notes?: string;
    }
  | { kind: "identity"; fields: IdentityFieldView[]; notes?: string }
  | { kind: "totp"; totp: TotpInfo; notes?: string };

export type CustomFieldType = "text" | "hidden" | "url";

export interface CustomView {
  index: number;
  name: string;
  fieldType: CustomFieldType;
  // Absent for hidden fields: reveal it with `revealField`.
  value?: string;
}

export interface ItemView {
  id: string;
  revision: number;
  /** Id of this revision (not secret); names it in `updateItem`'s `rebasedFrom`. */
  revId: string;
  kind: ItemKind;
  trashed: boolean;
  title: string;
  favourite: boolean;
  tags: string[];
  createdAt: number;
  modifiedAt: number;
  conflictOf: string | null;
  body: BodyView;
  custom: CustomView[];
}

export type FieldRef =
  | {
      field:
        | "username"
        | "password"
        | "notes"
        | "noteBody"
        | "cardholder"
        | "cardNumber"
        | "cvv"
        | "pin"
        | "totp";
    }
  | { field: "url"; index: number }
  | { field: "custom"; index: number }
  | { field: "identity"; name: string };

export interface Revealed {
  value: string;
}

export interface Copied {
  clearAfterSecs: number;
}

export type ClockWarning = { code: "Unsynchronized" } | { code: "Behind"; minutes: number };

export interface TotpCode {
  code: string;
  secondsLeft: number;
  period: number;
  clock: ClockWarning[];
}

// Returns false when the agent does not have the vault unlocked.
export function selectVault(vaultId: string): Promise<boolean> {
  return invoke<boolean>("select_vault", { req: { vaultId } });
}

export function listItems(vaultId: string, trash: boolean, kind?: ItemKind): Promise<ItemSummary[]> {
  return invoke<ItemSummary[]>("list_items", { req: { vaultId, trash, kind: kind ?? null } });
}

export function searchItems(vaultId: string, query: string): Promise<ItemSummary[]> {
  return invoke<ItemSummary[]>("search_items", { req: { vaultId, query } });
}

export function itemView(vaultId: string, itemId: string): Promise<ItemView> {
  return invoke<ItemView>("item_view", { req: { vaultId, itemId } });
}

export function revealField(
  vaultId: string,
  itemId: string,
  revision: number,
  field: FieldRef,
): Promise<Revealed> {
  return invoke<Revealed>("reveal_field", { req: { vaultId, itemId, revision, field } });
}

export function copyField(
  vaultId: string,
  itemId: string,
  revision: number,
  field: FieldRef,
): Promise<Copied> {
  return invoke<Copied>("copy_field", { req: { vaultId, itemId, revision, field } });
}

export function totpCode(vaultId: string, itemId: string): Promise<TotpCode> {
  return invoke<TotpCode>("totp_code", { req: { vaultId, itemId } });
}

export function openItemUrl(
  vaultId: string,
  itemId: string,
  revision: number,
  index: number,
): Promise<void> {
  return invoke<void>("open_item_url", { req: { vaultId, itemId, revision, index } });
}

// ---------------------------------------------------------------------------
// Editing. The web view never holds an item's stored secrets, so an edit
// is a patch: per field keep, set or clear; full lists for URLs, tags and
// custom fields. Optional keys are left out (never sent as null) to mean
// "keep".

/** The change to one text field. */
export type FieldChange = { op: "keep" } | { op: "set"; value: string } | { op: "clear" };

/** The change to a card's expiry (month 1–12, year 2000–9999). */
export type ExpiryChange =
  | { op: "keep" }
  | { op: "set"; month: number; year: number }
  | { op: "clear" };

/** The kind-specific part of a patch; a missing field is kept. */
export type BodyPatch =
  | {
      kind: "login";
      username?: FieldChange;
      password?: FieldChange;
      notes?: FieldChange;
      /** The full URL list; absent to leave it. */
      urls?: string[];
      /** Base32 secret or `otpauth://` URI. */
      totp?: FieldChange;
    }
  | { kind: "note"; body?: FieldChange }
  | {
      kind: "card";
      cardholder?: FieldChange;
      number?: FieldChange;
      cvv?: FieldChange;
      pin?: FieldChange;
      notes?: FieldChange;
      expiry?: ExpiryChange;
    }
  | {
      kind: "identity";
      /** Changes by identity field name (`given`, `email`, ...; not `notes`). */
      fields?: Record<string, FieldChange>;
      notes?: FieldChange;
    }
  | { kind: "totp"; totp?: FieldChange; notes?: FieldChange };

/** Where a custom field of the patch comes from: a stored one by position, or new. */
export type CustomSource = { from: "stored"; index: number } | { from: "new" };

export interface CustomPatch {
  source: CustomSource;
  name: string;
  fieldType: CustomFieldType;
  /** `keep` (stored fields only) or `set`; never `clear`. */
  value: FieldChange;
}

export interface ItemPatch {
  /** New title; absent to leave it. */
  title?: string;
  favourite?: boolean;
  /** The full tag list; absent to leave it. */
  tags?: string[];
  body: BodyPatch;
  /** The full custom field list; absent to leave it. */
  custom?: CustomPatch[];
}

/** The write's notices (as unlock's) go to the notices banner. */
export interface Created {
  itemId: string;
  notices: NoticeDto[];
}

export interface Saved {
  notices: NoticeDto[];
}

export type StateOp = "trash" | "restore" | "delete";

export type GenerateOptions =
  | {
      mode: "password";
      length: number;
      lower: boolean;
      upper: boolean;
      digits: boolean;
      symbols: boolean;
      avoidAmbiguous: boolean;
    }
  | { mode: "passphrase"; words: number; separator: string; capitalize: boolean; number: boolean };

export interface Generated {
  value: string;
  entropyBits: number;
}

export interface Strength {
  /** 0 (weakest) to 4. */
  score: number;
  guessesLog10: number;
  /** Code of the main weakness (a `zxcvbn` `Warning` variant name). */
  warning: string | null;
  /** Codes of the suggestions (`zxcvbn` `Suggestion` variant names). */
  suggestions: string[];
  /** Only the first characters were rated. */
  truncated: boolean;
}

export function createItem(vaultId: string, kind: ItemKind, patch: ItemPatch): Promise<Created> {
  return invoke<Created>("create_item", { req: { vaultId, kind, patch } });
}

/**
 * Applies `patch` to the item at `baseRevision`. After a `Conflict`, the form
 * re-sends against the new revision with `rebasedFrom` set to the `revId` of
 * the revision its custom field list was built from.
 */
export function updateItem(
  vaultId: string,
  itemId: string,
  baseRevision: number,
  patch: ItemPatch,
  rebasedFrom?: string,
): Promise<Saved> {
  const req =
    rebasedFrom === undefined
      ? { vaultId, itemId, baseRevision, patch }
      : { vaultId, itemId, baseRevision, rebasedFrom, patch };
  return invoke<Saved>("update_item", { req });
}

export function changeItemState(
  vaultId: string,
  itemId: string,
  revision: number,
  op: StateOp,
): Promise<Saved> {
  return invoke<Saved>("change_item_state", { req: { vaultId, itemId, revision, op } });
}

export function generatePassword(options: GenerateOptions): Promise<Generated> {
  return invoke<Generated>("generate_password", { req: options });
}

export function passwordStrength(password: string, hints: string[]): Promise<Strength> {
  return invoke<Strength>("password_strength", { req: { password, hints } });
}

/** Copies a value `generatePassword` returned in this session (others are refused). */
export function copyGenerated(value: string, vaultId: string | null): Promise<Copied> {
  const req = vaultId === null ? { value } : { value, vaultId };
  return invoke<Copied>("copy_generated", { req });
}

/** Renews the vault's idle lock while the user edits. */
export function keepAlive(vaultId: string): Promise<void> {
  return invoke<void>("keep_alive", { req: { vaultId } });
}

// ---------------------------------------------------------------------------
// Tools and settings. No command returns a stored password or a hash.

/** One login with a password, as the audit rates it. */
export interface AuditRow {
  itemId: string;
  title: string;
  /** Strength score (0–4) when below the audit threshold, else null. */
  weakScore: number | null;
  /** Active logins sharing this password (1 = not reused). */
  reusedIn: number;
}

/** A breach check's result. `unknown`: the check failed, never "safe". */
export type BreachStatus =
  | { status: "breached"; count: number }
  | { status: "notFound" }
  | { status: "unknown" };

export interface BreachRow {
  itemId: string;
  breach: BreachStatus;
}

/** `breachAll`'s result: one row per audited password, and the open's notices. */
export interface BreachChecked {
  rows: BreachRow[];
  notices: NoticeDto[];
}

/** What the settings screen shows. */
export interface Settings {
  /** The vault's stored auto-lock, seconds; null = the default. */
  autolockSetting: number | null;
  /** The vault's stored clipboard clear delay, seconds; null = the default. */
  clipboardSetting: number | null;
  /** The agent's idle lock in effect, seconds. */
  effectiveIdleSecs: number;
  /** `effectiveIdleSecs` comes from `umay unlock --idle`. */
  idleOverride: boolean;
  captureExclusion: boolean;
  /** The platform can exclude windows from capture (Windows, macOS). */
  captureSupported: boolean;
  keepInTray: boolean;
  /** Hex id of the device's default vault. */
  defaultVault: string | null;
}

/** The change to one vault setting. */
export type SettingPatch = { op: "keep" } | { op: "default" } | { op: "set"; value: number };

/** A device setting change; an absent key keeps the value. */
export interface DeviceSettingsChange {
  captureExclusion?: boolean;
  keepInTray?: boolean;
  defaultVault?: string;
  theme?: Theme;
  accent?: Accent;
  decoration?: Decoration;
  language?: LanguagePref;
  /** 1 to 1000. */
  disclaimerAck?: number;
}

export interface DeviceSettings {
  captureExclusion: boolean;
  keepInTray: boolean;
  defaultVault: string | null;
  appearance: Appearance;
}

export function audit(vaultId: string): Promise<AuditRow[]> {
  return invoke<AuditRow[]>("audit", { req: { vaultId } });
}

/** Sends the first 5 characters of the password's SHA-1 hash; only after the consent step. */
export function breachItem(vaultId: string, itemId: string): Promise<BreachStatus> {
  return invoke<BreachStatus>("breach_item", { req: { vaultId, itemId } });
}

/** Opens the vault directly with `password`; only after the consent step. */
export function breachAll(vaultId: string, password: string): Promise<BreachChecked> {
  return invoke<BreachChecked>("breach_all", { req: { vaultId, password } });
}

/** The repeat of the new password is compared in the UI and never sent. */
export function changePassword(vaultId: string, current: string, next: string): Promise<Saved> {
  return invoke<Saved>("change_password", { req: { vaultId, current, new: next } });
}

/** Does not renew the idle lock. */
export function getSettings(vaultId: string): Promise<Settings> {
  return invoke<Settings>("get_settings", { req: { vaultId } });
}

export function setVaultSettings(
  vaultId: string,
  password: string,
  autolock: SettingPatch,
  clipboard: SettingPatch,
): Promise<Saved> {
  return invoke<Saved>("set_vault_settings", { req: { vaultId, password, autolock, clipboard } });
}

export function setDeviceSettings(change: DeviceSettingsChange): Promise<DeviceSettings> {
  return invoke<DeviceSettings>("set_device_settings", { req: change });
}

/** Colour and icon of a registered vault; needs no unlocked vault. */
export function setVaultLook(vault: string, color: VaultColor, icon: VaultIcon): Promise<VaultDto> {
  return invoke<VaultDto>("set_vault_look", { req: { vault, color, icon } });
}

// ---------------------------------------------------------------------------
// Onboarding and vault management. The web view never sends a path: the
// pick commands open a native dialog in Rust, which keeps the chosen path and
// returns only its text for display. Passwords and the typed Secret Key go
// straight into the request; the Secret Key comes back only in `KitDto`.

/** A chosen file, as text for display (the path itself stays in Rust). */
export interface Picked {
  display: string;
}

export interface SecretStoreStatus {
  /** The system keyring is reachable; otherwise the owner-only file needs consent. */
  platform: boolean;
  /** The owner-only file was chosen explicitly (`UMAY_SECRET_STORE=file`): no consent to ask. */
  fileStore: boolean;
}

/** The Recovery Kit. Held only by the kit screen, dropped when it closes. */
export interface KitDto {
  /** Names the kit Rust holds for saving (32 hex characters). */
  handle: string;
  /** When the profile was set up on this device (unix seconds). */
  createdAt: number;
  /** The Secret Key in its display form. */
  secretKey: string;
  /** The Secret Key's QR code as a `data:image/svg+xml,` URL. */
  qrSvgDataUrl: string;
}

export interface CreatedVault {
  vaultId: string;
  /** Present while the profile's Recovery Kit is not confirmed. */
  kit: KitDto | null;
  notices: NoticeDto[];
}

export interface OpenedVault {
  vaultId: string;
  /** The vault was registered already: its location was updated. */
  updated: boolean;
  notices: NoticeDto[];
}

export interface ShownKit {
  kit: KitDto;
  /** The vault is now unlocked in the agent (only asked for at the kit gate). */
  unlocked: boolean;
}

/** Save dialog for a new vault file; `name` proposes the file name. `null`: cancelled. */
export function pickNewVaultPath(title: string, name?: string): Promise<Picked | null> {
  const req = name === undefined ? { title } : { title, name };
  return invoke<Picked | null>("pick_new_vault_path", { req });
}

/** Open dialog for an existing vault file. `null`: cancelled. */
export function pickExistingVaultPath(title: string): Promise<Picked | null> {
  return invoke<Picked | null>("pick_existing_vault_path", { req: { title } });
}

/** Whether the system keyring is reachable. Writes nothing. */
export function secretStoreStatus(): Promise<SecretStoreStatus> {
  return invoke<SecretStoreStatus>("secret_store_status");
}

/** Creates a vault in the picked file (and the profile first if there is none), then unlocks it. */
export function createVault(name: string, password: string, allowFileStore: boolean): Promise<CreatedVault> {
  return invoke<CreatedVault>("create_vault", { req: { name, password, allowFileStore } });
}

/** Adds this device to the picked vault with the Secret Key from the Recovery Kit, then unlocks it. */
export function enrollDevice(secretKey: string, password: string, allowFileStore: boolean): Promise<OpenedVault> {
  return invoke<OpenedVault>("enroll_device", { req: { secretKey, password, allowFileStore } });
}

/** Registers the picked vault of this profile, then unlocks it. */
export function addVault(password: string): Promise<OpenedVault> {
  return invoke<OpenedVault>("add_vault", { req: { password } });
}

/** Forgets the vault on this device (locked first); the file is not touched. */
export function forgetVault(vaultId: string): Promise<void> {
  return invoke<void>("forget_vault", { req: { vaultId } });
}

/** Removes this device's profile and its Secret Key; refused while a vault is registered. */
export function removeProfile(): Promise<void> {
  return invoke<void>("remove_profile");
}

/** The Recovery Kit after the vault's master password; `unlock` also unlocks it in the agent. */
export function showRecoveryKit(vaultId: string, password: string, unlock: boolean): Promise<ShownKit> {
  return invoke<ShownKit>("show_recovery_kit", { req: { vaultId, password, unlock } });
}

/**
 * Saves the held kit as a text file through a Rust save dialog. `template`
 * is the kit text in the UI language with `{date}`, `{secretKey}` and `{qr}` left
 * in: Rust fills them in. `saved: false`: the dialog was cancelled.
 */
export function saveRecoveryKitText(handle: string, title: string, template: string): Promise<{ saved: boolean }> {
  return invoke<{ saved: boolean }>("save_recovery_kit_text", { req: { handle, title, template } });
}

/** The user saved the Recovery Kit: it is no longer pending. */
export function confirmRecoveryKit(): Promise<void> {
  return invoke<void>("confirm_recovery_kit");
}

// ---------------------------------------------------------------------------
// Import and export. As in onboarding, the web view never names a file: the pick
// commands open a native dialog in Rust and return display text only. No
// imported or exported secret comes back: previews and results carry counts,
// the format and the parser's typed warnings.

/** An import format on the wire; `auto` detects it from the content. */
export type SourceFormatName =
  | "auto"
  | "umay_backup"
  | "bitwarden_json"
  | "bitwarden_csv"
  | "chrome_csv"
  | "firefox_csv"
  | "keepass_xml"
  | "keepassxc_csv";

/** A resolved import format (never `auto`). */
export type ResolvedFormat = Exclude<SourceFormatName, "auto">;

/** What an export writes. */
export type ExportKind = "backup" | "bitwarden_json" | "bitwarden_csv";

/** The plaintext export kinds. */
export type PlainKind = Exclude<ExportKind, "backup">;

export interface KindCounts {
  login: number;
  note: number;
  card: number;
  identity: number;
  totp: number;
}

/** A parser or exporter warning; translated in the UI by `code`. */
export interface ImportWarning {
  code: string;
  /** 1-based CSV row. */
  row: number | null;
  /** 1-based item position. */
  item: number | null;
  title: string | null;
  count: number | null;
  field: string | null;
  /** English-only detail that carries no input data. */
  detail: string | null;
}

export interface Preview {
  /** The picked file, as text for display. */
  display: string;
  format: ResolvedFormat;
  /** An Umay encrypted backup: no counts until it is opened by the import. */
  backup: boolean;
  /** Items per kind; null for a backup. */
  counts: KindCounts | null;
  /** The first 30 parser warnings. */
  warnings: ImportWarning[];
  /** Warnings beyond those shown. */
  moreWarnings: number;
}

export interface Imported {
  added: number;
  /** Items already in the vault, skipped. */
  duplicates: number;
  /** Parser warnings in all. */
  warnings: number;
  /** The source is not encrypted: remind the user to delete it. */
  plaintextSource: boolean;
  display: string;
  notices: NoticeDto[];
}

export interface ImportRequest {
  vaultId: string;
  /** The previewed (resolved) format. */
  format: ResolvedFormat;
  /** Added to every imported item; absent for none. */
  tag?: string;
  password: string;
  /** Only (and always) for an Umay backup. */
  backupPassword?: string;
}

export interface Exported {
  display: string;
  /** Active items in the backup. */
  items: number;
  notices: NoticeDto[];
}

export interface PlainExported {
  display: string;
  warnings: ImportWarning[];
  moreWarnings: number;
  /** CSV cells a spreadsheet may run as formulas. */
  formulaLikeCells: number;
  notices: NoticeDto[];
}

/** Open dialog for a file to import (any file). `null`: cancelled. */
export function pickImportFile(title: string): Promise<Picked | null> {
  return invoke<Picked | null>("pick_import_file", { req: { title } });
}

/** Reads and parses the picked file without a password. */
export function previewImport(format: SourceFormatName): Promise<Preview> {
  return invoke<Preview>("preview_import", { req: { format } });
}

/** Imports the previewed file in one atomic write (all or nothing). */
export function importItems(req: ImportRequest): Promise<Imported> {
  return invoke<Imported>("import_items", { req });
}

/**
 * Save dialog for an export; `name` (the vault's, 1–64 characters) proposes
 * the file name. A refused target (existing file; for plaintext a vault or
 * sync folder) is an error. `null`: cancelled.
 */
export function pickExportFile(title: string, name: string, kind: ExportKind): Promise<Picked | null> {
  return invoke<Picked | null>("pick_export_file", { req: { title, name, kind } });
}

/** Writes an encrypted backup; it opens with `backupPassword` alone. */
export function exportBackup(vaultId: string, password: string, backupPassword: string): Promise<Exported> {
  return invoke<Exported>("export_backup", { req: { vaultId, password, backupPassword } });
}

/** Writes a plaintext export; only after the confirmation screen. */
export function exportPlaintext(vaultId: string, kind: PlainKind, password: string): Promise<PlainExported> {
  return invoke<PlainExported>("export_plaintext", { req: { vaultId, kind, password, confirmed: true } });
}

// Browser extension pairing and browser support (Settings, pairing dialog).

/** A browser asking to pair. `label` is the browser's own claim: show it as text only. */
export interface PendingPairing {
  /** Opaque handle of this request; a new request gets a new token. */
  token: string;
  label: string;
}

export type PairOutcome = "Connected" | "CodesDiffer" | "TooMany" | "Gone";

export interface PairedBrowser {
  id: string;
  /** The name it gave itself when it paired: show it as text only. */
  label: string;
  /** Unix seconds. */
  pairedAt: number;
}

export type BrowserSupportState = "Installed" | "NotInstalled" | "NotFound" | "Removed" | "Failed";

export interface BrowserSupportRow {
  browser: string;
  state: BrowserSupportState;
  /** The system's error text for `Failed`. */
  error: string | null;
}

export interface BrowserSupport {
  rows: BrowserSupportRow[];
  /** Flatpak and Snap browser directories found (not supported yet). */
  sandboxed: string[];
}

/** The pairing request waiting for a code; `null` when none (or no agent runs). */
export function pendingPairing(): Promise<PendingPairing | null> {
  return invoke<PendingPairing | null>("pending_pairing");
}

/** Checks the typed code against the request `token` names. */
export function confirmPairing(token: string, code: string): Promise<PairOutcome> {
  return invoke<PairOutcome>("confirm_pairing", { token, code });
}

export function rejectPairing(token: string): Promise<void> {
  return invoke<void>("reject_pairing", { token });
}

export function pairedBrowsers(): Promise<PairedBrowser[]> {
  return invoke<PairedBrowser[]>("paired_browsers");
}

export function removePairedBrowser(id: string): Promise<void> {
  return invoke<void>("remove_paired_browser", { id });
}

export function browserSupport(): Promise<BrowserSupport> {
  return invoke<BrowserSupport>("browser_support");
}

export function installBrowserSupport(): Promise<BrowserSupport> {
  return invoke<BrowserSupport>("install_browser_support");
}

export function uninstallBrowserSupport(): Promise<BrowserSupport> {
  return invoke<BrowserSupport>("uninstall_browser_support");
}
