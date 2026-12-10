// The edit form's model and the patch it turns into.
//
// The form never holds an item's stored secrets: a secret field starts as
// "unchanged" and only becomes a value when the user reveals it (one field)
// or types a new one. `toPatch` sends only what the user changed; every
// other field is left out, which the Rust side reads as "keep". Secret
// values typed or revealed here live in the form component's state only;
// `wipeSecrets` drops them when the form saves, is cancelled or unmounts.
import type {
  BodyPatch,
  CustomFieldType,
  CustomPatch,
  CustomView,
  ExpiryChange,
  FieldChange,
  ItemKind,
  ItemPatch,
  ItemView,
} from "./api";

/** As `SecretInput`'s `SecretState` (kept here so plain `tsc` can check this file). */
export type SecretState = "unchanged" | "revealed" | "changed" | "cleared";

/** Identity field names (`umay_app::identity::FIELDS`), in display order. */
export const IDENTITY_FIELDS = [
  "given",
  "family",
  "full",
  "email",
  "phone",
  "address",
  "city",
  "postal",
  "region",
  "country",
  "birth",
] as const;

export type IdentityName = (typeof IDENTITY_FIELDS)[number];

/** Most URLs, tags (Rust `MAX_URLS`, `MAX_TAGS`) and custom fields an item may have. */
export const MAX_LIST_ENTRIES = 64;
export const MAX_CUSTOM_FIELDS = 256;

/**
 * A text field the view shows. `locked`: the stored value has a line break
 * (an import) and the single-line input cannot show it; it is kept until
 * the user picks Replace.
 */
export interface TextModel {
  orig: string;
  value: string;
  locked: boolean;
}

/** A secret field (password, card number, CVV, PIN): see `SecretInput`. */
export interface SecretModel {
  /** A value is stored. */
  stored: boolean;
  state: SecretState;
  value: string;
}

/** A TOTP secret: never revealed, only replaced or removed. */
export interface TotpModel {
  stored: boolean;
  mode: "keep" | "replace" | "remove";
  /** Base32 secret or `otpauth://` URI while replacing. */
  value: string;
}

export interface ExpiryModel {
  origMonth: string;
  origYear: string;
  month: string;
  year: string;
}

/** One row of a URL or tag list; `key` only identifies the row on screen. */
export interface ListEntry {
  key: number;
  value: string;
}

export interface ListModel {
  orig: string[];
  items: ListEntry[];
}

/** One custom field of the form. */
export interface CustomEntry {
  key: number;
  /** Position in the stored list of the view the list was built from; `null` for a new field. */
  index: number | null;
  origName: string;
  origType: CustomFieldType;
  name: string;
  fieldType: CustomFieldType;
  /**
   * The stored value when the form has it (a visible field, or a hidden one
   * the user revealed); `null` for a hidden value not revealed. `""` for a
   * new field.
   */
  origValue: string | null;
  value: string;
  /** The user picked Change on a hidden value not revealed: `value` is the new value. */
  replace: boolean;
  /** The stored value has a line break and was not replaced: kept as it is. */
  locked: boolean;
  /** A hidden value is shown in clear text (screen state only). */
  shown: boolean;
}

/** The whole form. Fields of other kinds stay empty and are not sent. */
export interface FormModel {
  kind: ItemKind;
  title: TextModel;
  favourite: { orig: boolean; value: boolean };
  tags: ListModel;
  custom: CustomEntry[];
  /** Stored positions of the custom fields the list was built from, in order. */
  customOrig: number[];
  username: TextModel;
  password: SecretModel;
  urls: ListModel;
  totp: TotpModel;
  notes: TextModel;
  noteBody: TextModel;
  cardholder: TextModel;
  number: SecretModel;
  /** Last four digits of the stored card number, if the view has them. */
  numberLast4: string | null;
  expiry: ExpiryModel;
  cvv: SecretModel;
  pin: SecretModel;
  identity: Record<IdentityName, TextModel>;
}

let nextKey = 0;

/** A fresh row key. */
export function newKey(): number {
  nextKey += 1;
  return nextKey;
}

function hasLineBreak(s: string): boolean {
  return /[\r\n]/.test(s);
}

function text(orig: string | undefined): TextModel {
  const o = orig ?? "";
  return { orig: o, value: hasLineBreak(o) ? "" : o, locked: hasLineBreak(o) };
}

function secret(stored: boolean, isNew: boolean): SecretModel {
  // A new item has nothing to keep: the input is open at once.
  return { stored, state: isNew ? "changed" : "unchanged", value: "" };
}

function list(orig: string[]): ListModel {
  return { orig: [...orig], items: orig.map((value) => ({ key: newKey(), value })) };
}

/** The custom field rows of a view, all untouched. */
export function customFromView(custom: CustomView[]): CustomEntry[] {
  return custom.map((c) => {
    const value = c.value ?? null;
    const locked = value !== null && hasLineBreak(value);
    return {
      key: newKey(),
      index: c.index,
      origName: c.name,
      origType: c.fieldType,
      name: c.name,
      fieldType: c.fieldType,
      origValue: value,
      value: value === null || locked ? "" : value,
      replace: false,
      locked,
      shown: false,
    };
  });
}

/** A new custom field row. */
export function newCustomEntry(): CustomEntry {
  return {
    key: newKey(),
    index: null,
    origName: "",
    origType: "text",
    name: "",
    fieldType: "text",
    origValue: "",
    value: "",
    replace: false,
    locked: false,
    shown: false,
  };
}

function identityModels(values: Partial<Record<string, string>>): Record<IdentityName, TextModel> {
  const out = {} as Record<IdentityName, TextModel>;
  for (const name of IDENTITY_FIELDS) {
    out[name] = text(values[name]);
  }
  return out;
}

function base(kind: ItemKind, isNew: boolean): FormModel {
  return {
    kind,
    title: text(undefined),
    favourite: { orig: false, value: false },
    tags: list([]),
    custom: [],
    customOrig: [],
    username: text(undefined),
    password: secret(false, isNew),
    urls: list([]),
    totp: { stored: false, mode: isNew && kind === "totp" ? "replace" : "keep", value: "" },
    notes: text(undefined),
    noteBody: text(undefined),
    cardholder: text(undefined),
    number: secret(false, isNew),
    numberLast4: null,
    expiry: { origMonth: "", origYear: "", month: "", year: "" },
    cvv: secret(false, isNew),
    pin: secret(false, isNew),
    identity: identityModels({}),
  };
}

/** An empty form for a new item of `kind`. */
export function emptyForm(kind: ItemKind): FormModel {
  return base(kind, true);
}

/** A form holding the (masked) view of a stored item. */
export function formFromView(view: ItemView): FormModel {
  const m = base(view.kind, false);
  m.title = text(view.title);
  m.favourite = { orig: view.favourite, value: view.favourite };
  m.tags = list(view.tags);
  m.custom = customFromView(view.custom);
  m.customOrig = view.custom.map((c) => c.index);
  const b = view.body;
  switch (b.kind) {
    case "login":
      m.username = text(b.username);
      m.password = secret(b.hasPassword, false);
      m.urls = list(b.urls.map((u) => u.text));
      m.totp = { stored: b.totp !== null, mode: "keep", value: "" };
      m.notes = text(b.notes);
      break;
    case "note":
      m.noteBody = text(b.body);
      break;
    case "card":
      m.cardholder = text(b.cardholder);
      m.number = secret(b.hasNumber, false);
      m.numberLast4 = b.numberLast4 ?? null;
      m.cvv = secret(b.hasCvv, false);
      m.pin = secret(b.hasPin, false);
      m.notes = text(b.notes);
      if (b.expiry !== undefined) {
        const month = b.expiry.month === null ? "" : String(b.expiry.month);
        const year = b.expiry.year === null ? "" : String(b.expiry.year);
        m.expiry = { origMonth: month, origYear: year, month, year };
      }
      break;
    case "identity": {
      const values: Record<string, string> = {};
      for (const f of b.fields) {
        values[f.name] = f.value;
      }
      m.identity = identityModels(values);
      m.notes = text(b.notes);
      break;
    }
    case "totp":
      m.totp = { stored: true, mode: "keep", value: "" };
      m.notes = text(b.notes);
      break;
  }
  return m;
}

// ---------------------------------------------------------------------------
// Changes

/** A text field's change, or `null` to keep it. A blank value clears it. */
export function textChange(t: TextModel): FieldChange | null {
  if (t.locked || t.value === t.orig) {
    return null;
  }
  if (t.value.trim() === "") {
    return t.orig.trim() === "" ? null : { op: "clear" };
  }
  return { op: "set", value: t.value };
}

/**
 * A secret field's change, or `null` to keep it. An empty or
 * whitespace-only new value keeps the stored one (Clear is the way to remove
 * it; Rust would read a blank value as a clear), so picking Change and
 * saving without typing loses nothing.
 */
export function secretChange(s: SecretModel): FieldChange | null {
  switch (s.state) {
    case "unchanged":
    case "revealed":
      return null;
    case "cleared":
      return s.stored ? { op: "clear" } : null;
    case "changed":
      return s.value.trim() === "" ? null : { op: "set", value: s.value };
  }
}

/** As `secretChange`: a blank replacement keeps the stored TOTP. */
export function totpChange(t: TotpModel): FieldChange | null {
  switch (t.mode) {
    case "keep":
      return null;
    case "remove":
      return t.stored ? { op: "clear" } : null;
    case "replace":
      return t.value.trim() === "" ? null : { op: "set", value: t.value.trim() };
  }
}

function expiryChange(e: ExpiryModel): ExpiryChange | null {
  const month = e.month.trim();
  const year = e.year.trim();
  if (month === e.origMonth && year === e.origYear) {
    return null;
  }
  if (month === "" && year === "") {
    return { op: "clear" };
  }
  // Out of range or not a number: month 0 makes Rust name the expiry field
  // (`InvalidValue { expiry }`) instead of failing to parse the request.
  if (!/^\d{1,2}$/.test(month) || !/^\d{4}$/.test(year)) {
    return { op: "set", month: 0, year: 0 };
  }
  return { op: "set", month: Number(month), year: Number(year) };
}

function notBlank(v: string): boolean {
  return v.trim() !== "";
}

/**
 * The list without its blank rows, or `null` if that is the stored list
 * (Rust drops blank entries too, so an added empty row changes nothing).
 */
function listValues(l: ListModel): string[] | null {
  const values = l.items.map((i) => i.value).filter(notBlank);
  const orig = l.orig.filter(notBlank);
  const same = values.length === orig.length && values.every((v, i) => v === orig[i]);
  return same ? null : values;
}

/** A custom field's value change: `keep` (stored only) or `set`. */
function customValue(c: CustomEntry): FieldChange {
  if (c.index === null) {
    return { op: "set", value: c.value };
  }
  if (c.locked) {
    return { op: "keep" };
  }
  if (c.origValue === null) {
    // Hidden and not revealed: only a typed value replaces it.
    return c.replace && c.value !== "" ? { op: "set", value: c.value } : { op: "keep" };
  }
  return c.value === c.origValue ? { op: "keep" } : { op: "set", value: c.value };
}

function customPatch(m: FormModel): CustomPatch[] | null {
  const out: CustomPatch[] = m.custom.map((c) => ({
    source: c.index === null ? { from: "new" } : { from: "stored", index: c.index },
    name: c.name,
    fieldType: c.fieldType,
    value: customValue(c),
  }));
  const untouched =
    m.custom.length === m.customOrig.length &&
    m.custom.every(
      (c, i) =>
        c.index === m.customOrig[i] &&
        c.name === c.origName &&
        c.fieldType === c.origType &&
        out[i].value.op === "keep",
    );
  return untouched ? null : out;
}

function put<T extends object>(target: T, key: keyof T, change: FieldChange | ExpiryChange | null): void {
  if (change !== null) {
    (target as Record<keyof T, unknown>)[key] = change;
  }
}

function bodyPatch(m: FormModel): BodyPatch {
  switch (m.kind) {
    case "login": {
      const b: Extract<BodyPatch, { kind: "login" }> = { kind: "login" };
      put(b, "username", textChange(m.username));
      put(b, "password", secretChange(m.password));
      put(b, "notes", textChange(m.notes));
      put(b, "totp", totpChange(m.totp));
      const urls = listValues(m.urls);
      if (urls !== null) {
        b.urls = urls;
      }
      return b;
    }
    case "note": {
      const b: Extract<BodyPatch, { kind: "note" }> = { kind: "note" };
      put(b, "body", textChange(m.noteBody));
      return b;
    }
    case "card": {
      const b: Extract<BodyPatch, { kind: "card" }> = { kind: "card" };
      put(b, "cardholder", textChange(m.cardholder));
      put(b, "number", secretChange(m.number));
      put(b, "cvv", secretChange(m.cvv));
      put(b, "pin", secretChange(m.pin));
      put(b, "notes", textChange(m.notes));
      put(b, "expiry", expiryChange(m.expiry));
      return b;
    }
    case "identity": {
      const b: Extract<BodyPatch, { kind: "identity" }> = { kind: "identity" };
      const fields: Record<string, FieldChange> = {};
      for (const name of IDENTITY_FIELDS) {
        const c = textChange(m.identity[name]);
        if (c !== null) {
          fields[name] = c;
        }
      }
      if (Object.keys(fields).length > 0) {
        b.fields = fields;
      }
      put(b, "notes", textChange(m.notes));
      return b;
    }
    case "totp": {
      const b: Extract<BodyPatch, { kind: "totp" }> = { kind: "totp" };
      put(b, "totp", totpChange(m.totp));
      put(b, "notes", textChange(m.notes));
      return b;
    }
  }
}

/**
 * The patch for the form: only changed fields are present (absent = keep);
 * `urls`, `tags` and `custom` only when their list was edited.
 */
export function toPatch(m: FormModel): ItemPatch {
  const patch: ItemPatch = { body: bodyPatch(m) };
  const title = m.title;
  if (!title.locked && title.value !== title.orig) {
    patch.title = title.value;
  }
  if (m.favourite.value !== m.favourite.orig) {
    patch.favourite = m.favourite.value;
  }
  const tags = listValues(m.tags);
  if (tags !== null) {
    patch.tags = tags;
  }
  const custom = customPatch(m);
  if (custom !== null) {
    patch.custom = custom;
  }
  return patch;
}

/** Whether `p` changes anything. */
export function patchChanges(p: ItemPatch): boolean {
  return Object.keys(p).length > 1 || Object.keys(p.body).length > 1;
}

/** Whether saving the form would change anything. */
export function isDirty(m: FormModel): boolean {
  return patchChanges(toPatch(m));
}

/** Drops every secret value the form holds (typed, generated or revealed). */
export function wipeSecrets(m: FormModel): void {
  for (const s of [m.password, m.number, m.cvv, m.pin]) {
    s.value = "";
  }
  m.totp.value = "";
  for (const c of m.custom) {
    c.value = "";
    if (c.fieldType === "hidden" || c.origType === "hidden") {
      c.origValue = null;
    }
  }
}
