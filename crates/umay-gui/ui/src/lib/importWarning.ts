// Import and export warnings: the Rust side sends a code and parameters, the
// text comes from the catalogues (`import.warning.<code>`).
import type { ImportWarning } from "./api";
import type { MessageKey } from "./i18n";

type Translate = (key: MessageKey, params?: Record<string, string | number>) => string;

// Keep in step with `WarningKind::ALL_CODES` (a Rust test checks the catalogues).
const CODES = new Set([
  "empty_login",
  "too_long",
  "totp_not_imported",
  "totp_not_understood",
  "too_many_fields",
  "too_many_custom_fields",
  "linked_fields_dropped",
  "too_many_urls",
  "url_match_widened",
  "history_truncated",
  "passkeys_skipped",
  "invalid_expiry_month",
  "in_bitwarden_trash",
  "ssh_key_as_note",
  "unknown_item_type",
  "item_too_large",
  "unsupported_csv_type",
  "not_a_bitwarden_item",
  "in_keepassxc_recycle_bin",
  "keepass_recycle_bin_skipped",
  "attachments_skipped",
  "trash_not_exported",
  "cards_not_exported",
  "extra_tags_not_exported",
]);

/** One warning as a sentence, with its place in the file in front. */
export function warningText(t: Translate, w: ImportWarning): string {
  const key = CODES.has(w.code)
    ? (`import.warning.${w.code}` as MessageKey)
    : "import.warning.unknown";
  const message = t(key, {
    count: w.count ?? 0,
    field: w.field ?? "",
    detail: w.detail ?? "",
  });
  let place: string | null = null;
  if (w.row !== null) {
    place = t("import.place.row", { row: w.row });
  } else if (w.item !== null) {
    place =
      w.title === null
        ? t("import.place.item", { item: w.item })
        : t("import.place.itemTitled", { item: w.item, title: w.title });
  }
  return place === null ? message : t("import.place.format", { place, message });
}
