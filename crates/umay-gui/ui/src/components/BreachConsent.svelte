<script lang="ts">
  import { i18n } from "../lib/i18n";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  // The consent step before every breach check (one item or the whole
  // vault). Nothing is sent unless the user picks "Check"; there is
  // no "don't ask again".
  let {
    all = false,
    oncheck,
    oncancel,
  }: {
    /** The whole vault is checked (the vault's master password is asked next). */
    all?: boolean;
    oncheck: () => void;
    oncancel: () => void;
  } = $props();
</script>

<ConfirmDialog
  title={$i18n.t(all ? "breach.consentTitleAll" : "breach.consentTitle")}
  body={$i18n.t("breach.consent")}
  confirmLabel={$i18n.t("breach.consentCheck")}
  onconfirm={oncheck}
  {oncancel}
/>
