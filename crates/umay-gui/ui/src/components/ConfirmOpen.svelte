<script lang="ts">
  import { i18n } from "../lib/i18n";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import Icon from "./Icon.svelte";

  // Asks before a stored URL is handed to the system browser. The host is
  // what the user checks; a punycode host may imitate another site.
  let {
    host,
    text,
    punycode,
    busy,
    onconfirm,
    oncancel,
  }: {
    host: string;
    text: string;
    punycode: boolean;
    busy: boolean;
    onconfirm: () => void;
    oncancel: () => void;
  } = $props();
</script>

<ConfirmDialog
  title={$i18n.t("open.title")}
  body={$i18n.t("open.body")}
  confirmLabel={$i18n.t("open.confirm")}
  {busy}
  {onconfirm}
  {oncancel}
>
  <p class="host">{host}</p>
  <p class="sub mono">{text}</p>
  {#if punycode}
    <p class="warn" role="alert">
      <Icon name="warning" />
      {$i18n.t("open.punycode")}
    </p>
  {/if}
</ConfirmDialog>

<style>
  .host {
    font-size: 1.2rem;
    font-weight: 600;
    overflow-wrap: anywhere;
  }
</style>
