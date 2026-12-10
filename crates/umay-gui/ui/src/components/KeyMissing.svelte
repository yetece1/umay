<script lang="ts">
  import { onDestroy } from "svelte";
  import { forgetVault, type VaultDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  // The way out when this profile's Secret Key is missing on this device
  // (unlock screen, kit gate): each registered vault can be forgotten here,
  // without a password (the authority of `umay vault forget`; the vault
  // file stays). Once the last one is forgotten the app routes to the
  // no-vault screen, where the profile can be removed and the device set up
  // again with the Recovery Kit.
  let {
    vaults,
    onforgotten,
  }: {
    vaults: VaultDto[];
    /** A vault was forgotten: re-read the status. */
    onforgotten: () => void | Promise<void>;
  } = $props();

  let asking = $state<VaultDto | null>(null);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let destroyed = false;

  async function forget(): Promise<void> {
    const target = asking;
    if (target === null || busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      await forgetVault(target.id);
      asking = null;
      await onforgotten();
    } catch (e) {
      if (!destroyed) {
        asking = null;
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        busy = false;
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
  });
</script>

<div class="key-missing">
  <p class="sub">{$i18n.t("keyMissing.forgetNote")}</p>
  <ul>
    {#each vaults as vault (vault.id)}
      <li class="line">
        <span class="grow">{vault.name}</span>
        <button type="button" class="tool" disabled={busy} onclick={() => (asking = vault)}>
          {$i18n.t("keyMissing.forget")}
        </button>
      </li>
    {/each}
  </ul>
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
</div>

{#if asking !== null}
  <ConfirmDialog
    title={$i18n.t("settings.forgetTitle", { name: asking.name })}
    body={$i18n.t("keyMissing.forgetBody")}
    confirmLabel={$i18n.t("settings.forgetConfirm")}
    {busy}
    onconfirm={() => void forget()}
    oncancel={() => {
      if (!busy) {
        asking = null;
      }
    }}
  >
    {#if vaults.length === 1}
      <p class="warn">{$i18n.t("settings.forgetLast")}</p>
    {/if}
  </ConfirmDialog>
{/if}

<style>
  .key-missing {
    margin-top: 1rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--line);
  }
  ul {
    list-style: none;
    margin: 0.5rem 0;
    padding: 0;
  }
  li {
    padding: 0.25rem 0;
  }
</style>
