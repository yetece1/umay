<script lang="ts">
  import { onDestroy } from "svelte";
  import { removeProfile, type AppStatus } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";

  // A profile with no registered vault: after the last vault was
  // forgotten, or a first create failed after the profile was written.
  // Removing the profile is offered only here (the core refuses it while a
  // vault is registered): a device set up by mistake can then enroll.
  let {
    status,
    oncreate,
    onadd,
    onremoved,
  }: {
    status: AppStatus;
    oncreate: () => void;
    onadd: () => void;
    /** The profile is gone; the status says what comes next. */
    onremoved: () => void | Promise<void>;
  } = $props();

  let asking = $state(false);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let destroyed = false;

  async function remove(): Promise<void> {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      await removeProfile();
      asking = false;
      await onremoved();
    } catch (e) {
      if (!destroyed) {
        asking = false;
        error = errorMessage(toCmdError(e));
        // A vault registered meanwhile (the CLI): the status says where to go.
        if (toCmdError(e).code === "VaultsRegistered") {
          await onremoved();
        }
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

<section>
  <h1>{$i18n.t("noVault.title")}</h1>
  <p>{$i18n.t("noVault.body")}</p>
  {#if status.kitPending}
    <p class="warn">{$i18n.t("noVault.kitPending")}</p>
  {/if}
  <div class="line actions-row">
    <button type="button" class="primary" onclick={oncreate}>{$i18n.t("noVault.create")}</button>
    <button type="button" onclick={onadd}>{$i18n.t("noVault.add")}</button>
  </div>

  <h2 class="remove-title">{$i18n.t("noVault.removeTitle")}</h2>
  <p class="sub">{$i18n.t("noVault.removeBody")}</p>
  <button type="button" disabled={busy} onclick={() => (asking = true)}>{$i18n.t("noVault.remove")}</button>
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
</section>

{#if asking}
  <ConfirmDialog
    title={$i18n.t("noVault.confirmTitle")}
    body={$i18n.t("noVault.confirmBody")}
    confirmLabel={$i18n.t("noVault.confirm")}
    danger
    {busy}
    onconfirm={() => void remove()}
    oncancel={() => {
      if (!busy) {
        asking = false;
      }
    }}
  >
    {#if status.kitPending}
      <p class="warn" role="alert">{$i18n.t("noVault.confirmKitPending")}</p>
    {/if}
  </ConfirmDialog>
{/if}

<style>
  .remove-title {
    font-size: 1rem;
    margin: 2rem 0 0.25rem;
  }
</style>
