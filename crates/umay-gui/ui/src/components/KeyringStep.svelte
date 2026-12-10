<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { secretStoreStatus } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";

  // Where this device keeps its Secret Key. Comes before
  // the password (create) and the Secret Key (enroll), so nothing typed has
  // to be kept for a retry. The probe writes nothing. A reachable keyring
  // shows nothing; otherwise the CLI's question: the owner-only file, only
  // with consent. Declining ends the flow with the CLI's advice. A file
  // store chosen explicitly needs no consent.
  let {
    ask = false,
    onresult,
    oncancel,
  }: {
    /** Skip the probe and ask (the keyring went away after the probe). */
    ask?: boolean;
    /** `allowFileStore` for the request. */
    onresult: (allowFileStore: boolean) => void;
    /** Declined (after the advice) or cancelled. */
    oncancel: () => void;
  } = $props();

  type Phase = "probing" | "asking" | "declined" | "failed";

  // svelte-ignore state_referenced_locally
  let phase = $state<Phase>(ask ? "asking" : "probing");
  let error = $state<Message | null>(null);
  let destroyed = false;

  async function probe(): Promise<void> {
    phase = "probing";
    error = null;
    try {
      const s = await secretStoreStatus();
      if (destroyed) {
        return;
      }
      // A reachable keyring, or the file store chosen explicitly
      // (`UMAY_SECRET_STORE=file`): nothing to ask.
      if (s.platform || s.fileStore) {
        onresult(false);
      } else {
        phase = "asking";
      }
    } catch (e) {
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
        phase = "failed";
      }
    }
  }

  onMount(() => {
    if (phase === "probing") {
      void probe();
    }
  });

  onDestroy(() => {
    destroyed = true;
  });
</script>

{#if phase === "probing"}
  <p class="sub" role="status">{$i18n.t("store.checking")}</p>
{:else if phase === "failed"}
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
  <div class="line">
    <button type="button" onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
    <button type="button" class="primary" onclick={() => void probe()}>{$i18n.t("fatal.retry")}</button>
  </div>
{:else if phase === "asking"}
  <h2>{$i18n.t("store.title")}</h2>
  <p>{$i18n.t("store.body")}</p>
  <div class="line">
    <button type="button" onclick={() => (phase = "declined")}>{$i18n.t("store.decline")}</button>
    <button type="button" class="primary" onclick={() => onresult(true)}>{$i18n.t("store.accept")}</button>
  </div>
{:else}
  <h2>{$i18n.t("store.declinedTitle")}</h2>
  <p>{$i18n.t("store.declinedBody")}</p>
  <button type="button" class="primary" onclick={oncancel}>{$i18n.t("wizard.close")}</button>
{/if}
