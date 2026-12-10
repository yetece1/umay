<script lang="ts">
  // The experimental-version notice. As a screen it
  // gates the app once per device: "I understand" stores the notice's
  // version in this device's settings. Without `onaccepted` it is the same
  // text, read-only (Settings › About).
  import { setDeviceSettings } from "../lib/api";
  import { DISCLAIMER_VERSION } from "../lib/disclaimer";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError } from "../lib/state";
  import Emblem from "../components/Emblem.svelte";

  let {
    onaccepted,
  }: {
    /** Present on the gate: called once the acknowledgement is saved. */
    onaccepted?: () => void | Promise<void>;
  } = $props();

  let busy = $state(false);
  let error = $state<ReturnType<typeof errorMessage> | null>(null);

  async function accept(): Promise<void> {
    if (busy || onaccepted === undefined) {
      return;
    }
    busy = true;
    error = null;
    try {
      await setDeviceSettings({ disclaimerAck: DISCLAIMER_VERSION });
      await onaccepted();
    } catch (e) {
      error = errorMessage(toCmdError(e));
    } finally {
      busy = false;
    }
  }
</script>

{#if onaccepted !== undefined}
  <section class="gate" aria-labelledby="disclaimer-title">
    <Emblem size="m" />
    <h1 id="disclaimer-title">{$i18n.t("disclaimer.title")}</h1>
    <p class="body">{$i18n.t("disclaimer.body")}</p>
    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
    <button type="button" class="primary" disabled={busy} onclick={accept}>
      {$i18n.t("disclaimer.accept")}
    </button>
  </section>
{:else}
  <div class="readonly">
    <h3>{$i18n.t("disclaimer.title")}</h3>
    <p class="body">{$i18n.t("disclaimer.body")}</p>
  </div>
{/if}

<style>
  .gate {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.75rem;
    margin-top: 3rem;
    padding: 1.75rem 1.5rem;
    border-radius: var(--radius-l);
    background: var(--glass);
    border: 1px solid var(--glass-edge);
    box-shadow: var(--shadow-2);
    text-align: center;
  }
  h1 {
    margin: 0;
    font-size: 1.35rem;
  }
  h3 {
    margin: 0 0 0.35rem;
    font-size: 1rem;
  }
  .body {
    margin: 0;
    line-height: 1.5;
  }
  .gate .primary {
    min-width: 12rem;
    min-height: 2.5rem;
    border-radius: var(--radius-m);
    font-weight: 650;
  }
  .error {
    margin: 0;
  }
</style>
