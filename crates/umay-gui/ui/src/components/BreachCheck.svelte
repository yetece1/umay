<script lang="ts">
  import { onDestroy } from "svelte";
  import { breachItem, type BreachStatus } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { breachText, errorMessage, toCmdError, type Message } from "../lib/state";
  import BreachConsent from "./BreachConsent.svelte";
  import Icon from "./Icon.svelte";

  // "Check for breaches" under a login's password: consent, then one
  // `breach_item` call. The password stays in Rust; the result lives in
  // this component only and goes with it (the item detail re-creates it
  // for every revision).
  let { vaultId, itemId }: { vaultId: string; itemId: string } = $props();

  let consent = $state(false);
  let checking = $state(false);
  let result = $state<BreachStatus | null>(null);
  let error = $state<Message | null>(null);
  let destroyed = false;

  async function check(): Promise<void> {
    consent = false;
    if (checking) {
      return;
    }
    checking = true;
    result = null;
    error = null;
    try {
      const r = await breachItem(vaultId, itemId);
      if (!destroyed) {
        result = r;
      }
    } catch (e) {
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        checking = false;
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
  });

  const text = $derived(result === null ? null : breachText(result));
</script>

<div class="breach">
  <button type="button" class="tool" disabled={checking} onclick={() => (consent = true)}>
    <Icon name="shield" />
    <span>{$i18n.t(checking ? "breach.checking" : "breach.check")}</span>
  </button>
  {#if result !== null && text !== null}
    <p
      class:error={result.status === "breached"}
      class:warn={result.status === "unknown"}
      class:status={result.status === "notFound"}
      role="status"
    >
      {#if result.status !== "notFound"}
        <Icon name="warning" />
      {/if}
      <span>{"pluralKey" in text ? $i18n.tn(text.pluralKey, text.count) : $i18n.t(text.key)}</span>
    </p>
  {/if}
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
</div>

{#if consent}
  <BreachConsent oncheck={() => void check()} oncancel={() => (consent = false)} />
{/if}

<style>
  .breach {
    margin: 0.25rem 0 0.5rem;
  }
  .breach p {
    display: flex;
    gap: 0.35rem;
    align-items: center;
    margin: 0.25rem 0;
    font-size: 0.9em;
  }
</style>
