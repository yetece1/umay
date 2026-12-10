<script lang="ts">
  import { onDestroy } from "svelte";
  import { confirmRecoveryKit, saveRecoveryKitText, type KitDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, kitDate, toCmdError, type Message } from "../lib/state";

  // The Recovery Kit. This component is the only holder of the
  // kit in the web view: the parent hands it over once through
  // `take` and keeps no reference; it is dropped when this screen unmounts
  // (and the page reloads on lock). There is no copy control for the
  // Secret Key: the clipboard is shared with every app.
  let {
    take,
    pending,
    ondone,
    onback,
  }: {
    /** Hands the kit over once (the caller forgets it). */
    take: () => KitDto | null;
    /**
     * The kit is not confirmed yet: the only way on is "I have saved my
     * Recovery Kit" + Continue (no Later, no Close). Otherwise (from the
     * settings) a Close that confirms nothing.
     */
    pending: boolean;
    /** Confirmed (pending) or closed (not pending). */
    ondone: () => void | Promise<void>;
    /** Pending, but no kit to show: the way back (else `ondone`). */
    onback?: () => void | Promise<void>;
  } = $props();

  // Taken once, when the screen opens.
  // svelte-ignore state_referenced_locally
  let kit = $state.raw<KitDto | null>(take());
  let saving = $state(false);
  let saved = $state(false);
  let saveError = $state<Message | null>(null);
  let checked = $state(false);
  let confirming = $state(false);
  let confirmError = $state<Message | null>(null);
  // Confirmed or closed: the kit is dropped while the parent moves on, and
  // that is not the "could not be shown" case.
  let finished = $state(false);
  let destroyed = false;

  // Hidden where the web view cannot print; saving as text remains.
  const canPrint = typeof window.print === "function";

  // The UTC day, as in the saved text file (Rust formats that one).
  const date = $derived(kit === null ? "" : kitDate(kit.createdAt));

  async function save(): Promise<void> {
    if (kit === null || saving) {
      return;
    }
    saving = true;
    saved = false;
    saveError = null;
    try {
      // The template goes with its `{date}`, `{secretKey}` and `{qr}` placeholders
      // unfilled: Rust fills them in, so the key never leaves the core again.
      const r = await saveRecoveryKitText(kit.handle, $i18n.t("kit.saveTitle"), $i18n.t("kit.text"));
      if (!destroyed) {
        saved = r.saved;
      }
    } catch (e) {
      if (!destroyed) {
        saveError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        saving = false;
      }
    }
  }

  async function confirm(): Promise<void> {
    if (!checked || confirming) {
      return;
    }
    confirming = true;
    confirmError = null;
    try {
      await confirmRecoveryKit();
      finished = true;
      kit = null;
      await ondone();
    } catch (e) {
      if (!destroyed) {
        confirmError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        confirming = false;
      }
    }
  }

  function close(): void {
    finished = true;
    kit = null;
    void ondone();
  }

  function back(): void {
    void (onback ?? ondone)();
  }

  onDestroy(() => {
    destroyed = true;
    kit = null;
  });
</script>

<section class="kit-screen">
  <h1 class="no-print">{$i18n.t("kit.title")}</h1>

  {#if kit === null}
    {#if !finished}
      <p class="error" role="alert">{$i18n.t("kit.missing")}</p>
      <button type="button" class="primary" onclick={pending ? back : close}>
        {$i18n.t(pending ? "wizard.back" : "kit.close")}
      </button>
    {/if}
  {:else}
    <p class="no-print">{$i18n.t("kit.intro")}</p>

    <div class="kit-sheet">
      <h2>{$i18n.t("kit.heading")}</h2>
      <p><span class="dim">{$i18n.t("kit.date")}:</span> {date}</p>
      <p class="dim key-label">{$i18n.t("kit.secretKey")}</p>
      <p class="mono key">{kit.secretKey}</p>
      <img class="qr" src={kit.qrSvgDataUrl} alt={$i18n.t("kit.qr")} />
      <p class="blank"><span class="dim">{$i18n.t("kit.password")}:</span></p>
      <p class="warning">{$i18n.t("kit.warning")}</p>
    </div>

    <div class="tools no-print">
      <button type="button" disabled={saving || confirming} onclick={() => void save()}>
        {$i18n.t(saving ? "kit.saving" : "kit.save")}
      </button>
      {#if canPrint}
        <button type="button" disabled={saving || confirming} onclick={() => window.print()}>
          {$i18n.t("kit.print")}
        </button>
      {/if}
    </div>
    <p class="sub no-print">{$i18n.t(canPrint ? "kit.printNote" : "kit.saveNote")}</p>
    {#if saved}
      <p class="status no-print" role="status">{$i18n.t("kit.saved")}</p>
    {/if}
    {#if saveError !== null}
      <p class="error no-print" role="alert">{$i18n.t(saveError.key, saveError.params)}</p>
    {/if}

    <div class="done no-print">
      {#if pending}
        <label class="choice">
          <input type="checkbox" bind:checked disabled={confirming} />
          {$i18n.t("kit.confirm")}
        </label>
        {#if confirmError !== null}
          <p class="error" role="alert">{$i18n.t(confirmError.key, confirmError.params)}</p>
        {/if}
        <button type="button" class="primary" disabled={!checked || confirming} onclick={() => void confirm()}>
          {$i18n.t("kit.continue")}
        </button>
      {:else}
        <button type="button" class="primary" onclick={close}>{$i18n.t("kit.close")}</button>
      {/if}
    </div>
  {/if}
</section>

<style>
  .kit-sheet {
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
    padding: 1rem;
    margin: 1rem 0;
  }
  .kit-sheet h2 {
    margin: 0 0 0.5rem;
    font-size: 1.1rem;
  }
  .key-label {
    margin-bottom: 0.1rem;
  }
  .key {
    font-size: 1.15rem;
    letter-spacing: 0.04em;
    margin-top: 0;
    overflow-wrap: anywhere;
  }
  .qr {
    display: block;
    width: 10rem;
    height: 10rem;
    background: white;
    margin: 0.5rem 0;
  }
  .blank {
    border-bottom: 1px solid var(--ink);
    padding-bottom: 1.5rem;
  }
  .warning {
    font-size: 0.9em;
  }
  .tools {
    display: flex;
    gap: 0.5rem;
  }
  .done {
    margin-top: 1rem;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 0.5rem;
  }
  .choice {
    display: flex;
    gap: 0.4rem;
    align-items: center;
  }
</style>
