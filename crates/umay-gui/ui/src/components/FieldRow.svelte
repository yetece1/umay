<script lang="ts">
  import { onDestroy } from "svelte";
  import { copyField, revealField, type FieldRef } from "../lib/api";
  import { releaseFeather } from "../lib/feather";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import Icon from "./Icon.svelte";

  // One field of the open item. A masked field's value reaches the WebView
  // only on Reveal and lives only in `revealed` here: it is dropped on Hide,
  // when the item changes (the parent re-creates this row) and on unmount
  // (THREAT_MODEL.md D2). Copy runs in Rust; the value never comes here.
  let {
    vaultId,
    itemId,
    revision,
    label,
    field,
    value,
    masked = false,
    maskedText,
    multiline = false,
    onchanged,
  }: {
    vaultId: string;
    itemId: string;
    revision: number;
    label: string;
    field: FieldRef;
    /** The value of a field that is not masked. */
    value?: string;
    masked?: boolean;
    /** Shown instead of the dots while masked (e.g. the card's last four digits). */
    maskedText?: string;
    multiline?: boolean;
    /** The item changed since it was shown: the parent reloads it. */
    onchanged: () => void;
  } = $props();

  let revealed = $state<string | null>(null);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let copiedSecs = $state<number | null>(null);
  let copyButton = $state<HTMLButtonElement | null>(null);

  const MASK = "••••••••";

  // Set on unmount: a reveal reply that arrives later is dropped, not kept.
  let destroyed = false;

  onDestroy(() => {
    destroyed = true;
    revealed = null;
  });

  function failed(e: unknown): void {
    if (destroyed) {
      return;
    }
    const err = toCmdError(e);
    if (err.code === "ItemChanged") {
      onchanged();
      return;
    }
    error = errorMessage(err);
  }

  async function reveal(): Promise<void> {
    busy = true;
    error = null;
    try {
      const value = (await revealField(vaultId, itemId, revision, field)).value;
      if (!destroyed) {
        revealed = value;
      }
    } catch (e) {
      failed(e);
    } finally {
      busy = false;
    }
  }

  function hide(): void {
    revealed = null;
  }

  async function copy(): Promise<void> {
    busy = true;
    error = null;
    copiedSecs = null;
    try {
      copiedSecs = (await copyField(vaultId, itemId, revision, field)).clearAfterSecs;
      if (!destroyed && copyButton !== null) releaseFeather(copyButton);
    } catch (e) {
      failed(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="row">
  <div class="label">{label}</div>
  <div class="body">
    <div class="line">
      {#if masked}
        <span class="value mono" class:multiline class:dim={revealed === null} class:m-sharpen={revealed !== null}>
          {revealed ?? maskedText ?? MASK}
        </span>
        {#if revealed === null}
          <button type="button" class="tool" disabled={busy} onclick={reveal}>
            <Icon name="eye" />
            <span>{$i18n.t("field.reveal")}</span>
          </button>
        {:else}
          <button type="button" class="tool" onclick={hide}>
            <Icon name="eyeOff" />
            <span>{$i18n.t("field.hide")}</span>
          </button>
        {/if}
      {:else}
        <span class="value" class:multiline>{value ?? ""}</span>
      {/if}
      <button type="button" class="tool" disabled={busy} onclick={copy} bind:this={copyButton}>
        {#if copiedSecs !== null}
          <svg class="check" viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">
            <path d="M5 12.5l4.5 4.5L19 7.5" />
          </svg>
        {:else}
          <Icon name="copy" />
        {/if}
        <span>{$i18n.t("field.copy")}</span>
      </button>
    </div>
    {#if copiedSecs !== null}
      <p class="status" role="status">{$i18n.t("field.copied", { secs: copiedSecs })}</p>
    {/if}
    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
  </div>
</div>

<style>
  .check {
    fill: none;
    stroke: var(--ok);
    stroke-width: 2.5;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  /* The tick draws itself (lively look only). */
  :global(:root[data-decor="lively"]) .check path {
    stroke-dasharray: 24;
    animation: draw var(--t-mid) var(--ease) both;
  }
  @keyframes draw {
    from {
      stroke-dashoffset: 24;
    }
    to {
      stroke-dashoffset: 0;
    }
  }
</style>
