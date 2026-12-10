<script lang="ts" module>
  /**
   * Where a secret field of an edit form stands: `unchanged` (the stored
   * value stays in Rust; sent as keep), `revealed` (the stored value was
   * fetched and is shown, not edited; keep), `changed` (the user typed or
   * pasted a value; set), `cleared` (clear).
   */
  export type SecretState = "unchanged" | "revealed" | "changed" | "cleared";
</script>

<script lang="ts">
  import { tick, type Snippet } from "svelte";
  import { i18n } from "../lib/i18n";
  import Icon from "./Icon.svelte";

  // One secret field of an edit form. Opening the form sends no secret: the
  // field shows "•••• unchanged" until the user reveals it (one field, via
  // the parent's `reveal_field` call) or types a new value. The value lives
  // in the parent's form state and in this input only.
  let {
    label,
    state: fieldState = $bindable("unchanged"),
    value = $bindable(""),
    stored,
    onreveal,
    maskedText,
    clearable = true,
    disabled = false,
    invalid = false,
    children,
  }: {
    label: string;
    state?: SecretState;
    value?: string;
    /** A non-empty value is stored: Reveal and Clear are offered. */
    stored: boolean;
    /**
     * Fetches the stored value; resolves to `null` when that failed (the
     * parent shows the error). Absent: the field cannot be revealed.
     */
    onreveal?: () => Promise<string | null>;
    /** Shown instead of the dots (e.g. the card's last four digits). */
    maskedText?: string;
    /** Clear is offered (not for fields that must keep a value). */
    clearable?: boolean;
    disabled?: boolean;
    /** The last save named this field as not valid. */
    invalid?: boolean;
    /** Extra tools next to the input while it is editable (e.g. Generate). */
    children?: Snippet;
  } = $props();

  const MASK = "••••••••";
  const inputId = $props.id();

  let shown = $state(false);
  let busy = $state(false);
  let input = $state<HTMLInputElement | null>(null);

  const editing = $derived(fieldState === "revealed" || fieldState === "changed");

  async function reveal(): Promise<void> {
    if (onreveal === undefined) {
      return;
    }
    busy = true;
    try {
      const v = await onreveal();
      // The user may have picked Change or Clear while the request ran.
      if (v !== null && fieldState === "unchanged") {
        value = v;
        fieldState = "revealed";
        shown = true;
      }
    } finally {
      busy = false;
    }
  }

  async function change(): Promise<void> {
    value = "";
    shown = false;
    fieldState = "changed";
    await tick();
    input?.focus();
  }

  function clear(): void {
    value = "";
    shown = false;
    fieldState = "cleared";
  }

  function undo(): void {
    value = "";
    shown = false;
    fieldState = "unchanged";
  }

  function typed(): void {
    // Editing a revealed value turns it into a new one.
    if (fieldState === "revealed") {
      fieldState = "changed";
    }
  }
</script>

<div class="row secret" class:invalid>
  {#if editing}
    <label class="label" for={inputId}>{label}</label>
  {:else}
    <div class="label">{label}</div>
  {/if}
  <div class="body">
    {#if editing}
      <div class="line">
        <input
          id={inputId}
          bind:this={input}
          class="mono grow-input"
          type={shown ? "text" : "password"}
          autocomplete="off"
          spellcheck="false"
          aria-invalid={invalid}
          {disabled}
          bind:value
          oninput={typed}
        />
        {#if value !== ""}
          <button type="button" class="tool" onclick={() => (shown = !shown)}>
            <Icon name={shown ? "eyeOff" : "eye"} />
            <span>{$i18n.t(shown ? "secret.hide" : "secret.show")}</span>
          </button>
        {/if}
        {@render children?.()}
        <button type="button" class="tool" {disabled} onclick={undo}>{$i18n.t("secret.undo")}</button>
      </div>
    {:else if fieldState === "cleared"}
      <div class="line">
        <span class="value dim">{$i18n.t("secret.cleared")}</span>
        <button type="button" class="tool" {disabled} onclick={undo}>{$i18n.t("secret.undo")}</button>
      </div>
    {:else}
      <div class="line">
        <span class="value dim">
          {#if stored}
            <span class="mono">{maskedText ?? MASK}</span>
            {$i18n.t("secret.unchanged")}
          {:else}
            {$i18n.t("secret.notSet")}
          {/if}
        </span>
        {#if stored && onreveal !== undefined}
          <button type="button" class="tool" disabled={disabled || busy} onclick={reveal}>
            <Icon name="eye" />
            <span>{$i18n.t("field.reveal")}</span>
          </button>
        {/if}
        <button type="button" class="tool" {disabled} onclick={change}>
          {$i18n.t(stored ? "secret.change" : "secret.set")}
        </button>
        {#if stored && clearable}
          <button type="button" class="tool" {disabled} onclick={clear}>{$i18n.t("secret.clear")}</button>
        {/if}
      </div>
    {/if}
  </div>
</div>

<style>
  .label {
    display: block;
  }
  .grow-input {
    flex: 1;
    min-width: 0;
    padding: 0.3rem 0.4rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: none;
    color: inherit;
    font-size: 0.95em;
  }
</style>
