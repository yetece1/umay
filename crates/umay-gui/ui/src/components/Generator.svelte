<script lang="ts">
  import { onDestroy } from "svelte";
  import { copyGenerated, generatePassword, type GenerateOptions } from "../lib/api";
  import { i18n, lang } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import { utf8Length } from "../lib/strength";
  import Icon from "./Icon.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  // Password and passphrase generator. Values are made in Rust
  // (`generate_password`); the current one lives only in `value` here: it
  // is never put in a store or in browser storage and is dropped on unmount.
  // Copy hands it back to Rust, which accepts only values it generated.
  let {
    vaultId,
    onuse,
  }: {
    /** The vault whose clipboard delay applies, if one is unlocked. */
    vaultId: string | null;
    /** Given by a form: shows "Use", which hands the value over. */
    onuse?: (value: string) => void;
  } = $props();

  // Option ranges of `umay generate` (checked again in Rust).
  const MIN_LENGTH = 4;
  const MAX_LENGTH = 128;
  const MIN_WORDS = 3;
  const MAX_WORDS = 20;
  const MAX_SEPARATOR_BYTES = 16;

  let mode = $state<"password" | "passphrase">("password");
  let length = $state(20);
  let lower = $state(true);
  let upper = $state(true);
  let digits = $state(true);
  let symbols = $state(true);
  let avoidAmbiguous = $state(false);
  let words = $state(6);
  let separator = $state("-");
  let capitalize = $state(false);
  let number = $state(false);

  let value = $state<string | null>(null);
  let entropyBits = $state<number | null>(null);
  let error = $state<Message | null>(null);
  let copiedSecs = $state<number | null>(null);
  let busy = $state(false);

  // Only the reply to the newest request may be shown.
  let generation = 0;

  function inRange(n: unknown, min: number, max: number): n is number {
    return typeof n === "number" && Number.isInteger(n) && n >= min && n <= max;
  }

  /** The options, or the message for the first option out of range. */
  function options(): GenerateOptions | Message {
    if (mode === "password") {
      if (!inRange(length, MIN_LENGTH, MAX_LENGTH)) {
        return { key: "error.InvalidValue.length" };
      }
      if (!(lower || upper || digits || symbols)) {
        return { key: "error.InvalidValue.classes" };
      }
      return { mode, length, lower, upper, digits, symbols, avoidAmbiguous };
    }
    if (!inRange(words, MIN_WORDS, MAX_WORDS)) {
      return { key: "error.InvalidValue.words" };
    }
    if (utf8Length(separator) > MAX_SEPARATOR_BYTES) {
      return { key: "error.InvalidValue.separator" };
    }
    return { mode, words, separator, capitalize, number };
  }

  async function generate(opts: GenerateOptions | Message): Promise<void> {
    const mine = ++generation;
    copiedSecs = null;
    if ("key" in opts) {
      value = null;
      entropyBits = null;
      error = opts;
      return;
    }
    error = null;
    busy = true;
    try {
      const g = await generatePassword(opts);
      if (mine === generation) {
        value = g.value;
        entropyBits = g.entropyBits;
      }
    } catch (e) {
      if (mine === generation) {
        value = null;
        entropyBits = null;
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (mine === generation) {
        busy = false;
      }
    }
  }

  // A new value whenever an option changes (and once at the start).
  $effect(() => {
    void generate(options());
  });

  async function copy(): Promise<void> {
    if (value === null) {
      return;
    }
    error = null;
    copiedSecs = null;
    try {
      copiedSecs = (await copyGenerated(value, vaultId)).clearAfterSecs;
    } catch (e) {
      error = errorMessage(toCmdError(e));
    }
  }

  function use(): void {
    if (value !== null && onuse !== undefined) {
      onuse(value);
    }
  }

  onDestroy(() => {
    generation++;
    value = null;
  });

  const bits = $derived(
    entropyBits === null
      ? ""
      : new Intl.NumberFormat($lang, { maximumFractionDigits: 0 }).format(entropyBits),
  );
</script>

<div class="generator">
  <fieldset class="modes">
    <legend class="visually-hidden">{$i18n.t("generator.type")}</legend>
    <label>
      <input type="radio" bind:group={mode} value="password" />
      {$i18n.t("generator.mode.password")}
    </label>
    <label>
      <input type="radio" bind:group={mode} value="passphrase" />
      {$i18n.t("generator.mode.passphrase")}
    </label>
  </fieldset>

  {#if mode === "password"}
    <div class="options">
      <label class="number">
        <span>{$i18n.t("generator.length")}</span>
        <input type="range" min={MIN_LENGTH} max={MAX_LENGTH} bind:value={length} />
        <input type="number" min={MIN_LENGTH} max={MAX_LENGTH} bind:value={length} />
      </label>
      <label><input type="checkbox" bind:checked={lower} /> {$i18n.t("generator.lower")}</label>
      <label><input type="checkbox" bind:checked={upper} /> {$i18n.t("generator.upper")}</label>
      <label><input type="checkbox" bind:checked={digits} /> {$i18n.t("generator.digits")}</label>
      <label><input type="checkbox" bind:checked={symbols} /> {$i18n.t("generator.symbols")}</label>
      <label>
        <input type="checkbox" bind:checked={avoidAmbiguous} />
        {$i18n.t("generator.avoidAmbiguous")}
      </label>
    </div>
  {:else}
    <div class="options">
      <label class="number">
        <span>{$i18n.t("generator.words")}</span>
        <input type="range" min={MIN_WORDS} max={MAX_WORDS} bind:value={words} />
        <input type="number" min={MIN_WORDS} max={MAX_WORDS} bind:value={words} />
      </label>
      <label class="number">
        <span>{$i18n.t("generator.separator")}</span>
        <input
          type="text"
          class="separator mono"
          autocomplete="off"
          spellcheck="false"
          bind:value={separator}
        />
      </label>
      <label><input type="checkbox" bind:checked={capitalize} /> {$i18n.t("generator.capitalize")}</label>
      <label><input type="checkbox" bind:checked={number} /> {$i18n.t("generator.number")}</label>
    </div>
  {/if}

  <div class="output">
    <span class="visually-hidden">{$i18n.t("generator.value")}</span>
    <output class="value mono" aria-live="off">
      {#if value !== null}{#key value}<span class="fade">{value}</span>{/key}{:else if busy}<span class="dim">{$i18n.t("generator.generating")}</span>{/if}
    </output>
  </div>
  {#if entropyBits !== null}
    <p class="sub">{$i18n.t("generator.entropy", { bits })}</p>
  {/if}

  <div class="line actions">
    <button type="button" class="tool" disabled={busy} onclick={() => void generate(options())}>
      <Icon name="refresh" />
      <span>{$i18n.t("generator.regenerate")}</span>
    </button>
    <button type="button" class="tool" disabled={value === null} onclick={copy}>
      <Icon name="copy" />
      <span>{$i18n.t("generator.copy")}</span>
    </button>
    {#if onuse !== undefined}
      <button type="button" class="primary" disabled={value === null} onclick={use}>
        {$i18n.t("generator.use")}
      </button>
    {/if}
  </div>

  {#if copiedSecs !== null}
    <p class="status" role="status">{$i18n.t("field.copied", { secs: copiedSecs })}</p>
  {/if}
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}

  {#if value !== null}
    {#key value}<StrengthMeter password={value} />{/key}
  {/if}
</div>

<style>
  .generator {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }
  .modes {
    display: flex;
    gap: 1rem;
    border: none;
    margin: 0;
    padding: 0;
  }
  .options {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
  }
  .options label {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }
  .number span {
    min-width: 6rem;
  }
  .number input[type="range"] {
    flex: 1;
    max-width: 14rem;
  }
  .number input[type="number"] {
    width: 4.5rem;
  }
  .separator {
    width: 4.5rem;
  }
  .output {
    padding: 0.6rem 0.75rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: var(--soft);
    min-height: 1.4em;
  }
  .output .value {
    display: block;
    font-size: 1.1rem;
    overflow-wrap: anywhere;
    user-select: all;
  }
  /* A new value fades in (opacity only; Lively). */
  :global(:root[data-decor="lively"]) .fade {
    animation: fade-in var(--t-mid) var(--ease) both;
  }
  @keyframes fade-in {
    from {
      opacity: 0;
    }
  }
  .actions {
    flex-wrap: wrap;
  }
</style>
