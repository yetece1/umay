<script lang="ts">
  import { tick } from "svelte";
  import { revealField, type CmdError, type CustomFieldType } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { MAX_CUSTOM_FIELDS, newCustomEntry, type CustomEntry } from "../lib/patch";
  import { toCmdError } from "../lib/state";
  import Icon from "./Icon.svelte";

  // The custom fields of an edit form: add, rename, change the type,
  // reveal or change a stored hidden value, reorder, remove. A stored hidden
  // value reaches this component only when the user reveals that one field;
  // it lives in `entries` (the form's state) and nowhere else.
  let {
    entries = $bindable(),
    vaultId,
    itemId,
    revision,
    invalid = false,
    disabled = false,
    onerror,
  }: {
    entries: CustomEntry[];
    vaultId: string;
    /** The stored item, or `null` for a new one. */
    itemId: string | null;
    /** Revision of the view the stored entries were taken from. */
    revision: number | null;
    invalid?: boolean;
    disabled?: boolean;
    /** A reveal failed. */
    onerror: (e: CmdError) => void;
  } = $props();

  const TYPES: readonly { value: CustomFieldType; key: MessageKey }[] = [
    { value: "text", key: "custom.type.text" },
    { value: "hidden", key: "custom.type.hidden" },
    { value: "url", key: "custom.type.url" },
  ];

  const groupId = $props.id();
  let list = $state<HTMLOListElement | null>(null);
  let revealing = $state<number | null>(null);

  function hasLineBreak(s: string): boolean {
    return /[\r\n]/.test(s);
  }

  async function add(): Promise<void> {
    entries.push(newCustomEntry());
    await tick();
    list?.querySelector<HTMLInputElement>("li:last-child input.name")?.focus();
  }

  function remove(i: number): void {
    entries[i].value = "";
    entries.splice(i, 1);
  }

  function move(i: number, by: -1 | 1): void {
    const j = i + by;
    if (j < 0 || j >= entries.length) {
      return;
    }
    const [e] = entries.splice(i, 1);
    entries.splice(j, 0, e);
  }

  async function reveal(entry: CustomEntry): Promise<void> {
    if (itemId === null || revision === null || entry.index === null) {
      return;
    }
    const key = entry.key;
    revealing = key;
    try {
      const v = (await revealField(vaultId, itemId, revision, { field: "custom", index: entry.index }))
        .value;
      // The row may have been removed, or Change picked, while the request ran.
      const e = entries.find((x) => x.key === key);
      if (e !== undefined && e.origValue === null && !e.replace) {
        e.origValue = v;
        e.locked = hasLineBreak(v);
        e.value = e.locked ? "" : v;
        e.shown = true;
      }
    } catch (err) {
      onerror(toCmdError(err));
    } finally {
      revealing = null;
    }
  }

  async function change(entry: CustomEntry, input: string): Promise<void> {
    entry.replace = true;
    entry.value = "";
    entry.shown = false;
    await tick();
    document.getElementById(input)?.focus();
  }

  function undoChange(entry: CustomEntry): void {
    entry.replace = false;
    entry.value = "";
  }

  function replaceLocked(entry: CustomEntry): void {
    entry.locked = false;
    entry.value = "";
  }

  function inputType(entry: CustomEntry): "password" | "text" | "url" {
    if (entry.fieldType === "hidden") {
      return entry.shown ? "text" : "password";
    }
    return entry.fieldType === "url" ? "url" : "text";
  }
</script>

<div class="row" class:invalid role="group" aria-labelledby={groupId}>
  <div class="label" id={groupId}>{$i18n.t("custom.title")}</div>
  <div class="body">
    {#if entries.length > 0}
      <ol class="entries" bind:this={list}>
        {#each entries as entry, i (entry.key)}
          {@const valueId = `${groupId}-v${entry.key}`}
          <li class="entry">
            <div class="line">
              <input
                class="grow-input name"
                type="text"
                autocomplete="off"
                spellcheck="false"
                placeholder={$i18n.t("custom.name")}
                aria-label={$i18n.t("custom.name")}
                aria-invalid={invalid && entry.name.trim() === ""}
                {disabled}
                bind:value={entry.name}
              />
              <select aria-label={$i18n.t("custom.type")} {disabled} bind:value={entry.fieldType}>
                {#each TYPES as t (t.value)}
                  <option value={t.value}>{$i18n.t(t.key)}</option>
                {/each}
              </select>
              <button
                type="button"
                class="tool"
                disabled={disabled || i === 0}
                title={$i18n.t("custom.moveUp")}
                onclick={() => move(i, -1)}
              >
                <Icon name="up" />
                <span class="visually-hidden">{$i18n.t("custom.moveUp")}</span>
              </button>
              <button
                type="button"
                class="tool"
                disabled={disabled || i === entries.length - 1}
                title={$i18n.t("custom.moveDown")}
                onclick={() => move(i, 1)}
              >
                <Icon name="down" />
                <span class="visually-hidden">{$i18n.t("custom.moveDown")}</span>
              </button>
              <button
                type="button"
                class="tool"
                {disabled}
                title={$i18n.t("custom.remove")}
                onclick={() => remove(i)}
              >
                <Icon name="close" />
                <span class="visually-hidden">{$i18n.t("custom.remove")}</span>
              </button>
            </div>

            <div class="line value-line">
              {#if entry.locked}
                {#if entry.fieldType !== "hidden" && entry.origValue !== null}
                  <span class="value multiline">{entry.origValue}</span>
                {/if}
                <span class="sub grow-text">{$i18n.t("form.multiline")}</span>
                <button type="button" class="tool" {disabled} onclick={() => replaceLocked(entry)}>
                  {$i18n.t("form.replace")}
                </button>
              {:else if entry.origValue === null && !entry.replace}
                <span class="value dim">
                  <span class="mono">••••••••</span>
                  {$i18n.t("secret.unchanged")}
                </span>
                <button
                  type="button"
                  class="tool"
                  disabled={disabled || revealing === entry.key}
                  onclick={() => reveal(entry)}
                >
                  <Icon name="eye" />
                  <span>{$i18n.t("field.reveal")}</span>
                </button>
                <button type="button" class="tool" {disabled} onclick={() => change(entry, valueId)}>
                  {$i18n.t("secret.change")}
                </button>
              {:else}
                <input
                  id={valueId}
                  class="grow-input"
                  class:mono={entry.fieldType === "hidden"}
                  type={inputType(entry)}
                  autocomplete="off"
                  spellcheck="false"
                  placeholder={$i18n.t("custom.value")}
                  aria-label={$i18n.t("custom.valueOf", { name: entry.name })}
                  {disabled}
                  bind:value={entry.value}
                />
                {#if entry.fieldType === "hidden" && entry.value !== ""}
                  <button type="button" class="tool" onclick={() => (entry.shown = !entry.shown)}>
                    <Icon name={entry.shown ? "eyeOff" : "eye"} />
                    <span>{$i18n.t(entry.shown ? "secret.hide" : "secret.show")}</span>
                  </button>
                {/if}
                {#if entry.replace}
                  <button type="button" class="tool" {disabled} onclick={() => undoChange(entry)}>
                    {$i18n.t("secret.undo")}
                  </button>
                {/if}
              {/if}
            </div>
          </li>
        {/each}
      </ol>
    {/if}
    <button
      type="button"
      class="tool"
      disabled={disabled || entries.length >= MAX_CUSTOM_FIELDS}
      onclick={add}
    >
      <Icon name="plus" />
      <span>{$i18n.t("custom.add")}</span>
    </button>
  </div>
</div>

<style>
  .entries {
    list-style: none;
    margin: 0 0 0.35rem;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }
  .entry {
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    padding: 0.4rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
  }
  select {
    padding: 0.25rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: var(--soft);
    color: inherit;
    font: inherit;
    font-size: 0.9em;
  }
  .grow-text {
    flex: 1;
  }
</style>
