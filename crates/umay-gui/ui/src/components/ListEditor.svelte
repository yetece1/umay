<script lang="ts">
  import { tick } from "svelte";
  import { i18n } from "../lib/i18n";
  import { MAX_LIST_ENTRIES, newKey, type ListEntry } from "../lib/patch";
  import Icon from "./Icon.svelte";

  // An editable list of one-line strings (a login's URLs, an item's tags).
  // Blank rows are dropped by the Rust side when the item is saved.
  let {
    items = $bindable(),
    label,
    addLabel,
    removeLabel,
    invalid = false,
    disabled = false,
  }: {
    items: ListEntry[];
    label: string;
    addLabel: string;
    /** Accessible name of each row's Remove button. */
    removeLabel: string;
    invalid?: boolean;
    disabled?: boolean;
  } = $props();

  const groupId = $props.id();
  let list = $state<HTMLUListElement | null>(null);

  async function add(): Promise<void> {
    items.push({ key: newKey(), value: "" });
    await tick();
    list?.querySelector<HTMLInputElement>("li:last-child input")?.focus();
  }

  function remove(i: number): void {
    items.splice(i, 1);
  }
</script>

<div class="row" class:invalid role="group" aria-labelledby={groupId}>
  <div class="label" id={groupId}>{label}</div>
  <div class="body">
    {#if items.length > 0}
      <ul class="entries" bind:this={list}>
        {#each items as item, i (item.key)}
          <li class="line">
            <input
              class="grow-input"
              type="text"
              autocomplete="off"
              spellcheck="false"
              aria-label={label}
              aria-invalid={invalid}
              {disabled}
              bind:value={item.value}
            />
            <button
              type="button"
              class="tool"
              {disabled}
              title={removeLabel}
              onclick={() => remove(i)}
            >
              <Icon name="close" />
              <span class="visually-hidden">{removeLabel}</span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
    <button
      type="button"
      class="tool"
      disabled={disabled || items.length >= MAX_LIST_ENTRIES}
      onclick={add}
    >
      <Icon name="plus" />
      <span>{addLabel}</span>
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
    gap: 0.3rem;
  }
</style>
