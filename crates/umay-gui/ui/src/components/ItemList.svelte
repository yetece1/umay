<script lang="ts">
  import type { ItemKind, ItemSummary } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { shownTitle, type Message } from "../lib/state";
  import Avatar from "./Avatar.svelte";
  import Icon from "./Icon.svelte";

  let {
    items,
    selectedId,
    query,
    loading,
    error,
    emptyKey,
    onquery,
    onselect,
    onrefresh,
    onnew,
  }: {
    items: ItemSummary[];
    selectedId: string | null;
    query: string;
    loading: boolean;
    error: Message | null;
    /** Shown when the list is empty. */
    emptyKey: MessageKey;
    onquery: (query: string) => void;
    onselect: (id: string) => void;
    onrefresh: () => void;
    /** Starts a new item of the picked kind; absent: no "New" button (Trash view). */
    onnew?: (kind: ItemKind) => void;
  } = $props();

  const KINDS: readonly ItemKind[] = ["login", "note", "card", "identity", "totp"];
  const menuId = $props.id();
  let picking = $state(false);

  function pick(kind: ItemKind): void {
    picking = false;
    onnew?.(kind);
  }

  function menuKey(e: KeyboardEvent): void {
    if (e.key === "Escape") {
      picking = false;
    }
  }
</script>

<section class="list">
  <div class="search">
    <label class="field">
      <Icon name="search" />
      <span class="visually-hidden">{$i18n.t("list.search")}</span>
      <input
        type="search"
        value={query}
        placeholder={$i18n.t("list.search")}
        autocomplete="off"
        spellcheck={false}
        oninput={(e) => onquery(e.currentTarget.value)}
      />
    </label>
    <button
      type="button"
      class="tool"
      disabled={loading}
      onclick={onrefresh}
      title={$i18n.t("list.refresh")}
    >
      <Icon name="refresh" />
      <span class="visually-hidden">{$i18n.t("list.refresh")}</span>
    </button>
    {#if onnew !== undefined}
      <button
        type="button"
        class="tool"
        aria-expanded={picking}
        aria-controls={menuId}
        onclick={() => (picking = !picking)}
      >
        <Icon name="plus" />
        <span>{$i18n.t("list.new")}</span>
      </button>
    {/if}
  </div>
  {#if picking && onnew !== undefined}
    <div class="picker" id={menuId} role="group" aria-label={$i18n.t("list.newKind")}>
      {#each KINDS as kind (kind)}
        <button type="button" class="nav" onclick={() => pick(kind)} onkeydown={menuKey}>
          <Icon name={kind} />
          <span>{$i18n.t(`kind.${kind}`)}</span>
        </button>
      {/each}
    </div>
  {/if}

  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}

  {#if items.length === 0}
    <p class="empty dim">{$i18n.t(loading ? "loading" : emptyKey)}</p>
  {:else}
    <ul aria-busy={loading}>
      {#each items as item (item.id)}
        {@const title = shownTitle(item.title)}
        <li>
          <button
            type="button"
            class="item"
            class:selected={item.id === selectedId}
            aria-current={item.id === selectedId}
            onclick={() => onselect(item.id)}
          >
            <span class="face">
              <Avatar title={title ?? ""} />
              <span class="kind" title={$i18n.t(`kind.${item.kind}`)}>
                <Icon name={item.kind} size={11} />
              </span>
            </span>
            <span class="text">
              <span class="title" class:dim={title === null}>{title ?? $i18n.t("item.untitled")}</span>
              {#if item.subtitle !== ""}
                <span class="subtitle">{item.subtitle}</span>
              {/if}
            </span>
            {#if item.favourite}
              <span class="star" title={$i18n.t("item.favourite")}>
                <Icon name="star" filled />
              </span>
            {/if}
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</section>

<style>
  .picker {
    display: flex;
    flex-direction: column;
    gap: 0.1rem;
    margin: 0 0.6rem 0.4rem;
    padding: 0.35rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
  }
  /* The kind, as a small badge on the avatar's corner. */
  .face {
    position: relative;
    display: inline-flex;
    flex: none;
  }
  .kind {
    position: absolute;
    right: -0.3rem;
    bottom: -0.3rem;
    display: inline-flex;
    padding: 0.15rem;
    border-radius: 50%;
    border: 1px solid var(--line);
    /* Opaque, so the icon never sits on the tile colour. */
    background: var(--bg-base);
    color: var(--ink);
  }
</style>
