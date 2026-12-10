<script lang="ts">
  import { onDestroy } from "svelte";
  import { motionAllowed, staggerDelay } from "../lib/animate";
  import type { ItemKind, ItemSummary } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { shownTitle, type Message } from "../lib/state";
  import Avatar from "./Avatar.svelte";
  import Emblem from "./Emblem.svelte";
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
    epoch,
    leavingId = null,
    onleft,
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
    /** Changes with the vault or view: the entrance replays (not on a search). */
    epoch: string;
    /** The row that slides out (item left this view). */
    leavingId?: string | null;
    /** The leaving row finished its exit (or motion is off). */
    onleft?: () => void;
  } = $props();

  // The staggered entrance runs for the first rows after the epoch changes,
  // then the class is dropped so search results never re-animate.
  let staggering = $state(false);
  let seenEpoch: string | null = null;
  let waiting = false;
  let staggerTimer: ReturnType<typeof setTimeout> | undefined;
  $effect.pre(() => {
    if (epoch !== seenEpoch) {
      seenEpoch = epoch;
      waiting = true;
      staggering = false;
      clearTimeout(staggerTimer);
    }
    if (waiting && !loading && items.length > 0) {
      waiting = false;
      staggering = motionAllowed();
      staggerTimer = setTimeout(() => (staggering = false), 1000);
    }
  });
  onDestroy(() => clearTimeout(staggerTimer));

  // The leaving row's height when it starts to leave, so the collapse is tight.
  const rowEls: Record<string, HTMLElement | undefined> = {};
  let leaveH = $state<number | null>(null);
  $effect(() => {
    leaveH = leavingId === null ? null : (rowEls[leavingId]?.offsetHeight ?? null);
  });

  function rowEnded(e: AnimationEvent): void {
    if (e.target === e.currentTarget && e.animationName === "m-leave") onleft?.();
  }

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
    {#if !loading && error === null && emptyKey === "list.empty"}
      <div class="empty-emblem"><Emblem size="xl" breathe /></div>
    {/if}
    <p class="empty dim">{$i18n.t(loading ? "loading" : emptyKey)}</p>
  {:else}
    <ul aria-busy={loading} class:m-stagger={staggering}>
      {#each items as item, index (item.id)}
        {@const title = shownTitle(item.title)}
        <li
          class:m-leave={item.id === leavingId}
          style:--leave-h={item.id === leavingId && leaveH !== null ? `${leaveH}px` : null}
          bind:this={rowEls[item.id]}
          style:--d="{staggerDelay(index)}ms"
          onanimationend={rowEnded}
        >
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
  .empty-emblem {
    display: flex;
    justify-content: center;
    padding: 1.5rem 0 0.5rem;
  }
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
