<script lang="ts">
  import { onMount } from "svelte";
  import type { VaultDto } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { LIST_VIEWS, type ListView, type Screen } from "../lib/state";
  import Emblem from "./Emblem.svelte";
  import Icon, { type IconName } from "./Icon.svelte";
  import VaultMark from "./VaultMark.svelte";

  let {
    vaults,
    currentId,
    unlockedIds,
    view,
    screen,
    locking,
    onview,
    onscreen,
    onvault,
    onlock,
  }: {
    vaults: VaultDto[];
    currentId: string;
    unlockedIds: string[];
    view: ListView;
    /** What the main area shows; a tool or settings replace the item list. */
    screen: Screen;
    locking: boolean;
    onview: (view: ListView) => void;
    onscreen: (screen: Exclude<Screen, "items">) => void;
    onvault: (vaultId: string) => void;
    onlock: () => void;
  } = $props();

  const VIEW_KEYS: Record<ListView, MessageKey> = {
    all: "view.all",
    login: "view.login",
    note: "view.note",
    card: "view.card",
    identity: "view.identity",
    totp: "view.totp",
    trash: "view.trash",
  };

  const VIEW_ICONS: Record<ListView, IconName> = {
    all: "all",
    login: "login",
    note: "note",
    card: "card",
    identity: "identity",
    totp: "totp",
    trash: "trash",
  };

  const TOOLS: readonly { screen: Exclude<Screen, "items">; key: MessageKey; icon: IconName }[] = [
    { screen: "generator", key: "tool.generator", icon: "wand" },
    { screen: "audit", key: "tool.audit", icon: "shield" },
    { screen: "transfer", key: "tool.transfer", icon: "external" },
  ];

  const tool = $derived(screen !== "items");

  // One sliding highlight follows the chosen view, tool or settings entry
  // (`data-slide`); the vault list keeps its own selected look. Plain
  // `.selected` styling stays the indicator when it is not shown (Calm).
  let nav = $state<HTMLElement | null>(null);
  let slideY = $state(0);
  let slideH = $state(0);
  let placed = $state(false);
  let animated = $state(false);

  function place(): void {
    const active = nav?.querySelector<HTMLElement>('[data-slide][aria-current="true"]');
    if (!active) {
      placed = false;
      return;
    }
    slideY = active.offsetTop;
    slideH = active.offsetHeight;
    placed = true;
  }

  // After the DOM follows the active entry (and when the list of vaults or
  // the language changes the layout).
  $effect(() => {
    void [view, screen, vaults.length, $i18n];
    place();
  });

  // The first position must not slide in from the top.
  $effect(() => {
    if (!placed || animated) return;
    const frame = requestAnimationFrame(() => (animated = true));
    return () => cancelAnimationFrame(frame);
  });

  onMount(() => {
    if (!nav || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(place);
    observer.observe(nav);
    // Buttons can move without the nav resizing (a wrapped vault name, a
    // badge), so the lists and the bottom group are watched as well.
    for (const el of nav.querySelectorAll("ul, .bottom")) observer.observe(el);
    return () => observer.disconnect();
  });
</script>

<nav class="sidebar" aria-label={$i18n.t("sidebar.label")} bind:this={nav}>
  <span
    class="indicator"
    class:on={placed}
    class:animated
    aria-hidden="true"
    style:transform="translateY({slideY}px)"
    style:height="{slideH}px"
  ></span>
  <div class="brand">
    <Emblem size="m" />
    <span>{$i18n.t("app.title")}</span>
  </div>
  <h2 class="heading">{$i18n.t("sidebar.vaults")}</h2>
  <ul>
    {#each vaults as vault (vault.id)}
      {@const unlocked = unlockedIds.includes(vault.id)}
      <li>
        <button
          type="button"
          class="nav"
          class:selected={vault.id === currentId}
          aria-current={vault.id === currentId}
          onclick={() => onvault(vault.id)}
        >
          <VaultMark color={vault.color} icon={vault.icon} />
          <span class="grow">{vault.name}</span>
          <span class="lockstate"><Icon name={unlocked ? "unlocked" : "lock"} size={14} /></span>
          <span class="visually-hidden">
            {$i18n.t(unlocked ? "sidebar.vaultUnlocked" : "sidebar.vaultLocked")}
          </span>
        </button>
      </li>
    {/each}
  </ul>

  <h2 class="heading">{$i18n.t("sidebar.items")}</h2>
  <ul>
    {#each LIST_VIEWS as v (v)}
      <li>
        <button
          type="button"
          class="nav"
          data-slide
          class:selected={!tool && v === view}
          aria-current={!tool && v === view}
          onclick={() => onview(v)}
        >
          <Icon name={VIEW_ICONS[v]} />
          <span class="grow">{$i18n.t(VIEW_KEYS[v])}</span>
        </button>
      </li>
    {/each}
  </ul>

  <h2 class="heading">{$i18n.t("sidebar.tools")}</h2>
  <ul>
    {#each TOOLS as entry (entry.screen)}
      <li>
        <button
          type="button"
          class="nav"
          data-slide
          class:selected={screen === entry.screen}
          aria-current={screen === entry.screen}
          onclick={() => onscreen(entry.screen)}
        >
          <Icon name={entry.icon} />
          <span class="grow">{$i18n.t(entry.key)}</span>
        </button>
      </li>
    {/each}
  </ul>

  <div class="bottom">
    <button
      type="button"
      class="nav"
      data-slide
      class:selected={screen === "settings"}
      aria-current={screen === "settings"}
      onclick={() => onscreen("settings")}
    >
      <Icon name="settings" />
      <span class="grow">{$i18n.t("settings.title")}</span>
    </button>
    <button type="button" class="nav" disabled={locking} onclick={onlock}>
      <Icon name="lock" />
      <span class="grow">{$i18n.t(locking ? "vault.locking" : "vault.lock")}</span>
    </button>
  </div>
</nav>

<style>
  .indicator {
    display: none;
    position: absolute;
    top: 0;
    left: 0.6rem;
    right: 0.6rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-s);
    background: var(--glass);
    box-shadow: var(--shadow-1);
    pointer-events: none;
  }
  /* Only the lively look slides it; Calm keeps the plain selected style. */
  :global(:root[data-decor="lively"]) .indicator.on {
    display: block;
  }
  :global(:root[data-decor="lively"]) .indicator.animated {
    transition: transform var(--t-mid) var(--spring);
  }
  :global(:root[data-decor="lively"] .sidebar .indicator.on ~ * button.nav.selected[data-slide]) {
    background: none;
    border-color: transparent;
    box-shadow: none;
  }
  :global(.sidebar button.nav) {
    position: relative;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.1rem 0.4rem 0.35rem;
    font-size: 1.05rem;
    font-weight: 700;
  }
  .lockstate {
    display: inline-flex;
    color: var(--muted);
  }
</style>
