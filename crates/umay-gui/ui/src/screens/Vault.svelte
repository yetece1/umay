<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    listItems,
    lock,
    searchItems,
    selectVault,
    type AppStatus,
    type ItemKind,
    type ItemSummary,
    type ItemView,
    type NoticeDto,
    type StateOp,
  } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import {
    errorMessage,
    filterRows,
    noticeText,
    queryTooLong,
    toCmdError,
    viewKind,
    type ListView,
    type Message,
    type Screen,
  } from "../lib/state";
  import { motionAllowed, requestSweep, SWEEP_MS, takeSweep } from "../lib/animate";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import Emblem from "../components/Emblem.svelte";
  import ItemDetail from "../components/ItemDetail.svelte";
  import ItemForm from "../components/ItemForm.svelte";
  import ItemList from "../components/ItemList.svelte";
  import Sidebar from "../components/Sidebar.svelte";
  import Audit from "./Audit.svelte";
  import GeneratorTool from "./GeneratorTool.svelte";
  import Settings from "./Settings.svelte";
  import Transfer from "./Transfer.svelte";

  // The unlocked vault: sidebar, item list and the open item. The parent
  // re-creates this screen when the current vault changes. A lock from
  // anywhere reloads the whole page (lock watcher), so nothing here has to
  // notice it.
  let {
    status,
    notices,
    onlocked,
    ondismiss,
    onswitched,
    onneedsunlock,
    onnotices,
    onvaultschanged,
  }: {
    status: AppStatus;
    notices: NoticeDto[];
    onlocked: () => void | Promise<void>;
    ondismiss: () => void;
    /** Another unlocked vault became the current one. */
    onswitched: () => void | Promise<void>;
    /** A vault the agent has locked was picked: show the unlock screen for it. */
    onneedsunlock: (vaultId: string) => void;
    /** Notices of a write (create, update, trash, restore, delete) to add to the banner. */
    onnotices: (notices: NoticeDto[]) => void;
    /** The settings created, added, forgot or re-defaulted a vault: re-read the status. */
    onvaultschanged: () => Promise<AppStatus | null>;
  } = $props();

  // The route guarantees a current vault while this screen is shown.
  const vaultId = $derived(status.current ?? "");
  const unlockedIds = $derived(status.agent.state === "Running" ? status.agent.unlocked : []);
  const vaultName = $derived(status.vaults.find((v) => v.id === vaultId)?.name ?? "");

  let view = $state<ListView>("all");
  // A tool or the settings replace the list and detail panes while shown.
  let screen = $state<Screen>("items");

  // Screen changes replay the entrance (never the first screen: the unlock
  // animation covers that). Only the screen identity counts, so unrelated
  // updates never remount a stateful screen.
  let lastScreen: Screen = "items";
  let screenChanges = $state(0);
  $effect.pre(() => {
    if (screen !== lastScreen) {
      lastScreen = screen;
      screenChanges += 1;
    }
  });

  // The wing sweep after a vault switch. Restarting removes the marker,
  // forces a reflow and sets it again, so quick switches never stack.
  let sweepEl = $state<HTMLElement | null>(null);
  let sweepTimer: ReturnType<typeof setTimeout> | undefined;
  function playSweep(): void {
    if (!sweepEl) return;
    clearTimeout(sweepTimer);
    delete sweepEl.dataset.sweep;
    void sweepEl.offsetWidth;
    sweepEl.dataset.sweep = "";
    const el = sweepEl;
    sweepTimer = setTimeout(() => delete el.dataset.sweep, SWEEP_MS);
  }
  onMount(() => {
    if (takeSweep() && motionAllowed()) playSweep();
  });
  onDestroy(() => clearTimeout(sweepTimer));
  let query = $state("");
  let rows = $state<ItemSummary[]>([]);
  let loading = $state(false);
  let listError = $state<Message | null>(null);
  let selectedId = $state<string | null>(null);
  let locking = $state(false);
  let lockError = $state<Message | null>(null);

  // The edit form replaces the detail pane while open. Leaving it with
  // unsaved changes (another item, view, tool or vault) asks first.
  let editing = $state<{ new: ItemKind } | { edit: ItemView } | null>(null);
  let formDirty = $state(false);
  let pendingLeave = $state<(() => void) | null>(null);

  /** Runs `action` after closing the form; asks first if it has unsaved changes. */
  function leaveForm(action: () => void): void {
    if (editing !== null && formDirty) {
      pendingLeave = action;
      return;
    }
    editing = null;
    formDirty = false;
    action();
  }

  function confirmLeave(): void {
    const action = pendingLeave;
    pendingLeave = null;
    editing = null;
    formDirty = false;
    action?.();
  }

  function closeForm(): void {
    editing = null;
    formDirty = false;
  }

  // The detail of an item just saved glows once; any other pick clears it.
  let glowId = $state<string | null>(null);
  let glowTimer: ReturnType<typeof setTimeout> | undefined;

  function saved(id: string): void {
    closeForm();
    selectedId = id;
    glowId = id;
    clearTimeout(glowTimer);
    glowTimer = setTimeout(() => (glowId = null), 1000);
    void load();
  }

  /** The audit's Edit: back to the items, with the form open on that item. */
  function editFromTool(v: ItemView): void {
    screen = "items";
    selectedId = v.id;
    editing = { edit: v };
    void load();
  }

  // The row of a trashed, restored or deleted item slides out before the
  // list is read again. Without motion `animationend` never fires, so that
  // case finishes at once, and a timer guarantees no row can stay stuck.
  const LEAVE_FALLBACK_MS = 700;
  let leavingId = $state<string | null>(null);
  let leaveTimer: ReturnType<typeof setTimeout> | undefined;

  let settling = false;

  function finishLeave(): void {
    clearTimeout(leaveTimer);
    if (leavingId === null || settling) return;
    // The row stays hidden until the reload settles, or it would flash back.
    const id = leavingId;
    settling = true;
    void load().finally(() => {
      settling = false;
      if (leavingId === id) leavingId = null;
    });
  }

  function stateChanged(op: StateOp): void {
    const id = selectedId;
    if (op === "delete") {
      selectedId = null;
    }
    if (id === null || settling || !motionAllowed()) {
      void load();
      return;
    }
    leavingId = id;
    clearTimeout(leaveTimer);
    leaveTimer = setTimeout(finishLeave, LEAVE_FALLBACK_MS);
  }

  // The Trash view is filtered here, over the loaded rows; the other views
  // ask the agent (`search_items`).
  const items = $derived(view === "trash" ? filterRows(rows, query) : rows);
  const emptyKey = $derived<MessageKey>(
    query.trim() !== "" ? "list.noMatches" : view === "trash" ? "list.emptyTrash" : "list.empty",
  );

  // Only the newest load may write the list: an older, slower reply is dropped.
  let generation = 0;
  let debounce: ReturnType<typeof setTimeout> | null = null;

  function cancelDebounce(): void {
    if (debounce !== null) {
      clearTimeout(debounce);
      debounce = null;
    }
  }

  async function load(): Promise<void> {
    cancelDebounce();
    const mine = ++generation;
    const q = query.trim();
    loading = true;
    listError = null;
    try {
      let next: ItemSummary[];
      if (view === "trash") {
        next = await listItems(vaultId, true);
      } else if (q === "") {
        next = await listItems(vaultId, false, viewKind(view));
      } else if (queryTooLong(q)) {
        if (mine === generation) {
          rows = [];
          listError = { key: "list.queryTooLong" };
        }
        return;
      } else {
        const kind = viewKind(view);
        next = (await searchItems(vaultId, q)).filter((r) => kind === undefined || r.kind === kind);
      }
      if (mine === generation) {
        rows = next;
      }
    } catch (e) {
      if (mine === generation) {
        rows = [];
        listError = errorMessage(toCmdError(e));
      }
    } finally {
      if (mine === generation) {
        loading = false;
      }
    }
  }

  function setQuery(next: string): void {
    query = next;
    cancelDebounce();
    if (view !== "trash") {
      debounce = setTimeout(() => void load(), 250);
    }
  }

  function setView(next: ListView): void {
    const fromTool = screen !== "items";
    screen = "items";
    if (next === view) {
      // Back from the tool: the list may have changed meanwhile.
      if (fromTool) {
        void load();
      }
      return;
    }
    view = next;
    selectedId = null;
    void load();
  }

  async function pickVault(id: string): Promise<void> {
    if (id === vaultId) {
      return;
    }
    listError = null;
    try {
      if (await selectVault(id)) {
        // The new vault screen sweeps the wings across once it mounts.
        requestSweep();
        await onswitched();
      } else {
        onneedsunlock(id);
      }
    } catch (e) {
      listError = errorMessage(toCmdError(e));
    }
  }

  async function doLock(): Promise<void> {
    locking = true;
    lockError = null;
    try {
      await lock();
    } catch (e) {
      lockError = errorMessage(toCmdError(e));
      locking = false;
      return;
    }
    locking = false;
    await onlocked();
  }

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    clearTimeout(leaveTimer);
    clearTimeout(glowTimer);
    cancelDebounce();
    // A list reply that arrives after unmount no longer matches and is dropped.
    generation++;
  });
</script>

<svelte:window onfocus={() => void load()} />

<div class="vault">
  <Sidebar
    vaults={status.vaults}
    currentId={vaultId}
    {unlockedIds}
    {view}
    {screen}
    {locking}
    onview={(next) => leaveForm(() => setView(next))}
    onscreen={(next) => leaveForm(() => (screen = next))}
    onvault={(id) => leaveForm(() => void pickVault(id))}
    onlock={() => void doLock()}
  />

  <div class="content">
    {#if lockError !== null}
      <p class="error banner" role="alert">{$i18n.t(lockError.key, lockError.params)}</p>
    {/if}
    {#if notices.length > 0}
      <aside class="banner">
        <h2>{$i18n.t("notices.title")}</h2>
        <ul>
          {#each notices as notice, i (i)}
            {@const text = noticeText(notice)}
            <li>
              {#if "pluralKey" in text}
                {$i18n.tn(text.pluralKey, text.count)}
              {:else}
                {$i18n.t(text.key, text.params)}
              {/if}
            </li>
          {/each}
        </ul>
        <button type="button" onclick={ondismiss}>{$i18n.t("notices.dismiss")}</button>
      </aside>
    {/if}

    {#key screen}
    <div class="screen" class:m-enter={screenChanges > 0}>
      {#if screen === "generator"}
        <GeneratorTool {vaultId} />
      {:else if screen === "audit"}
        <Audit {vaultId} onedit={editFromTool} {onnotices} />
      {:else if screen === "transfer"}
        <!-- An import changed the items: the list is read again for when it is shown. -->
        <Transfer {vaultId} {vaultName} onimported={() => void load()} {onnotices} />
      {:else if screen === "settings"}
        <Settings
          {vaultId}
          vaults={status.vaults}
          kitPending={status.kitPending}
          {onnotices}
          {onvaultschanged}
        />
      {:else}
        <div class="panes">
          <ItemList
            {items}
            {selectedId}
            {query}
            {loading}
            error={listError}
            {emptyKey}
            epoch={`${vaultId}:${view}`}
            {leavingId}
            onleft={finishLeave}
            onquery={setQuery}
            onselect={(id) => leaveForm(() => ((selectedId = id), (glowId = null)))}
            onrefresh={() => void load()}
            onnew={view === "trash" ? undefined : (kind) => leaveForm(() => (editing = { new: kind }))}
          />

          {#if editing !== null}
            {#key editing}
              <ItemForm
                {vaultId}
                mode={editing}
                bind:dirty={formDirty}
                onsaved={saved}
                oncancel={closeForm}
                onrefresh={() => void load()}
                {onnotices}
              />
            {/key}
          {:else if selectedId === null}
            <section class="detail empty">
              <p class="dim">{$i18n.t("detail.none")}</p>
            </section>
          {:else}
            {#key selectedId}
              <ItemDetail
                {vaultId}
                itemId={selectedId}
                glow={glowId === selectedId}
                onchanged={() => void load()}
                onedit={(v) => ((glowId = null), (editing = { edit: v }))}
                onstatechanged={stateChanged}
                {onnotices}
              />
            {/key}
          {/if}
        </div>
      {/if}
    </div>
    {/key}

    <!-- Decorative; shown only while data-sweep is set (playSweep). -->
    <div class="sweep" bind:this={sweepEl} aria-hidden="true">
      <div class="sweep-emblem"><Emblem size="xl" state="open" /></div>
    </div>
  </div>
</div>

{#if pendingLeave !== null}
  <ConfirmDialog
    title={$i18n.t("form.leaveTitle")}
    body={$i18n.t("form.leaveBody")}
    confirmLabel={$i18n.t("form.leaveConfirm")}
    danger
    onconfirm={confirmLeave}
    oncancel={() => (pendingLeave = null)}
  />
{/if}

<style>
  /* Wraps whichever screen is shown so its entrance can replay. */
  .screen {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  /* The vault switch sweep: wings pass over the content for --sweep. */
  .sweep {
    display: none;
    position: absolute;
    inset: 0;
    z-index: 5;
    align-items: center;
    justify-content: center;
    pointer-events: none;
  }
  .sweep:global([data-sweep]) {
    display: flex;
    animation: sweep-veil var(--t-sweep) var(--ease) both;
  }
  @keyframes sweep-veil {
    0% {
      opacity: 0;
    }
    35% {
      opacity: 1;
    }
    100% {
      opacity: 0;
    }
  }
</style>
