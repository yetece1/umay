<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    audit,
    breachAll,
    type AuditRow,
    type BreachStatus,
    type ItemView,
    type NoticeDto,
    type StateOp,
  } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { breachText, errorMessage, shownTitle, toCmdError, type Message } from "../lib/state";
  import { SCORE_KEYS } from "../lib/strength";
  import BreachConsent from "../components/BreachConsent.svelte";
  import Icon from "../components/Icon.svelte";
  import ItemDetail from "../components/ItemDetail.svelte";
  import PasswordPrompt from "../components/PasswordPrompt.svelte";

  // The password audit: weak and reused logins from the agent, and on
  // request a breach check of the whole vault (consent, then the master
  // password: `breach_all` opens the vault directly). The results live in
  // this component only: they go when the screen is left, and a lock
  // reloads the page.
  let {
    vaultId,
    onedit,
    onnotices,
  }: {
    vaultId: string;
    /** Opens the edit form on this view of the item (leaves the audit). */
    onedit: (view: ItemView) => void;
    onnotices: (notices: NoticeDto[]) => void;
  } = $props();

  type Filter = "all" | "weak" | "reused" | "breached";

  let rows = $state<AuditRow[] | null>(null);
  let loading = $state(false);
  let error = $state<Message | null>(null);
  let filter = $state<Filter>("all");
  let selectedId = $state<string | null>(null);

  /** Breach results by item id; empty until a check ran. */
  let breaches = $state<Record<string, BreachStatus>>({});
  let checked = $state(false);
  let step = $state<"consent" | "password" | null>(null);
  let checking = $state(false);
  let promptError = $state<Message | null>(null);

  let destroyed = false;
  let generation = 0;

  async function load(): Promise<void> {
    const mine = ++generation;
    loading = true;
    error = null;
    try {
      const next = await audit(vaultId);
      if (mine === generation) {
        rows = next;
        if (selectedId !== null && !next.some((r) => r.itemId === selectedId)) {
          selectedId = null;
        }
      }
    } catch (e) {
      if (mine === generation) {
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (mine === generation) {
        loading = false;
      }
    }
  }

  async function checkAll(password: string): Promise<void> {
    if (checking) {
      return;
    }
    checking = true;
    promptError = null;
    try {
      // The password goes straight into the request; nothing keeps it.
      const result = await breachAll(vaultId, password);
      if (destroyed) {
        return;
      }
      // Opening the vault may have merged a sync conflict copy.
      onnotices(result.notices);
      const next: Record<string, BreachStatus> = {};
      for (const r of result.rows) {
        next[r.itemId] = r.breach;
      }
      breaches = next;
      checked = true;
      step = null;
    } catch (e) {
      if (!destroyed) {
        promptError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        checking = false;
      }
    }
  }

  function closePrompt(): void {
    step = null;
    promptError = null;
  }

  /** An item changed: its breach result may no longer match its password. */
  function forget(id: string): void {
    if (Object.hasOwn(breaches, id)) {
      const next = { ...breaches };
      delete next[id];
      breaches = next;
    }
  }

  function itemChanged(id: string): void {
    forget(id);
    void load();
  }

  function stateChanged(id: string, op: StateOp): void {
    forget(id);
    if (op !== "restore") {
      selectedId = null;
    }
    void load();
  }

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    destroyed = true;
    generation++;
    breaches = {};
    rows = null;
  });

  const isWeak = (r: AuditRow): boolean => r.weakScore !== null;
  const isReused = (r: AuditRow): boolean => r.reusedIn > 1;
  const isBreached = (r: AuditRow): boolean => breaches[r.itemId]?.status === "breached";

  const all = $derived(rows ?? []);
  const counts = $derived({
    weak: all.filter(isWeak).length,
    reused: all.filter(isReused).length,
    breached: all.filter(isBreached).length,
    unknown: all.filter((r) => breaches[r.itemId]?.status === "unknown").length,
  });
  const shown = $derived(
    all.filter((r) =>
      filter === "weak"
        ? isWeak(r)
        : filter === "reused"
          ? isReused(r)
          : filter === "breached"
            ? isBreached(r)
            : true,
    ),
  );

  const FILTERS: readonly { filter: Filter; key: MessageKey }[] = [
    { filter: "all", key: "audit.filter.all" },
    { filter: "weak", key: "audit.filter.weak" },
    { filter: "reused", key: "audit.filter.reused" },
    { filter: "breached", key: "audit.filter.breached" },
  ];

  function filterCount(f: Filter): number {
    return f === "all" ? all.length : counts[f];
  }

  function scoreKey(score: number): MessageKey {
    return SCORE_KEYS[Math.min(4, Math.max(0, Math.trunc(score)))];
  }
</script>

<div class="panes">
  <section class="list audit" aria-busy={loading}>
    <div class="head">
      <h2>{$i18n.t("tool.audit")}</h2>
      <button type="button" class="tool" disabled={loading} onclick={() => void load()}>
        <Icon name="refresh" />
        <span class="visually-hidden">{$i18n.t("audit.refresh")}</span>
      </button>
    </div>

    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {:else if rows === null}
      <p class="dim">{$i18n.t("loading")}</p>
    {:else}
      <div class="summary">
        <p>{$i18n.tn("audit.summary", all.length)}</p>
        <p class="sub">
          {$i18n.tn("audit.weakCount", counts.weak)} · {$i18n.tn("audit.reusedCount", counts.reused)}
        </p>
        {#if checked}
          <p class="sub">
            {$i18n.tn("audit.breachedCount", counts.breached)} · {$i18n.tn(
              "audit.unknownCount",
              counts.unknown,
            )}
          </p>
          {#if counts.unknown > 0}
            <p class="warn"><Icon name="warning" /><span>{$i18n.t("breach.unknown")}</span></p>
          {/if}
        {/if}
        <button
          type="button"
          class="tool"
          disabled={checking || all.length === 0}
          onclick={() => (step = "consent")}
        >
          <Icon name="shield" />
          <span>{$i18n.t(checking ? "breach.checking" : "breach.checkAll")}</span>
        </button>
        {#if checked}
          <p class="sub">{$i18n.t("audit.keptNote")}</p>
        {/if}
      </div>

      <div class="chips" role="group" aria-label={$i18n.t("audit.filter.label")}>
        {#each FILTERS as f (f.filter)}
          <button
            type="button"
            class="chip"
            class:selected={filter === f.filter}
            aria-pressed={filter === f.filter}
            disabled={f.filter === "breached" && !checked}
            onclick={() => (filter = f.filter)}
          >
            {$i18n.t(f.key)} ({filterCount(f.filter)})
          </button>
        {/each}
      </div>

      {#if all.length === 0}
        <p class="dim empty">{$i18n.t("audit.empty")}</p>
      {:else if shown.length === 0}
        <p class="dim empty">{$i18n.t("audit.noneInFilter")}</p>
      {:else}
        <ul>
          {#each shown as r (r.itemId)}
            {@const title = shownTitle(r.title)}
            {@const b = breaches[r.itemId]}
            {@const bt = b === undefined ? null : breachText(b)}
            <li>
              <button
                type="button"
                class="item"
                class:selected={r.itemId === selectedId}
                aria-current={r.itemId === selectedId}
                onclick={() => (selectedId = r.itemId)}
              >
                <Icon name="login" />
                <span class="text">
                  <span class="title" class:dim={title === null}>{title ?? $i18n.t("item.untitled")}</span>
                  <span class="badges">
                    {#if r.weakScore !== null}
                      <span class="badge alert">{$i18n.t("audit.weak", { score: $i18n.t(scoreKey(r.weakScore)) })}</span>
                    {/if}
                    {#if isReused(r)}
                      <span class="badge alert">{$i18n.tn("audit.reused", r.reusedIn)}</span>
                    {/if}
                    {#if b !== undefined && bt !== null}
                      {#if b.status === "unknown"}
                        <span class="badge warnbadge">{$i18n.t("breach.unknownShort")}</span>
                      {:else if "pluralKey" in bt}
                        <span class="badge alert">{$i18n.tn(bt.pluralKey, bt.count)}</span>
                      {:else}
                        <span class="badge">{$i18n.t(bt.key)}</span>
                      {/if}
                    {/if}
                  </span>
                </span>
              </button>
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  </section>

  {#if selectedId === null}
    <section class="detail empty">
      <p class="dim">{$i18n.t("audit.pick")}</p>
    </section>
  {:else}
    {@const id = selectedId}
    {#key id}
      <ItemDetail
        {vaultId}
        itemId={id}
        onchanged={() => itemChanged(id)}
        {onedit}
        onstatechanged={(op) => stateChanged(id, op)}
        {onnotices}
      />
    {/key}
  {/if}
</div>

{#if step === "consent"}
  <BreachConsent all oncheck={() => (step = "password")} oncancel={closePrompt} />
{:else if step === "password"}
  <PasswordPrompt
    title={$i18n.t("breach.passwordTitle")}
    body={$i18n.t("breach.passwordBody")}
    confirmLabel={$i18n.t("breach.consentCheck")}
    busy={checking}
    busyText={$i18n.t("breach.checkingAll")}
    error={promptError}
    onsubmit={(pw) => void checkAll(pw)}
    oncancel={closePrompt}
  />
{/if}

<style>
  .audit {
    overflow-y: auto;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0.5rem 0.75rem 0;
  }
  .head h2 {
    margin: 0;
    font-size: 1.1rem;
  }
  .summary {
    padding: 0 0.75rem;
  }
  .summary p {
    margin: 0.25rem 0;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
    padding: 0.5rem 0.75rem;
  }
  .chip {
    border: 1px solid var(--line);
    border-radius: 999px;
    padding: 0.15rem 0.6rem;
    background: none;
    color: inherit;
    font: inherit;
    font-size: 0.85em;
    cursor: pointer;
  }
  .chip.selected {
    background: color-mix(in srgb, var(--accent-b) 18%, transparent);
    border-color: var(--accent-b);
  }
  .empty {
    padding: 0 0.75rem;
  }
  .badges {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem;
    margin-top: 0.15rem;
  }
  .warnbadge {
    color: var(--warn);
  }
</style>
