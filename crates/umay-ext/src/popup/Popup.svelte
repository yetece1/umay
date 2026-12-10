<script lang="ts">
  import { ext } from "../lib/api.ts";
  import Emblem from "../lib/Emblem.svelte";
  import { t } from "../lib/i18n.ts";
  import type { View, Outcome } from "../lib/messages.ts";
  import { closeDelay, releaseFeather, staggerDelay } from "../lib/motion.ts";
  import { isObject, send, viewFromReply } from "../lib/ui.ts";
  import type { Match } from "../lib/wire.ts";

  type Field = "username" | "password" | "totp";

  let view: View | null = $state(null);
  let notice: string | null = $state(null);
  let copied = $state(false);
  // Set during the pause before the popup closes: further actions are ignored.
  let closing = $state(false);
  type Action = "fill" | Field;
  // The one row + action waiting for its own explicit "anyway" click.
  let consent: { key: string; action: Action } | null = $state(null);

  const armed = (m: Match, action: Action): boolean =>
    consent !== null && consent.key === rowKey(m) && consent.action === action;

  const rowKey = (m: Match): string => `${m.vaultId}:${m.itemId}`;

  async function request(intent: Parameters<typeof send>[0]): Promise<Outcome | null> {
    try {
      const reply = await send(intent);
      return isObject(reply) && typeof reply.result === "string" ? (reply as Outcome) : null;
    } catch {
      return null;
    }
  }

  async function load(): Promise<void> {
    try {
      view = viewFromReply(await send({ kind: "state" }));
    } catch {
      view = { state: "unreachable" };
    }
  }
  void load();

  function show(outcome: Outcome | null, m: Match, action: Action, from?: Element): void {
    notice = null;
    copied = false;
    if (outcome === null) {
      notice = t("error.body");
      return;
    }
    switch (outcome.result) {
      case "filled":
        // A short pause so the flash is seen; only success closes, notices stay visible.
        closing = true;
        setTimeout(() => window.close(), closeDelay());
        return;
      case "nothing":
        notice = t("outcome.nothing");
        return;
      case "origin_changed":
        notice = t("outcome.originChanged");
        return;
      case "needs_http_consent":
        consent = { key: rowKey(m), action };
        return;
      case "copied":
        notice = t("outcome.copied", { secs: outcome.clearSecs });
        copied = true;
        if (from) releaseFeather(from);
        return;
      case "copy_unavailable":
        notice = t("outcome.copyUnavailable");
        return;
      case "not_found":
        notice = t("outcome.notFound");
        return;
      case "view":
        view = viewFromReply(outcome);
        return;
      default:
        notice = t("error.body");
    }
  }

  async function fill(m: Match): Promise<void> {
    if (closing) return;
    // A scheme downgrade needs a second, explicit click before allowHttp.
    if (m.downgrade && !armed(m, "fill")) {
      consent = { key: rowKey(m), action: "fill" };
      return;
    }
    const allowHttp = armed(m, "fill");
    consent = null;
    show(await request({ kind: "fill", vaultId: m.vaultId, itemId: m.itemId, allowHttp }), m, "fill");
  }

  async function copy(m: Match, field: Field, from: Element): Promise<void> {
    if (closing) return;
    // Consent is per action: arming Fill never carries over to Copy.
    if (m.downgrade && !armed(m, field)) {
      consent = { key: rowKey(m), action: field };
      return;
    }
    const allowHttp = armed(m, field);
    consent = null;
    show(await request({ kind: "copy", vaultId: m.vaultId, itemId: m.itemId, allowHttp, field }), m, field, from);
  }

  async function connect(): Promise<void> {
    if (closing) return;
    await ext.tabs.create({ url: ext.runtime.getURL("pair.html") });
    window.close();
  }
</script>

<main>
  <header class="brand" class:float={view !== null && view.state === "locked"}>
    <Emblem size={28} />
    <span class="name">{t("app.title")}</span>
  </header>
  {#if view === null}
    <p class="muted">{t("loading")}</p>
  {:else if view.state === "unpaired"}
    <p>{t("unpaired.body")}</p>
    <button class="primary" onclick={connect}>{t("unpaired.connect")}</button>
  {:else if view.state === "unreachable"}
    <p>{t("unreachable.body")}</p>
  {:else if view.state === "locked"}
    <p>{t("locked.body")}</p>
  {:else if view.state === "version_mismatch"}
    <p>{t("mismatch.body")}</p>
  {:else if view.state === "no_page"}
    <p>{t("noPage.body")}</p>
  {:else if view.state === "error"}
    <p>{t("error.body")}</p>
  {:else}
    <h1>{view.page.host}</h1>
    {#if view.page.punycode}
      <p class="warn">{t("page.punycode")}</p>
    {/if}
    {#if !view.page.https}
      <p class="warn">{t("page.http")}</p>
    {/if}
    {#if view.matches.length === 0}
      <p class="muted">{t("list.empty")}</p>
    {/if}
    <ul class="m-stagger">
      {#each view.matches as m, i (rowKey(m))}
        <li style:--d="{staggerDelay(i)}ms">
          <div class="head">
            <div class="text">
              <strong>{m.title}</strong>
              {#if m.username}<span class="muted">{m.username}</span>{/if}
              <span class="muted small">{t("row.vault", { name: m.vaultName })}</span>
            </div>
            <button class="primary" disabled={closing} onclick={() => fill(m)}>
              {armed(m, "fill") ? t("row.fillAnyway") : t("row.fill")}
            </button>
          </div>
          {#if m.downgrade}
            <p class="warn">{t("row.downgrade")}</p>
          {/if}
          <div class="actions">
            <button disabled={closing} onclick={(e) => copy(m, "username", e.currentTarget)}>{armed(m, "username") ? t("row.copyAnyway") : t("row.copyUser")}</button>
            <button disabled={closing} onclick={(e) => copy(m, "password", e.currentTarget)}>{armed(m, "password") ? t("row.copyAnyway") : t("row.copyPassword")}</button>
            {#if m.hasTotp}
              <button disabled={closing} onclick={(e) => copy(m, "totp", e.currentTarget)}>{armed(m, "totp") ? t("row.copyAnyway") : t("row.copyCode")}</button>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
    {#if view.truncated}
      <p class="muted small">{t("list.truncated")}</p>
    {/if}
  {/if}
  {#if notice !== null}
    <p class="notice" role="status">
      {#if copied}
        <svg class="check" viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">
          <path d="M5 12.5l4.5 4.5L19 7.5" />
        </svg>
      {/if}
      {notice}
    </p>
  {/if}
  <p class="experimental">{t("popup.experimental")}</p>
</main>

<style>
  main {
    width: 360px;
    box-sizing: border-box;
    padding: 12px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }
  .name {
    font-weight: 700;
    font-size: 16px;
  }
  .experimental {
    margin: 12px 0 0;
    font-size: 12px;
    color: var(--muted);
    text-align: center;
  }
  h1 {
    font-size: 16px;
    margin: 0 0 8px;
    overflow-wrap: anywhere;
  }
  p {
    margin: 0 0 8px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  li {
    border-top: 1px solid var(--line);
    padding: 8px 0;
  }
  li:first-child {
    border-top: 0;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: flex-start;
    justify-content: space-between;
  }
  .text {
    display: flex;
    flex-direction: column;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 6px;
  }
  .muted {
    color: var(--muted);
  }
  .small {
    font-size: 13px;
  }
  .warn {
    background: var(--soft);
    border: 1px solid var(--line);
    color: var(--warn);
    border-radius: var(--radius-s);
    padding: 6px 8px;
    font-size: 14px;
  }
  .check {
    vertical-align: -3px;
    fill: none;
    stroke: var(--ok);
    stroke-width: 2.5;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  @media (prefers-reduced-motion: no-preference) {
    .check path {
      stroke-dasharray: 24;
      animation: draw 360ms var(--ease) both;
    }
    @keyframes draw {
      from {
        stroke-dashoffset: 24;
      }
      to {
        stroke-dashoffset: 0;
      }
    }
  }
  .notice {
    border-top: 1px solid var(--line);
    padding-top: 8px;
    margin: 8px 0 0;
  }
</style>
