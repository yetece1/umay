<script lang="ts">
  import { onMount } from "svelte";
  import { appStatus, type AppStatus, type NoticeDto } from "./lib/api";
  import { i18n } from "./lib/i18n";
  import { onLocked } from "./lib/lockSignal";
  import { playWing, type WingKind } from "./lib/motion";
  import { route, sameSetup, type Message, type Route } from "./lib/state";
  import Emblem from "./components/Emblem.svelte";
  import PairingDialog from "./components/PairingDialog.svelte";
  import CreateVault from "./screens/CreateVault.svelte";
  import Disclaimer from "./screens/Disclaimer.svelte";
  import Enroll from "./screens/Enroll.svelte";
  import Fatal from "./screens/Fatal.svelte";
  import KitGate from "./screens/KitGate.svelte";
  import Mismatch from "./screens/Mismatch.svelte";
  import NoVault from "./screens/NoVault.svelte";
  import Unlock from "./screens/Unlock.svelte";
  import Vault from "./screens/Vault.svelte";
  import Welcome from "./screens/Welcome.svelte";

  /** An onboarding flow started from the welcome or no-vault screen. */
  interface Flow {
    kind: "create" | "enroll" | "add";
    /** The route it was started from; it is shown only while that route holds. */
    from: Route;
  }

  let status = $state<AppStatus | null>(null);
  let failed = $state(false);
  let notices = $state<NoticeDto[]>([]);
  // A locked vault picked in the sidebar: the unlock screen for it, with a
  // way back to the vault that is still open.
  let unlockTarget = $state<string | null>(null);
  let flow = $state<Flow | null>(null);
  // The error of a flow that the fresh status ended (shown on the next screen).
  let flowError = $state<Message | null>(null);
  // "Continue without the kit for now" at the gate: this app run only (the
  // kit stays pending on disk, so the gate returns at the next start).
  let kitDeferred = $state(false);

  const view = $derived<Route | null>(status === null ? null : route(status, kitDeferred));

  // The deferral belongs to this profile: once it is removed (and perhaps a
  // new one set up), an unconfirmed kit gates again.
  $effect(() => {
    if (status !== null && !status.hasProfile) {
      kitDeferred = false;
    }
  });
  const wide = $derived(view === "unlocked" && unlockTarget === null);

  // The unlock / lock wing animation plays over the screen that is already
  // there (never awaited: input is never delayed; a key or click skips it).
  let stage = $state<HTMLElement | null>(null);

  function wing(kind: WingKind): void {
    if (stage === null) {
      return;
    }
    // <html data-decor> is the effective level: reduced motion forces Calm.
    // A hidden window would only show the end of it.
    const calm = document.documentElement.dataset.decor === "calm" || document.hidden;
    void playWing(stage, kind, calm ? "calm" : "lively");
  }

  // Leaving the unlocked vault (lock button, idle lock, tray, another app):
  // the wings fold over the screen that follows.
  let lastView: Route | null = null;
  $effect(() => {
    const now = view;
    if (lastView === "unlocked" && now !== null && now !== "unlocked") {
      wing("fold");
    }
    lastView = now;
  });
  const activeFlow = $derived(flow !== null && flow.from === view ? flow : null);

  /** Reads the status; returns it, or `null` if it could not be read. */
  async function refresh(): Promise<AppStatus | null> {
    failed = false;
    try {
      status = await appStatus();
      return status;
    } catch {
      failed = true;
      return null;
    }
  }

  async function unlocked(shown: NoticeDto[]): Promise<void> {
    notices = shown;
    unlockTarget = null;
    flowError = null;
    await refresh();
    if (view === "unlocked") {
      wing("open");
    }
  }

  async function locked(): Promise<void> {
    notices = [];
    unlockTarget = null;
    await refresh();
  }

  /** A write's notices join the ones already shown. */
  function addNotices(more: NoticeDto[]): void {
    if (more.length > 0) {
      notices = [...notices, ...more];
    }
  }

  async function switched(): Promise<void> {
    notices = [];
    await refresh();
  }

  function startFlow(kind: Flow["kind"]): void {
    if (view !== null) {
      flowError = null;
      flow = { kind, from: view };
    }
  }

  async function flowDone(shown: NoticeDto[]): Promise<void> {
    flow = null;
    flowError = null;
    notices = shown;
    await refresh();
  }

  /**
   * A create, enroll or add failed. It may have written part of the setup
   * (a create writes the profile, then the vault), so the fresh status
   * decides: if this device is no longer set up as when the flow started,
   * the flow closes and the error is shown on the screen the status routes
   * to.
   */
  async function flowFailed(error: Message): Promise<boolean> {
    const before = status;
    const after = await refresh();
    if (before !== null && after !== null && sameSetup(before, after)) {
      return true;
    }
    flow = null;
    flowError = error;
    return false;
  }

  async function settingsChanged(): Promise<AppStatus | null> {
    return refresh();
  }

  /**
   * The vault was found locked (a command answered `Locked`) or may have been
   * locked while the window was away: read the status; the route then shows
   * the unlock screen and the vault view is gone.
   */
  async function foundLocked(): Promise<void> {
    notices = [];
    unlockTarget = null;
    flow = null;
    await refresh();
  }

  function recheck(): void {
    if (!document.hidden && view === "unlocked") {
      void refresh();
    }
  }

  onMount(() => {
    void refresh();
    const off = onLocked(() => void foundLocked());
    document.addEventListener("visibilitychange", recheck);
    window.addEventListener("focus", recheck);
    return () => {
      off();
      document.removeEventListener("visibilitychange", recheck);
      window.removeEventListener("focus", recheck);
    };
  });
</script>

<div class="stage" bind:this={stage}>
<main class:wide>
  {#if flowError !== null && !wide && !failed}
    <p class="error banner" role="alert">
      {$i18n.t(flowError.key, flowError.params)}
      <button type="button" class="tool" onclick={() => (flowError = null)}>
        {$i18n.t("notices.dismiss")}
      </button>
    </p>
  {/if}

  {#if failed}
    <Fatal title="fatal.title" body="error.Internal" onretry={() => void refresh()} />
  {:else if status === null || view === null}
    <p>{$i18n.t("loading")}</p>
  {:else if view === "disclaimer"}
    <Disclaimer
      onaccepted={async () => {
        await refresh();
      }}
    />
  {:else if activeFlow !== null && activeFlow.kind === "create"}
    <CreateVault
      newProfile={view === "welcome"}
      oncancel={() => (flow = null)}
      ondone={flowDone}
      onerror={flowFailed}
    />
  {:else if activeFlow !== null}
    {#key activeFlow.kind}
      <Enroll
        mode={activeFlow.kind === "enroll" ? "enroll" : "add"}
        oncancel={() => (flow = null)}
        ondone={flowDone}
        onerror={flowFailed}
      />
    {/key}
  {:else if view === "welcome"}
    <Welcome oncreate={() => startFlow("create")} onenroll={() => startFlow("enroll")} />
  {:else if view === "noVault"}
    <NoVault
      {status}
      oncreate={() => startFlow("create")}
      onadd={() => startFlow("add")}
      onremoved={async () => {
        flowError = null;
        await refresh();
      }}
    />
  {:else if view === "kitGate"}
    <KitGate
      {status}
      ondefer={() => {
        kitDeferred = true;
      }}
      onforgotten={async () => {
        await refresh();
      }}
      onconfirmed={async () => {
        flowError = null;
        await refresh();
      }}
    />
  {:else if view === "unreachable"}
    <Fatal title="unreachable.title" body="unreachable.body" onretry={() => void refresh()} />
  {:else if view === "mismatch"}
    <Mismatch
      onstopped={async () => {
        await refresh();
      }}
    />
  {:else if view === "unlocked" && unlockTarget !== null}
    {#key unlockTarget}
      <Unlock
        {status}
        preselect={unlockTarget}
        onunlocked={unlocked}
        oncancel={() => (unlockTarget = null)}
      />
    {/key}
  {:else if view === "unlocked"}
    {#key status.current}
      <Vault
        {status}
        {notices}
        onlocked={locked}
        ondismiss={() => (notices = [])}
        onswitched={switched}
        onneedsunlock={(id) => (unlockTarget = id)}
        onnotices={addNotices}
        onvaultschanged={settingsChanged}
      />
    {/key}
  {:else}
    <Unlock
      {status}
      onunlocked={unlocked}
      onforgotten={async () => {
        await refresh();
      }}
    />
  {/if}
</main>

<!-- Decorative; shown only while data-wing is set (lib/motion.ts). -->
<div class="wing-overlay" aria-hidden="true">
  <div class="veil"></div>
  <div class="wing-emblem"><Emblem size="xl" state="open" /></div>
</div>
</div>

<PairingDialog />

<style>
  /* Values come from the Kanat tokens (theme/tokens.css). Component CSS is
     emitted into the stylesheet (svelte.config.js), never injected. */
  :global(html) {
    min-height: 100%;
    background: var(--bg);
  }
  :global(body) {
    margin: 0;
    color: var(--ink);
    font-family: var(--font);
    font-size: 15px;
  }
  :global(:focus-visible) {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  main {
    max-width: 32rem;
    margin: 2rem auto;
    padding: 0 1rem;
  }
  main.wide {
    max-width: none;
    margin: 0;
    padding: 0;
    height: 100vh;
  }

  /* The wing animation (lib/motion.ts sets data-wing on .stage for at most
     --t-wing). transform and opacity only; never catches the pointer. */
  .wing-overlay {
    display: none;
    position: fixed;
    inset: 0;
    z-index: 50;
    align-items: center;
    justify-content: center;
    pointer-events: none;
  }
  .stage:global([data-wing]) > .wing-overlay {
    display: flex;
  }
  .veil {
    position: absolute;
    inset: 0;
    background: var(--bg);
    animation: veil-out var(--t-wing) var(--ease) both;
  }
  .wing-emblem {
    position: relative;
  }
  .stage:global([data-wing="open"]) .wing-emblem {
    animation: emblem-rise var(--t-wing) var(--ease) both;
  }
  .stage:global([data-wing="fold"]) .wing-emblem {
    animation: emblem-settle var(--t-wing) var(--ease) both;
  }
  /* The vault slides in under the opening wings. */
  .stage:global([data-wing="open"]) > main {
    animation: slide-in var(--t-wing) var(--ease) both;
  }
  @keyframes veil-out {
    0%,
    35% {
      opacity: 1;
    }
    100% {
      opacity: 0;
    }
  }
  @keyframes emblem-rise {
    0% {
      transform: scale(0.92);
      opacity: 1;
    }
    60% {
      opacity: 1;
    }
    100% {
      transform: scale(1.12);
      opacity: 0;
    }
  }
  @keyframes emblem-settle {
    0% {
      transform: scale(1.06);
      opacity: 1;
    }
    70% {
      opacity: 1;
    }
    100% {
      transform: scale(0.9);
      opacity: 0;
    }
  }
  @keyframes slide-in {
    from {
      transform: translateY(14px);
    }
    to {
      transform: none;
    }
  }

  :global(.visually-hidden) {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  :global(.dim) {
    color: var(--muted);
  }
  :global(.sub) {
    color: var(--muted);
    font-size: 0.9em;
    margin: 0.25rem 0;
  }
  :global(.mono) {
    font-family: ui-monospace, monospace;
  }
  :global(.error) {
    color: var(--danger);
  }
  :global(.status) {
    color: var(--ok);
    margin: 0.25rem 0;
    font-size: 0.9em;
  }
  :global(.warn) {
    color: var(--warn);
    display: flex;
    gap: 0.35rem;
    align-items: center;
    margin: 0.25rem 0;
    font-size: 0.9em;
  }

  /* Layout of the unlocked vault ("Kanat" main window).
     Muted text sits on at most one glass layer (scripts/contrast.test.mjs);
     a glass entry on the glass sidebar carries --ink text only. */
  :global(.vault) {
    display: grid;
    grid-template-columns: 13rem 1fr;
    height: 100%;
  }
  :global(.content) {
    position: relative;
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
  }
  :global(.banner) {
    margin: 0.6rem 0.75rem 0;
    padding: 0.6rem 0.85rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
  }
  :global(.banner h2) {
    font-size: 1rem;
    margin: 0;
  }
  :global(.readable) {
    max-width: 48rem;
    margin-inline: auto;
    width: 100%;
  }
  :global(.panes) {
    display: grid;
    grid-template-columns: minmax(16rem, 28rem) 1fr;
    flex: 1;
    min-height: 0;
  }

  /* Sidebar. */
  :global(.sidebar) {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 0.15rem;
    padding: 0.9rem 0.6rem;
    background: var(--glass);
    border-right: 1px solid var(--glass-edge);
    overflow-y: auto;
  }
  :global(.sidebar .heading) {
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin: 0.8rem 0.6rem 0.25rem;
  }
  :global(.sidebar ul),
  :global(.list ul) {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  :global(.sidebar li + li) {
    margin-top: 0.1rem;
  }
  :global(.sidebar .bottom) {
    margin-top: auto;
    padding-top: 0.75rem;
  }
  :global(button.nav) {
    display: flex;
    align-items: center;
    gap: 0.55rem;
    width: 100%;
    padding: 0.45rem 0.6rem;
    border: 1px solid transparent;
    border-radius: var(--radius-s);
    background: none;
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  :global(button.nav:hover:not(:disabled)) {
    background: var(--soft);
  }
  :global(button.nav.selected) {
    background: var(--glass);
    border-color: var(--glass-edge);
    box-shadow: var(--shadow-1);
    font-weight: 600;
  }
  :global(button.nav.selected > .icon) {
    color: var(--focus);
  }
  :global(.grow) {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Item list: frosted cards that lift a little on hover. */
  :global(.list) {
    display: flex;
    flex-direction: column;
    border-right: 1px solid var(--line);
    min-height: 0;
  }
  :global(.list .search) {
    display: flex;
    gap: 0.35rem;
    padding: 0.75rem 0.6rem 0.5rem;
  }
  :global(.list .search .field) {
    flex: 1;
    display: flex;
    align-items: center;
    gap: 0.4rem;
    padding: 0 0.65rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
    color: var(--muted);
  }
  /* The input draws no outline of its own; the field shows the focus. */
  :global(.list .search .field:focus-within) {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  :global(.list .search input) {
    flex: 1;
    min-width: 0;
    border: none;
    outline: none;
    background: none;
    color: var(--ink);
    font: inherit;
    padding: 0.45rem 0;
  }
  :global(.list .search input::placeholder) {
    color: var(--muted);
  }
  :global(.list ul) {
    overflow-y: auto;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
    padding: 0.25rem 0.6rem 0.75rem;
  }
  :global(.list .empty) {
    padding: 1rem;
  }
  :global(.list > .error) {
    padding: 0 0.75rem;
  }
  :global(button.item) {
    position: relative;
    display: flex;
    align-items: center;
    gap: 0.7rem;
    width: 100%;
    padding: 0.55rem 0.7rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
    transition: transform var(--t-fast) var(--ease);
  }
  /* The deeper hover shadow fades in by opacity (only transform and opacity
     animate). */
  :global(button.item::after) {
    content: "";
    position: absolute;
    inset: -1px;
    border-radius: inherit;
    box-shadow: var(--shadow-2);
    opacity: 0;
    pointer-events: none;
    transition: opacity var(--t-fast) var(--ease);
  }
  :global(button.item:hover) {
    transform: translateY(-1px);
  }
  :global(button.item:hover::after) {
    opacity: 1;
  }
  /* Selected: a --focus edge (3:1 against the page), no tint under the text. */
  :global(button.item.selected) {
    border-color: var(--focus);
  }
  :global(button.item .text) {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
  :global(button.item .title) {
    font-weight: 600;
  }
  :global(button.item .title),
  :global(button.item .subtitle) {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  :global(button.item .subtitle) {
    color: var(--muted);
    font-size: 0.85em;
  }
  :global(.star) {
    color: var(--warn);
    display: inline-flex;
  }

  /* Shared glass card (Settings, Transfer, Generator, Browsers). Cards sit on
     the plain background, so muted text is on one glass layer. */
  :global(.card) {
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
    padding: 0.75rem;
    margin-bottom: 1rem;
  }

  /* Item detail. */
  :global(.detail) {
    padding: 1.1rem 1.4rem;
    overflow-y: auto;
    min-width: 0;
  }
  :global(.detail.empty) {
    display: flex;
    align-items: center;
    justify-content: center;
  }
  :global(.detail header) {
    display: flex;
    align-items: center;
    gap: 0.75rem;
  }
  :global(.detail h2) {
    margin: 0;
    font-size: 1.35rem;
    font-weight: 700;
    overflow-wrap: anywhere;
  }
  :global(.badges) {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
    margin: 0.6rem 0 0.75rem;
  }
  :global(.badge) {
    font-size: 0.8em;
    padding: 0.12rem 0.6rem;
    border-radius: 999px;
    background: var(--glass);
    border: 1px solid var(--line);
  }
  :global(.badge.alert) {
    color: var(--danger);
    border-color: var(--danger);
  }
  :global(.fields) {
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-m);
    background: var(--glass);
    box-shadow: var(--shadow-1);
  }
  :global(.fields > .sub) {
    padding: 0.5rem 0.9rem;
  }
  :global(.row) {
    padding: 0.6rem 0.9rem;
    border-bottom: 1px solid var(--line);
  }
  :global(.row:last-child) {
    border-bottom: none;
  }
  :global(.row .label) {
    font-size: 0.78em;
    letter-spacing: 0.02em;
    color: var(--muted);
    margin-bottom: 0.25rem;
  }
  :global(.line) {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }
  :global(.value) {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  :global(.value.multiline) {
    white-space: pre-wrap;
  }
  :global(.value.totp) {
    font-size: 1.5rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    font-variant-numeric: tabular-nums;
    flex: none;
  }
  :global(.countdown) {
    flex: 1;
    color: var(--muted);
    font-size: 0.9em;
    font-variant-numeric: tabular-nums;
  }
  :global(button.tool) {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.3rem 0.6rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: var(--glass);
    color: inherit;
    font: inherit;
    font-size: 0.85em;
    cursor: pointer;
  }
  :global(button.tool:hover:not(:disabled)) {
    background: var(--glass-edge);
  }
  :global(button:disabled) {
    opacity: 0.6;
    cursor: default;
  }
  :global(.detail footer) {
    margin-top: 0.9rem;
  }

  /* URL confirmation. */
  :global(dialog) {
    max-width: 28rem;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-l);
    /* Raised glass over a solid --bg base: muted text sits on one glass layer. */
    background: linear-gradient(var(--glass), var(--glass)), var(--bg);
    box-shadow: var(--shadow-2);
    color: var(--ink);
  }
  :global(dialog .actions) {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
  }
  /* Shared motion. Everything here exists only under the lively look
     (Calm adds no movement); the reduced-motion block in tokens.css
     still stops every animation. */
  :global(:root[data-decor="lively"] .m-enter) {
    animation: m-enter var(--t-mid) var(--ease) both;
  }
  /* Rows set `--d` (lib/animate.ts staggerDelay) for their own delay. */
  :global(:root[data-decor="lively"] .m-stagger > *) {
    animation: m-rise 360ms var(--ease) both;
    animation-delay: var(--d, 0ms);
  }
  /* One accent ring pulse: the ::after ring animates opacity and scale only. */
  :global(:root[data-decor="lively"] .m-glow) {
    position: relative;
  }
  :global(:root[data-decor="lively"] .m-glow::after) {
    content: "";
    position: absolute;
    inset: 0;
    border: 2px solid var(--accent-b);
    border-radius: inherit;
    pointer-events: none;
    animation: m-glow 900ms var(--ease) both;
  }
  /* Removal: add the class, remove the element on `animationend`. It slides
     left and fades (transform + opacity), then collapses its box; the
     collapse is the one place layout properties animate. The consumer may
     set `--leave-h` to the row's height (default 8rem) for a tight collapse. */
  :global(:root[data-decor="lively"] .m-leave) {
    overflow: hidden;
    pointer-events: none;
    animation: m-leave calc(var(--t-mid) + var(--t-fast)) var(--ease) both;
  }
  /* A revealed value comes into focus (only the already-revealed text). */
  :global(:root[data-decor="lively"] .m-sharpen) {
    animation: m-sharpen var(--t-mid) var(--ease) both;
  }
  /* The copy feather (lib/feather.ts): fixed at the button's corner, one drift. */
  :global(svg.feather) {
    position: fixed;
    left: var(--fx, 0);
    top: var(--fy, 0);
    z-index: 50;
    pointer-events: none;
    animation: m-feather 1100ms var(--ease) both;
  }
  :global(svg.feather path) {
    fill: var(--accent-b);
  }
  /* Press feedback. */
  :global(:root[data-decor="lively"] button:active:not(:disabled)) {
    transition: transform var(--t-fast) var(--ease);
    transform: scale(0.96);
  }
  /* Dialogs: the backdrop fades, the panel springs open. */
  :global(:root[data-decor="lively"] dialog[open]) {
    animation: m-dialog var(--t-mid) var(--spring) both;
  }
  :global(:root[data-decor="lively"] dialog[open]::backdrop) {
    animation: m-fade var(--t-fast) var(--ease) both;
  }
  @keyframes -global-m-enter {
    from {
      opacity: 0;
      transform: translateX(14px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  @keyframes -global-m-rise {
    from {
      opacity: 0;
      transform: translateY(8px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  @keyframes -global-m-glow {
    0% {
      opacity: 0.7;
      transform: scale(1);
    }
    100% {
      opacity: 0;
      transform: scale(1.08);
    }
  }
  @keyframes -global-m-leave {
    0% {
      opacity: 1;
      transform: none;
      max-height: var(--leave-h, 8rem);
    }
    60% {
      opacity: 0;
      transform: translateX(-24px);
      max-height: var(--leave-h, 8rem);
    }
    100% {
      opacity: 0;
      transform: translateX(-24px);
      max-height: 0;
      margin-block: 0;
      padding-block: 0;
    }
  }
  @keyframes -global-m-sharpen {
    from {
      filter: blur(5px);
    }
    to {
      filter: blur(0);
    }
  }
  @keyframes -global-m-feather {
    0% {
      opacity: 0;
      transform: translate(0, 0) rotate(0deg);
    }
    15% {
      opacity: 1;
    }
    100% {
      opacity: 0;
      transform: translate(22px, -70px) rotate(24deg);
    }
  }
  @keyframes -global-m-dialog {
    from {
      opacity: 0;
      transform: scale(0.92) translateY(6px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  @keyframes -global-m-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }
  /* Edit forms. */
  :global(.grow-input) {
    flex: 1;
    min-width: 0;
    padding: 0.3rem 0.4rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: none;
    color: inherit;
    font: inherit;
    font-size: 0.95em;
  }
  :global(.row.invalid) {
    border-left: 3px solid var(--danger);
  }
  :global(.row.invalid .label) {
    color: var(--danger);
  }
  :global(.grow-input[aria-invalid="true"]) {
    border-color: var(--danger);
  }

  /* Onboarding screens. */
  :global(.wizard .label) {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin: 0.75rem 0 0.2rem;
  }
  :global(.grow-input.wide) {
    width: 100%;
    box-sizing: border-box;
  }
  :global(.path) {
    overflow-wrap: anywhere;
    margin: 0.2rem 0 0.4rem;
  }
  :global(.actions-row) {
    margin-top: 1rem;
    gap: 0.5rem;
  }
  :global(.banner .tool) {
    margin-left: 0.5rem;
  }

  :global(button.primary) {
    background: linear-gradient(180deg, var(--accent-a), var(--accent-b));
    color: var(--on-accent);
    border: 1px solid var(--accent-b);
    border-radius: var(--radius-s);
    padding: 0.35rem 0.8rem;
    font: inherit;
    cursor: pointer;
  }
</style>
