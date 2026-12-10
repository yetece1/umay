<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import {
    confirmPairing,
    pendingPairing,
    rejectPairing,
  } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import {
    CLOSED,
    codeComplete,
    dialogOpen,
    nextDialogState,
    normalizeCode,
    type DialogEvent,
    type DialogState,
  } from "../lib/pairing";
  import { pairedVersion } from "../lib/pairingEvents";
  import { errorMessage, toCmdError, type Message } from "../lib/state";

  // A browser extension asks to pair. The dialog is mounted once
  // for the whole app and polls the agent for a waiting request, on any
  // screen and with every vault locked. The user types the code the browser
  // shows; the Rust side compares it (the code never reaches this page).
  // Escape does not reject: only the buttons decide.
  const POLL_MS = 2000;
  /** How long the "Connected." notice stays. */
  const NOTICE_MS = 4000;

  // What the dialog shows is `view` (lib/pairing.ts, unit-tested); the
  // typed code, the error and the in-flight flag are local.
  let view = $state<DialogState>(CLOSED);
  const pending = $derived(view.pending);
  const gone = $derived(view.gone);
  const result = $derived(view.result);
  let code = $state("");
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let connected = $state(false);
  let input = $state<HTMLInputElement | null>(null);

  let destroyed = false;
  let pollTimer: ReturnType<typeof setTimeout> | undefined;
  let noticeTimer: ReturnType<typeof setTimeout> | undefined;
  // Bumped when an answer starts: a poll that began before it is stale.
  let epoch = 0;

  const RESULT_KEY: Record<"CodesDiffer" | "TooMany", MessageKey> = {
    CodesDiffer: "pairing.codesDiffer",
    TooMany: "pairing.tooMany",
  };

  /** Opens the native dialog as a modal; closes it when the element goes. */
  function modal(node: HTMLDialogElement): { destroy: () => void } {
    node.showModal();
    return {
      destroy() {
        node.close();
      },
    };
  }

  function dispatch(event: DialogEvent): void {
    const before = view.pending?.token;
    view = nextDialogState(view, event);
    if (view.pending === null || view.pending.token !== before) {
      code = "";
      error = null;
    }
  }

  async function poll(): Promise<void> {
    pollTimer = undefined;
    // While an answer runs, or its result waits to be dismissed, the dialog
    // keeps its state; the next poll after that picks up what is waiting.
    if (!busy && result === null) {
      const started = epoch;
      try {
        const next = await pendingPairing();
        if (!destroyed && !busy && epoch === started) {
          dispatch({ kind: "poll", next });
        }
      } catch {
        // No error loop: a failed poll is tried again at the next tick.
      }
    }
    if (!destroyed) {
      pollTimer = setTimeout(() => void poll(), POLL_MS);
    }
  }

  function showConnected(): void {
    connected = true;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => (connected = false), NOTICE_MS);
  }

  async function connect(): Promise<void> {
    if (busy || pending === null || !codeComplete(code)) {
      return;
    }
    const token = pending.token;
    busy = true;
    epoch++;
    error = null;
    dispatch({ kind: "answer" });
    try {
      const outcome = await confirmPairing(token, code);
      if (destroyed) {
        return;
      }
      code = "";
      // Only a replaced request needs a fresh look at what is waiting.
      const next = outcome === "Gone" ? await pendingPairing().catch(() => null) : null;
      if (destroyed) {
        return;
      }
      dispatch({ kind: "outcome", outcome, next });
      if (outcome === "Connected") {
        showConnected();
        pairedVersion.update((n) => n + 1);
      }
    } catch (e) {
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        busy = false;
      }
    }
  }

  async function reject(): Promise<void> {
    if (busy || pending === null) {
      return;
    }
    const token = pending.token;
    busy = true;
    epoch++;
    error = null;
    dispatch({ kind: "answer" });
    try {
      await rejectPairing(token);
      if (!destroyed) {
        dispatch({ kind: "dismiss" });
      }
    } catch (e) {
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        busy = false;
      }
    }
  }

  function dismiss(): void {
    dispatch({ kind: "dismiss" });
  }

  function typed(event: Event & { currentTarget: HTMLInputElement }): void {
    const el = event.currentTarget;
    code = normalizeCode(el.value);
    el.value = code;
  }

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    void connect();
  }

  function noEscape(event: Event): void {
    // Escape must not decide anything; closing is by the buttons.
    event.preventDefault();
  }

  function reopen(event: Event): void {
    // A second Escape closes a native dialog despite `oncancel`. The state
    // still says it is open, so show it again (a dialog being removed is
    // no longer connected).
    const el = event.currentTarget as HTMLDialogElement;
    if (dialogOpen(view) && el.isConnected && !el.open) {
      el.showModal();
    }
  }

  // A new request (token) or the dialog opening: focus the empty code field.
  $effect(() => {
    if (pending !== null && result === null && input !== null && !busy) {
      // After a failed answer the field is enabled again: focus it once the
      // DOM has caught up.
      void tick().then(() => input?.focus());
    }
  });

  onMount(() => {
    void poll();
  });

  onDestroy(() => {
    destroyed = true;
    clearTimeout(pollTimer);
    clearTimeout(noticeTimer);
    code = "";
  });
</script>

{#if dialogOpen(view)}
  <dialog use:modal oncancel={noEscape} onclose={reopen} aria-labelledby="pairing-title">
    <form onsubmit={submit}>
      <h2 id="pairing-title">{$i18n.t("pairing.title")}</h2>
      {#if pending !== null}
        <p>{$i18n.t("pairing.label", { label: pending.label })}</p>
      {/if}
      {#if pending === null}
        <p class="warn" role="alert">{$i18n.t("pairing.gone")}</p>
        <div class="actions">
          <button type="button" class="primary" onclick={dismiss}>{$i18n.t("notices.dismiss")}</button>
        </div>
      {:else if result !== null}
        <p class="warn" role="alert">{$i18n.t(RESULT_KEY[result])}</p>
        <div class="actions">
          <button type="button" class="primary" onclick={dismiss}>{$i18n.t("notices.dismiss")}</button>
        </div>
      {:else}
        <label class="label" for="pairing-code">{$i18n.t("pairing.help")}</label>
        <input
          id="pairing-code"
          bind:this={input}
          class="code"
          type="text"
          inputmode="numeric"
          autocomplete="off"
          spellcheck="false"
          disabled={busy}
          value={code}
          oninput={typed}
        />
        {#if gone}
          <p class="warn" role="alert">{$i18n.t("pairing.gone")}</p>
        {/if}
        {#if error !== null}
          <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
        {/if}
        <div class="actions">
          <button type="button" disabled={busy} onclick={() => void reject()}>
            {$i18n.t("pairing.reject")}
          </button>
          <button type="submit" class="primary" disabled={busy || !codeComplete(code)}>
            {$i18n.t("pairing.connect")}
          </button>
        </div>
      {/if}
    </form>
  </dialog>
{/if}

{#if connected}
  <p class="connected" role="status">{$i18n.t("pairing.connected")}</p>
{/if}

<style>
  .label {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin-bottom: 0.2rem;
  }
  .code {
    width: 100%;
    box-sizing: border-box;
    margin-bottom: 0.5rem;
    font-family: ui-monospace, monospace;
    font-size: 1.25rem;
    letter-spacing: 0.3em;
  }
  .connected {
    position: fixed;
    right: 1rem;
    bottom: 1rem;
    margin: 0;
    padding: 0.5rem 0.9rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-m);
    background: var(--glass);
    -webkit-backdrop-filter: blur(var(--blur));
    backdrop-filter: blur(var(--blur));
    box-shadow: var(--shadow-2);
    z-index: 10;
  }
</style>
