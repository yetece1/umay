<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { copyField, totpCode, type ClockWarning, type TotpInfo } from "../lib/api";
  import { recentlyActive } from "../lib/activity";
  import { releaseFeather } from "../lib/feather";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import Icon from "./Icon.svelte";

  // The one-time code with a local countdown. At zero the next code is asked
  // for only if the user used the window in the last two minutes; otherwise
  // the code expires and waits for a click (THREAT_MODEL.md D2, decision 2:
  // every request renews the agent's idle timer).
  let {
    vaultId,
    itemId,
    revision,
    info,
    onchanged,
  }: {
    vaultId: string;
    itemId: string;
    revision: number;
    info: TotpInfo;
    onchanged: () => void;
  } = $props();

  let code = $state<string | null>(null);
  let secondsLeft = $state(0);
  let clock = $state<ClockWarning[]>([]);
  let expired = $state(false);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let copiedSecs = $state<number | null>(null);
  let copyButton = $state<HTMLButtonElement | null>(null);

  // The countdown is the only timer of the browse screens.
  let deadline = 0;
  let ticker: ReturnType<typeof setInterval> | null = null;
  // Set on unmount: a reply that arrives later must not bring a code back or
  // start a countdown that nothing would stop.
  let destroyed = false;

  function stopTicker(): void {
    if (ticker !== null) {
      clearInterval(ticker);
      ticker = null;
    }
  }

  function tick(): void {
    if (destroyed) {
      stopTicker();
      return;
    }
    secondsLeft = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    if (secondsLeft > 0 || busy) {
      return;
    }
    if (recentlyActive()) {
      void load();
    } else {
      expire();
    }
  }

  function expire(): void {
    stopTicker();
    code = null;
    expired = true;
  }

  async function load(): Promise<void> {
    if (destroyed) {
      return;
    }
    busy = true;
    error = null;
    try {
      const next = await totpCode(vaultId, itemId);
      if (destroyed) {
        return;
      }
      code = next.code;
      clock = next.clock;
      deadline = Date.now() + next.secondsLeft * 1000;
      secondsLeft = next.secondsLeft;
      expired = false;
      if (ticker === null) {
        ticker = setInterval(tick, 1000);
      }
    } catch (e) {
      stopTicker();
      code = null;
      if (destroyed) {
        return;
      }
      error = errorMessage(toCmdError(e));
    } finally {
      busy = false;
    }
  }

  async function copy(): Promise<void> {
    error = null;
    copiedSecs = null;
    try {
      copiedSecs = (await copyField(vaultId, itemId, revision, { field: "totp" })).clearAfterSecs;
      if (!destroyed && copyButton !== null) releaseFeather(copyButton);
    } catch (e) {
      if (destroyed) {
        return;
      }
      const err = toCmdError(e);
      if (err.code === "ItemChanged") {
        onchanged();
        return;
      }
      error = errorMessage(err);
    }
  }

  // Groups of three (or four for 8 digits) are easier to read off.
  const shown = $derived.by(() => {
    if (code === null) {
      return "";
    }
    const half = Math.ceil(code.length / 2);
    return code.length >= 6 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
  });

  // The ring empties with the countdown. It steps once a second with the
  // timer (no transition: only transform and opacity animate).
  const RING_R = 10;
  const RING_C = 2 * Math.PI * RING_R;
  const ringOffset = $derived.by(() => {
    const period = info.period > 0 ? info.period : 30;
    const left = Math.min(Math.max(secondsLeft / period, 0), 1);
    return RING_C * (1 - left);
  });

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    destroyed = true;
    stopTicker();
    code = null;
  });
</script>

<div class="row">
  <div class="label">{$i18n.t("totp.label")}</div>
  <div class="body">
    {#if info.issuer !== undefined || info.account !== undefined}
      <p class="sub">
        {[info.issuer, info.account].filter((p) => p !== undefined && p !== "").join(" · ")}
      </p>
    {/if}
    <div class="line">
      {#if code !== null}
        <span class="value mono totp" aria-live="off">{shown}</span>
        <svg class="ring" class:urgent={secondsLeft > 0 && secondsLeft <= 5} viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" focusable="false">
          <circle class="track" cx="12" cy="12" r={RING_R} />
          <circle
            class="left"
            cx="12"
            cy="12"
            r={RING_R}
            transform="rotate(-90 12 12)"
            stroke-dasharray={RING_C}
            style:stroke-dashoffset="{ringOffset}px"
          />
        </svg>
        <span class="countdown" role="timer">{$i18n.t("totp.secondsLeft", { secs: secondsLeft })}</span>
        <button type="button" class="tool" onclick={copy} bind:this={copyButton}>
          <Icon name="copy" />
          <span>{$i18n.t("field.copy")}</span>
        </button>
      {:else if expired}
        <span class="value dim">{$i18n.t("totp.expired")}</span>
        <button type="button" class="tool" disabled={busy} onclick={load}>
          <Icon name="eye" />
          <span>{$i18n.t("totp.show")}</span>
        </button>
      {:else if busy}
        <span class="value dim">{$i18n.t("loading")}</span>
      {:else}
        <button type="button" class="tool" onclick={load}>
          <Icon name="refresh" />
          <span>{$i18n.t("fatal.retry")}</span>
        </button>
      {/if}
    </div>
    {#each clock as warning, i (i)}
      <p class="warn" role="status">
        <Icon name="warning" />
        {#if warning.code === "Unsynchronized"}
          {$i18n.t("totp.clock.unsynchronized")}
        {:else}
          {$i18n.tn("totp.clock.behind", warning.minutes)}
        {/if}
      </p>
    {/each}
    {#if copiedSecs !== null}
      <p class="status" role="status">{$i18n.t("field.copied", { secs: copiedSecs })}</p>
    {/if}
    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
  </div>
</div>

<style>
  .ring {
    flex: none;
  }
  .ring circle {
    fill: none;
    stroke-width: 2.5;
  }
  .track {
    stroke: var(--line);
  }
  .left {
    stroke: var(--accent-b);
    stroke-linecap: round;
  }
  /* The last five seconds: red stroke at once (no transition), the ring pulses. */
  .urgent .left {
    stroke: var(--danger);
  }
  :global(:root[data-decor="lively"]) .urgent {
    animation: pulse 1s ease-in-out infinite;
  }
  :global(:root[data-hidden]) .urgent {
    animation-play-state: paused;
  }
  @keyframes pulse {
    50% {
      opacity: 0.45;
    }
  }
</style>
