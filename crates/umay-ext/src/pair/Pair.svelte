<script lang="ts">
  import Emblem from "../lib/Emblem.svelte";
  import { t } from "../lib/i18n.ts";
  import { isObject, send } from "../lib/ui.ts";

  type Phase = "idle" | "starting" | "code" | "paired" | "rejected" | "expired" | "failed";

  let phase: Phase = $state("idle");
  let code = $state("");
  let timer: ReturnType<typeof setInterval> | undefined;

  function stopPolling(): void {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  }

  // Cleanup runs when the page is destroyed.
  $effect(() => stopPolling);

  async function poll(): Promise<void> {
    let reply: unknown;
    try {
      reply = await send({ kind: "pair_poll" });
    } catch {
      return; // transient: the next tick retries while pending
    }
    if (phase !== "code") return;
    if (isObject(reply) && reply.result === "view") {
      // The host became unreachable or the pairing was lost.
      stopPolling();
      phase = "failed";
      return;
    }
    if (!isObject(reply) || reply.result !== "pair") return;
    if (reply.state === "paired" || reply.state === "rejected" || reply.state === "expired") {
      stopPolling();
      phase = reply.state;
    }
  }

  async function start(): Promise<void> {
    stopPolling();
    phase = "starting";
    try {
      const reply = await send({ kind: "pair_start" });
      if (isObject(reply) && reply.result === "pair" && reply.state === "code" && typeof reply.code === "string") {
        code = reply.code;
        phase = "code";
        timer = setInterval(() => void poll(), 2000);
        return;
      }
    } catch {
      // fall through
    }
    phase = "failed";
  }
</script>

<main>
  <Emblem size={48} />
  <h1>{t("pair.title")}</h1>
  {#if phase === "idle"}
    <button class="primary" onclick={start}>{t("pair.start")}</button>
  {:else if phase === "starting"}
    <p class="muted">{t("pair.starting")}</p>
  {:else if phase === "code"}
    <p class="code" aria-live="polite">
      <span class="sr-only">{code}</span>
      {#each Array.from(code) as digit, i}
        <span class="digit" aria-hidden="true" style:--d="{i * 60}ms">{digit}</span>
      {/each}
    </p>
    <p>{t("pair.codeHelp")}</p>
  {:else if phase === "paired"}
    <p class="ok" role="status">{t("pair.paired")}</p>
  {:else}
    <p role="status">
      {phase === "rejected" ? t("pair.rejected") : phase === "expired" ? t("pair.expired") : t("pair.failed")}
    </p>
    <button class="primary" onclick={start}>{t("pair.retry")}</button>
  {/if}
  <p class="experimental">{t("popup.experimental")}</p>
</main>

<style>
  main {
    max-width: 420px;
    margin: 48px auto;
    padding: 0 16px;
  }
  h1 {
    font-size: 20px;
  }
  .code {
    font-size: 40px;
    font-weight: 700;
    letter-spacing: 0.1em;
    font-variant-numeric: tabular-nums;
    margin: 16px 0;
  }
  .muted {
    color: var(--muted);
  }
  .experimental {
    margin-top: 32px;
    font-size: 13px;
    color: var(--muted);
  }
  .ok {
    color: var(--ok);
    font-weight: 600;
  }
</style>
