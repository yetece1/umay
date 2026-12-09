<script lang="ts">
  import { onDestroy } from "svelte";
  import { passwordStrength, type Strength } from "../lib/api";
  import { i18n, lang } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import {
    crackTime,
    MAX_STRENGTH_BYTES,
    SCORE_KEYS,
    scoreStep,
    suggestionKeys,
    usableHints,
    utf8Length,
    warningKey,
  } from "../lib/strength";

  // Rates `password` through `password_strength` (the estimator runs in
  // Rust, nothing leaves the device). The password is only read here, never
  // kept: the result holds a score and codes, no part of the value.
  let {
    password,
    hints = [],
  }: {
    password: string;
    /** Words an attacker would try first (user name, title). */
    hints?: string[];
  } = $props();

  const DEBOUNCE_MS = 250;
  const STEPS = [0, 1, 2, 3, 4] as const;

  let result = $state<Strength | null>(null);
  let error = $state<Message | null>(null);
  let tooLong = $state(false);

  // Only the reply to the newest input may be shown: an older, slower one is dropped.
  let generation = 0;

  $effect(() => {
    const value = password;
    const usable = usableHints(hints);
    const mine = ++generation;
    error = null;
    tooLong = false;
    if (value === "") {
      result = null;
      return;
    }
    if (utf8Length(value) > MAX_STRENGTH_BYTES) {
      result = null;
      tooLong = true;
      return;
    }
    const timer = setTimeout(() => {
      passwordStrength(value, usable).then(
        (r) => {
          if (mine === generation) {
            result = r;
          }
        },
        (e: unknown) => {
          if (mine === generation) {
            result = null;
            error = errorMessage(toCmdError(e));
          }
        },
      );
    }, DEBOUNCE_MS);
    return () => clearTimeout(timer);
  });

  onDestroy(() => {
    // A reply that arrives after unmount no longer matches and is dropped.
    generation++;
  });

  const step = $derived(result === null ? null : scoreStep(result));
  const warning = $derived(result === null ? null : warningKey(result.warning));
  const suggestions = $derived(result === null ? [] : suggestionKeys(result.suggestions));
  const time = $derived(result === null ? "" : crackTime(result.guessesLog10, $lang));
</script>

{#if tooLong}
  <p class="sub">{$i18n.t("strength.tooLong")}</p>
{:else if error !== null}
  <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
{:else if result !== null && step !== null}
  <div class="meter" aria-live="polite">
    <div class="head">
      <span class="visually-hidden">{$i18n.t("strength.label")}:</span>
      <span class="bar s{step}" aria-hidden="true">
        <span class="fill" style:--fill={(step + 1) / STEPS.length}></span>
      </span>
      <span class="score s{step}">{$i18n.t(SCORE_KEYS[step])}</span>
    </div>
    <p class="sub">{$i18n.t("strength.crackTime", { time })}</p>
    {#if warning !== null}
      <p class="warn">{$i18n.t(warning)}</p>
    {/if}
    {#if suggestions.length > 0}
      <ul class="sub">
        {#each suggestions as key (key)}
          <li>{$i18n.t(key)}</li>
        {/each}
      </ul>
    {/if}
    {#if result.truncated}
      <p class="sub">{$i18n.t("strength.truncated")}</p>
    {/if}
  </div>
{/if}

<style>
  .meter {
    margin: 0.35rem 0;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }
  .bar {
    display: flex;
    flex: 1;
    max-width: 16rem;
    height: 6px;
    border-radius: 3px;
    background: var(--line);
    overflow: hidden;
  }
  /* The fill grows from the left by scale (transform only). */
  .fill {
    flex: 1;
    border-radius: 3px;
    background: var(--danger);
    transform: scaleX(var(--fill, 0));
    transform-origin: left;
  }
  :global(:root[data-decor="lively"]) .fill {
    transition: transform var(--t-mid) var(--ease);
    animation: fill-in var(--t-mid) var(--ease) both;
  }
  @keyframes fill-in {
    from {
      transform: scaleX(0);
    }
  }
  .s2 .fill {
    background: var(--warn);
  }
  .s3 .fill,
  .s4 .fill {
    background: var(--ok);
  }
  .score {
    font-size: 0.85em;
    font-weight: 600;
  }
  .score.s0,
  .score.s1 {
    color: var(--danger);
  }
  .score.s2 {
    color: var(--warn);
  }
  .score.s3,
  .score.s4 {
    color: var(--ok);
  }
  ul {
    margin: 0.25rem 0;
    padding-left: 1.2rem;
  }
</style>
