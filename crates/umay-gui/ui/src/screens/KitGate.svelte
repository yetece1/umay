<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { showRecoveryKit, type AppStatus, type KitDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, kitGateRetryable, passwordTooLong, toCmdError, type Message } from "../lib/state";
  import RecoveryKit from "./RecoveryKit.svelte";
  import KeyMissing from "../components/KeyMissing.svelte";

  // The start gate while the profile's Recovery Kit is unconfirmed and a
  // vault is registered: the master password of a vault shows the
  // kit (proved by opening that vault, THREAT_MODEL A-2) and also unlocks
  // it, so it is typed once. The only ways on are confirming the kit or
  // closing the app. If the unlock in the agent failed after the password
  // was proved, the kit is still shown; after the confirmation the app
  // routes as usual (to the unlock screen then). If the kit cannot be shown
  // for another reason than a wrong password (a missing or rolled-back
  // vault file, a missing Secret Key, ...), the user may go on without it
  // for this app run: the gate must never be a dead end.
  let {
    status,
    onconfirmed,
    ondefer,
    onforgotten,
  }: {
    status: AppStatus;
    onconfirmed: () => void | Promise<void>;
    /** "Continue without the kit for now": route as if it were confirmed, this run only. */
    ondefer: () => void;
    /** A vault was forgotten here (the Secret Key is missing): re-read the status. */
    onforgotten: () => void | Promise<void>;
  } = $props();

  const uid = $props.id();
  // svelte-ignore state_referenced_locally
  let vaultId = $state(
    status.current ?? status.vaults.find((v) => v.isDefault)?.id ?? status.vaults[0]?.id ?? "",
  );
  let password = $state("");
  let input = $state<HTMLInputElement | null>(null);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let showing = $state(false);
  let deferable = $state(false);
  // The Secret Key is missing on this device: the kit cannot be shown, the
  // vaults can be forgotten instead (`KeyMissing`).
  let keyMissing = $state(false);

  // A forgotten vault leaves the list: select one that is still there.
  $effect(() => {
    if (!status.vaults.some((v) => v.id === vaultId)) {
      vaultId = status.vaults[0]?.id ?? "";
    }
  });
  let destroyed = false;

  // Handed over once to the kit screen (not reactive on purpose).
  let heldKit: KitDto | null = null;

  function takeKit(): KitDto | null {
    const k = heldKit;
    heldKit = null;
    return k;
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy || password === "") {
      return;
    }
    const pw = password;
    password = "";
    if (passwordTooLong(pw)) {
      error = { key: "prompt.tooLong" };
      return;
    }
    busy = true;
    error = null;
    try {
      const shown = await showRecoveryKit(vaultId, pw, true);
      if (destroyed) {
        return;
      }
      heldKit = shown.kit;
      showing = true;
    } catch (e) {
      if (!destroyed) {
        const err = toCmdError(e);
        error = errorMessage(err);
        deferable = !kitGateRetryable(err);
        keyMissing = err.code === "SecretKeyMissing";
      }
    } finally {
      if (!destroyed) {
        busy = false;
        if (!showing) {
          await tick();
          input?.focus();
        }
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
    heldKit = null;
    password = "";
  });
</script>

{#if showing}
  <RecoveryKit
    take={takeKit}
    pending={true}
    ondone={onconfirmed}
    onback={() => {
      showing = false;
    }}
  />
{:else}
  <section class="wizard">
    <h1>{$i18n.t("gate.title")}</h1>
    <p>{$i18n.t("gate.body")}</p>

    <form onsubmit={submit}>
      {#if status.vaults.length > 1}
        <label class="label" for={`${uid}-vault`}>{$i18n.t("unlock.vault")}</label>
        <select id={`${uid}-vault`} bind:value={vaultId} disabled={busy}>
          {#each status.vaults as vault (vault.id)}
            <option value={vault.id}>
              {vault.isDefault ? $i18n.t("unlock.vaultDefault", { name: vault.name }) : vault.name}
            </option>
          {/each}
        </select>
      {/if}

      <label class="label" for={`${uid}-pw`}>{$i18n.t("unlock.password")}</label>
      <input
        id={`${uid}-pw`}
        bind:this={input}
        class="grow-input wide"
        type="password"
        autocomplete="current-password"
        spellcheck="false"
        disabled={busy}
        bind:value={password}
      />

      {#if busy}
        <p class="sub" role="status">{$i18n.t("gate.busy")}</p>
      {:else if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
      {/if}

      <div class="line actions-row">
        <button type="submit" class="primary" disabled={busy || password === ""}>
          {$i18n.t("gate.submit")}
        </button>
      </div>
    </form>

    {#if deferable && !busy}
      <div class="defer">
        <p class="sub">{$i18n.t("gate.deferNote")}</p>
        <button type="button" onclick={ondefer}>{$i18n.t("gate.defer")}</button>
      </div>
    {/if}
    {#if keyMissing && !busy && status.vaults.length > 0}
      <KeyMissing vaults={status.vaults} {onforgotten} />
    {/if}
  </section>
{/if}

<style>
  .defer {
    margin-top: 1.5rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--line);
  }
</style>
