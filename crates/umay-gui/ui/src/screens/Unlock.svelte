<script lang="ts">
  import { tick } from "svelte";
  import { unlock, type AppStatus, type NoticeDto } from "../lib/api";
  import { currentDaypart, greetingKey } from "../lib/appearance";
  import { i18n, lang } from "../lib/i18n";
  import { errorMessage, toCmdError } from "../lib/state";
  import Emblem from "../components/Emblem.svelte";
  import KeyMissing from "../components/KeyMissing.svelte";
  import VaultMark from "../components/VaultMark.svelte";

  let {
    status,
    preselect = null,
    onunlocked,
    oncancel,
    onforgotten,
  }: {
    status: AppStatus;
    /** The vault picked in the sidebar of an unlocked vault. */
    preselect?: string | null;
    onunlocked: (notices: NoticeDto[]) => void | Promise<void>;
    /** Present when another vault is still open: go back to it. */
    oncancel?: () => void;
    /** A vault was forgotten here (the Secret Key is missing): re-read the status. */
    onforgotten?: () => void | Promise<void>;
  } = $props();

  interface Rollback {
    seen: number;
    found: number;
    writtenBy: string;
    writtenAt: number;
  }

  const initialVault = (): string =>
    preselect ??
    status.current ??
    status.vaults.find((v) => v.isDefault)?.id ??
    status.vaults[0]?.id ??
    "";

  let vaultId = $state(initialVault());
  let password = $state("");
  let input = $state<HTMLInputElement | null>(null);
  let busy = $state(false);
  let error = $state<ReturnType<typeof errorMessage> | null>(null);
  let rollback = $state<Rollback | null>(null);
  // The Secret Key is missing on this device: unlocking cannot work, the
  // vaults can be forgotten instead (`KeyMissing`).
  let keyMissing = $state(false);

  // Read once from the local clock (never sent anywhere).
  const greeting = $derived(greetingKey($currentDaypart));
  const selected = $derived(status.vaults.find((v) => v.id === vaultId) ?? null);

  // A forgotten vault leaves the list: select one that is still there.
  $effect(() => {
    if (!status.vaults.some((v) => v.id === vaultId)) {
      vaultId = status.vaults[0]?.id ?? "";
    }
  });

  // An out-of-range timestamp makes the Date invalid and `format` throw: show
  // "unknown" instead.
  const writtenAt = $derived.by(() => {
    if (rollback === null) {
      return null;
    }
    const d = new Date(rollback.writtenAt * 1000);
    if (!Number.isFinite(d.getTime())) {
      return null;
    }
    return new Intl.DateTimeFormat($lang, { dateStyle: "medium", timeStyle: "short" }).format(d);
  });

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) {
      return;
    }
    // Move the secret into the request and wipe the field and the variable
    // before awaiting: the page must not hold the password while Argon2 runs.
    const req = { vaultId, password, acceptRollback: rollback !== null };
    password = "";
    if (input !== null) {
      input.value = "";
    }
    busy = true;
    error = null;
    keyMissing = false;
    try {
      const outcome = await unlock(req);
      if (outcome.outcome === "RollbackSuspected") {
        rollback = {
          seen: outcome.seen,
          found: outcome.found,
          writtenBy: outcome.writtenBy,
          writtenAt: outcome.writtenAt,
        };
        return;
      }
      await onunlocked(outcome.notices);
    } catch (e) {
      const err = toCmdError(e);
      error = errorMessage(err);
      keyMissing = err.code === "SecretKeyMissing";
    } finally {
      busy = false;
      // The field was disabled while busy; give focus back for the retry.
      await tick();
      input?.focus();
    }
  }

  function cancelRollback(): void {
    rollback = null;
    error = null;
  }
</script>

<section class="unlock">
  {#if rollback === null}
    <Emblem size="xl" />
    <p class="greeting">{$i18n.t(greeting)}</p>
    <h1 class="name">{$i18n.t("app.title")}</h1>
    {#if selected !== null}
      <p class="badge">
        <VaultMark color={selected.color} icon={selected.icon} />
        <span class="badge-name">{selected.name}</span>
      </p>
    {/if}
  {:else}
    <h1>{$i18n.t("rollback.title")}</h1>
    <div class="rollback" role="alert">
      <p>{$i18n.t("rollback.body")}</p>
      <ul>
        <li>{$i18n.t("rollback.seen", { seen: rollback.seen })}</li>
        <li>{$i18n.t("rollback.found", { found: rollback.found })}</li>
        <li>{$i18n.t("rollback.device", { device: rollback.writtenBy })}</li>
        <li>
          {writtenAt === null
            ? $i18n.t("rollback.dateUnknown")
            : $i18n.t("rollback.date", { date: writtenAt })}
        </li>
      </ul>
    </div>
  {/if}

  <form onsubmit={submit} aria-label={$i18n.t("unlock.title")}>
    {#if status.vaults.length > 1 && rollback === null}
      <label class="field-label">
        {$i18n.t("unlock.vault")}
        <select class="field" bind:value={vaultId} disabled={busy}>
          {#each status.vaults as vault (vault.id)}
            <option value={vault.id}>
              {vault.isDefault ? $i18n.t("unlock.vaultDefault", { name: vault.name }) : vault.name}
            </option>
          {/each}
        </select>
      </label>
    {/if}

    <label class="field-label">
      <span class="visually-hidden">{$i18n.t("unlock.password")}</span>
      <input
        class="field"
        bind:this={input}
        bind:value={password}
        type="password"
        placeholder={$i18n.t("unlock.password")}
        autocomplete="off"
        spellcheck={false}
        disabled={busy}
        required
      />
    </label>

    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}

    <button type="submit" class="primary go" disabled={busy}>
      {#if rollback !== null}
        {$i18n.t(busy ? "unlock.busy" : "rollback.open")}
      {:else}
        {$i18n.t(busy ? "unlock.busy" : "unlock.submit")}
      {/if}
    </button>
    {#if rollback !== null}
      <button type="button" class="tool" disabled={busy} onclick={cancelRollback}>
        {$i18n.t("rollback.cancel")}
      </button>
    {:else if oncancel !== undefined}
      <button type="button" class="tool" disabled={busy} onclick={oncancel}>
        {$i18n.t("unlock.back")}
      </button>
    {/if}
  </form>

  {#if keyMissing && onforgotten !== undefined && status.vaults.length > 0}
    <KeyMissing vaults={status.vaults} {onforgotten} />
  {/if}

  <p class="experimental">{$i18n.t("unlock.experimental")}</p>
</section>

<style>
  /* Kanat unlock screen: emblem, greeting, name,
     vault badge, field, button, experimental line. */
  .unlock {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.6rem;
    padding-top: 1.5rem;
    text-align: center;
  }
  .greeting {
    margin: 0.25rem 0 0;
    color: var(--muted);
  }
  .name {
    margin: -0.35rem 0 0;
    font-size: 1.9rem;
    font-weight: 700;
  }
  h1 {
    margin: 0;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    margin: 0;
    padding: 0.25rem 0.7rem;
    border-radius: 999px;
    background: var(--glass);
    border: 1px solid var(--glass-edge);
    font-size: 0.85rem;
  }
  .badge-name {
    overflow-wrap: anywhere;
  }
  .rollback {
    text-align: left;
  }
  form {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 0.6rem;
    width: min(17rem, 100%);
    margin-top: 0.4rem;
  }
  .field-label {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.85rem;
    color: var(--muted);
    text-align: left;
  }
  .field {
    box-sizing: border-box;
    width: 100%;
    min-height: 2.75rem;
    padding: 0 0.9rem;
    border-radius: var(--radius-m);
    background: var(--glass);
    border: 1px solid var(--glass-edge);
    box-shadow: var(--shadow-1);
    color: var(--ink);
    font: inherit;
    font-size: 0.95rem;
  }
  .field::placeholder {
    color: var(--muted);
    opacity: 1;
  }
  .go {
    min-height: 2.75rem;
    border-radius: var(--radius-m);
    font-weight: 650;
    font-size: 0.95rem;
    box-shadow: var(--shadow-1);
  }
  .tool {
    align-self: center;
  }
  .error {
    margin: 0;
  }
  .experimental {
    margin: 1.25rem 0 0;
    font-size: 0.8rem;
    color: var(--muted);
  }
</style>
