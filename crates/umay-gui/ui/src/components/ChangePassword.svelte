<script lang="ts">
  import { onMount, tick } from "svelte";
  import { changePassword, type NoticeDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, passwordTooLong, toCmdError, type Message } from "../lib/state";
  import StrengthMeter from "./StrengthMeter.svelte";

  // Change the master password. The three fields live only in this
  // dialog: the repeat is compared here and never sent, and all
  // three are wiped before `change_password` is awaited. The vault stays
  // unlocked (only the Vault Key is re-wrapped).
  let {
    vaultId,
    vaultName,
    ondone,
    oncancel,
  }: {
    vaultId: string;
    /** Rated as a hint: a new password built from it is weak. */
    vaultName: string;
    /** The password was changed; the write's notices. */
    ondone: (notices: NoticeDto[]) => void;
    oncancel: () => void;
  } = $props();

  const uid = $props.id();
  const titleId = `${uid}-title`;
  let dialog = $state<HTMLDialogElement | null>(null);
  let first = $state<HTMLInputElement | null>(null);
  let current = $state("");
  let next = $state("");
  let repeat = $state("");
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let destroyed = false;

  onMount(() => {
    dialog?.showModal();
    first?.focus();
    return () => {
      destroyed = true;
      current = "";
      next = "";
      repeat = "";
      dialog?.close();
    };
  });

  const mismatch = $derived(repeat !== "" && next !== repeat);
  const ready = $derived(current !== "" && next !== "" && next === repeat);

  function wipe(): void {
    current = "";
    next = "";
    repeat = "";
    // The inputs are bound; clearing the state clears them.
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy || !ready) {
      return;
    }
    if (passwordTooLong(current) || passwordTooLong(next)) {
      wipe();
      error = { key: "prompt.tooLong" };
      return;
    }
    const cur = current;
    const nxt = next;
    wipe();
    busy = true;
    error = null;
    try {
      const saved = await changePassword(vaultId, cur, nxt);
      ondone(saved.notices);
    } catch (e) {
      if (destroyed) {
        return;
      }
      const err = toCmdError(e);
      // A weak new password is reported before the current one is checked:
      // `TooWeak` says nothing about the current password.
      error = err.code === "WrongPassword" ? { key: "changePw.wrongCurrent" } : errorMessage(err);
    } finally {
      if (!destroyed) {
        busy = false;
        await tick();
        first?.focus();
      }
    }
  }

  function cancelled(event: Event): void {
    event.preventDefault();
    if (!busy) {
      oncancel();
    }
  }
</script>

<dialog bind:this={dialog} oncancel={cancelled} aria-labelledby={titleId}>
  <form onsubmit={submit}>
    <h2 id={titleId}>{$i18n.t("changePw.title")}</h2>
    <p class="sub">{$i18n.t("changePw.body")}</p>

    <label class="label" for={`${uid}-current`}>{$i18n.t("changePw.current")}</label>
    <input
      id={`${uid}-current`}
      bind:this={first}
      class="grow-input wide"
      type="password"
      autocomplete="current-password"
      spellcheck="false"
      disabled={busy}
      bind:value={current}
    />

    <label class="label" for={`${uid}-new`}>{$i18n.t("changePw.new")}</label>
    <input
      id={`${uid}-new`}
      class="grow-input wide"
      type="password"
      autocomplete="new-password"
      spellcheck="false"
      disabled={busy}
      bind:value={next}
    />
    <StrengthMeter password={next} hints={["umay", vaultName]} />

    <label class="label" for={`${uid}-repeat`}>{$i18n.t("changePw.repeat")}</label>
    <input
      id={`${uid}-repeat`}
      class="grow-input wide"
      type="password"
      autocomplete="new-password"
      spellcheck="false"
      disabled={busy}
      aria-invalid={mismatch}
      bind:value={repeat}
    />
    {#if mismatch}
      <p class="error">{$i18n.t("changePw.mismatch")}</p>
    {/if}
    <p class="sub">{$i18n.t("changePw.rule")}</p>

    {#if busy}
      <p class="sub" role="status">{$i18n.t("changePw.busy")}</p>
    {:else if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}

    <div class="actions">
      <button type="button" disabled={busy} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
      <button type="submit" class="primary" disabled={busy || !ready}>{$i18n.t("changePw.submit")}</button>
    </div>
  </form>
</dialog>

<style>
  .label {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin: 0.5rem 0 0.2rem;
  }
  .wide {
    width: 100%;
    box-sizing: border-box;
  }
</style>
