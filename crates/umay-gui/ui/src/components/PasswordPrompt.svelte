<script lang="ts">
  import { onMount, tick } from "svelte";
  import { i18n } from "../lib/i18n";
  import { passwordTooLong, type Message } from "../lib/state";

  // Asks for the vault's master password before a direct-mode command:
  // the password lives only in this input and the local below;
  // both are wiped before `onsubmit` is called, and the parent hands the
  // value straight to `invoke`, never to a store.
  let {
    title,
    body,
    confirmLabel,
    busy,
    busyText,
    error,
    onsubmit,
    oncancel,
  }: {
    title: string;
    body: string;
    confirmLabel: string;
    /** The command runs: the dialog cannot be submitted or closed. */
    busy: boolean;
    /** Shown while busy (the key derivation takes seconds). */
    busyText: string;
    /** The last attempt's error, shown in the dialog. */
    error: Message | null;
    onsubmit: (password: string) => void;
    oncancel: () => void;
  } = $props();

  const uid = $props.id();
  const titleId = `${uid}-title`;
  const inputId = `${uid}-input`;
  let dialog = $state<HTMLDialogElement | null>(null);
  let input = $state<HTMLInputElement | null>(null);
  let password = $state("");
  let tooLong = $state(false);

  onMount(() => {
    dialog?.showModal();
    input?.focus();
    return () => {
      password = "";
      dialog?.close();
    };
  });

  // Back from a failed attempt: focus the empty field for the retry.
  $effect(() => {
    if (!busy && error !== null) {
      void tick().then(() => input?.focus());
    }
  });

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    if (busy || password === "") {
      return;
    }
    tooLong = passwordTooLong(password);
    const value = password;
    password = "";
    if (input !== null) {
      input.value = "";
    }
    if (tooLong) {
      return;
    }
    onsubmit(value);
  }

  function cancelled(event: Event): void {
    // Escape: the parent closes it (not while the command runs).
    event.preventDefault();
    if (!busy) {
      oncancel();
    }
  }
</script>

<dialog bind:this={dialog} oncancel={cancelled} aria-labelledby={titleId}>
  <form onsubmit={submit}>
    <h2 id={titleId}>{title}</h2>
    <p>{body}</p>
    <label class="label" for={inputId}>{$i18n.t("prompt.password")}</label>
    <input
      id={inputId}
      bind:this={input}
      class="grow-input wide"
      type="password"
      autocomplete="current-password"
      spellcheck="false"
      disabled={busy}
      bind:value={password}
      oninput={() => (tooLong = false)}
    />
    {#if busy}
      <p class="sub" role="status">{busyText}</p>
    {:else if tooLong}
      <p class="error" role="alert">{$i18n.t("prompt.tooLong")}</p>
    {:else if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
    <div class="actions">
      <button type="button" disabled={busy} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
      <button type="submit" class="primary" disabled={busy || password === ""}>{confirmLabel}</button>
    </div>
  </form>
</dialog>

<style>
  .label {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin-bottom: 0.2rem;
  }
  .wide {
    width: 100%;
    box-sizing: border-box;
    margin-bottom: 0.5rem;
  }
</style>
