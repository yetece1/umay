<script lang="ts">
  // Picks a vault's colour and icon. Colours and icons carry
  // names: the colour is never the only label.
  import { onMount } from "svelte";
  import { setVaultLook, type VaultColor, type VaultDto, type VaultIcon } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import Icon from "./Icon.svelte";
  import VaultMark from "./VaultMark.svelte";

  let {
    vault,
    ondone,
    oncancel,
  }: {
    vault: VaultDto;
    /** The look was saved. */
    ondone: (saved: VaultDto) => void | Promise<void>;
    oncancel: () => void;
  } = $props();

  const uid = $props.id();
  const COLORS: VaultColor[] = ["gold", "rose", "lavender", "sea", "sage", "clay"];
  const ICONS: VaultIcon[] = ["wing", "home", "work", "star", "heart", "shield", "key", "leaf"];

  // Starts from the stored look; the dialog is re-created per vault.
  // svelte-ignore state_referenced_locally
  let color = $state<VaultColor>(vault.color);
  // svelte-ignore state_referenced_locally
  let icon = $state<VaultIcon>(vault.icon);
  let busy = $state(false);
  let error = $state<Message | null>(null);

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    let saved: VaultDto;
    try {
      saved = await setVaultLook(vault.id, color, icon);
    } catch (e) {
      error = errorMessage(toCmdError(e));
      busy = false;
      return;
    }
    // Saved: a failure in the parent's refresh is not a save failure.
    try {
      await ondone(saved);
    } catch (e) {
      error = { key: "vaultLook.refreshFailed" };
    } finally {
      busy = false;
    }
  }

  let dialog = $state<HTMLDialogElement | null>(null);

  onMount(() => {
    dialog?.showModal();
    return () => dialog?.close();
  });

  function cancelled(event: Event): void {
    // Escape: the parent closes it, so its state stays in step.
    event.preventDefault();
    if (!busy) {
      oncancel();
    }
  }
</script>

<dialog bind:this={dialog} oncancel={cancelled} aria-labelledby={`${uid}-title`}>
  <form onsubmit={save}>
    <h3 id={`${uid}-title`}>{$i18n.t("vaultLook.title", { name: vault.name })}</h3>

    <fieldset>
      <legend>{$i18n.t("vaultLook.color")}</legend>
      <div class="options">
        {#each COLORS as c (c)}
          <label class="choice">
            <input type="radio" name={`${uid}-color`} value={c} bind:group={color} disabled={busy} />
            <span class="dot" data-color={c} aria-hidden="true"></span>
            {$i18n.t(`vaultColor.${c}` satisfies MessageKey)}
          </label>
        {/each}
      </div>
    </fieldset>

    <fieldset>
      <legend>{$i18n.t("vaultLook.icon")}</legend>
      <div class="options">
        {#each ICONS as i (i)}
          <label class="choice">
            <input type="radio" name={`${uid}-icon`} value={i} bind:group={icon} disabled={busy} />
            <Icon name={i} />
            {$i18n.t(`vaultIcon.${i}` satisfies MessageKey)}
          </label>
        {/each}
      </div>
    </fieldset>

    <p class="preview">
      <VaultMark {color} {icon} />
      <span>{vault.name}</span>
    </p>

    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
    <div class="line">
      <button type="button" disabled={busy} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
      <button type="submit" class="primary" disabled={busy}>{$i18n.t("vaultLook.save")}</button>
    </div>
  </form>
</dialog>

<style>
  h3 {
    margin: 0 0 0.75rem;
  }
  fieldset {
    border: none;
    margin: 0 0 0.75rem;
    padding: 0;
  }
  legend {
    font-weight: 600;
    margin-bottom: 0.25rem;
  }
  .options {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem 1rem;
  }
  .choice {
    display: flex;
    gap: 0.4rem;
    align-items: center;
  }
  .dot {
    width: 0.9rem;
    height: 0.9rem;
    border-radius: 50%;
    border: 1px solid var(--line);
    background: var(--swatch);
    flex: none;
  }
  .dot[data-color="gold"] {
    --swatch: var(--vault-gold);
  }
  .dot[data-color="rose"] {
    --swatch: var(--vault-rose);
  }
  .dot[data-color="lavender"] {
    --swatch: var(--vault-lavender);
  }
  .dot[data-color="sea"] {
    --swatch: var(--vault-sea);
  }
  .dot[data-color="sage"] {
    --swatch: var(--vault-sage);
  }
  .dot[data-color="clay"] {
    --swatch: var(--vault-clay);
  }
  .preview {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin: 0 0 0.75rem;
    font-weight: 600;
  }
</style>
