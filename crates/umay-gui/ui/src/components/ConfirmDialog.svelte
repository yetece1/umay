<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import { i18n } from "../lib/i18n";

  // A modal question with Cancel and one confirming action. The parent
  // mounts it to ask and unmounts it on either answer; Escape counts as
  // Cancel. `children` is shown under the body (details to check).
  let {
    title,
    body,
    confirmLabel,
    danger = false,
    busy = false,
    onconfirm,
    oncancel,
    children,
  }: {
    title: string;
    body: string;
    confirmLabel: string;
    /** The action destroys data: the confirm button is red. */
    danger?: boolean;
    busy?: boolean;
    onconfirm: () => void;
    oncancel: () => void;
    children?: Snippet;
  } = $props();

  const titleId = $props.id();
  let dialog = $state<HTMLDialogElement | null>(null);

  onMount(() => {
    dialog?.showModal();
    return () => dialog?.close();
  });

  function cancelled(event: Event): void {
    // Escape: let the parent close it, so its state stays in step.
    event.preventDefault();
    oncancel();
  }
</script>

<dialog bind:this={dialog} oncancel={cancelled} aria-labelledby={titleId}>
  <h2 id={titleId}>{title}</h2>
  <p>{body}</p>
  {@render children?.()}
  <div class="actions">
    <button type="button" disabled={busy} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
    <button type="button" class="primary" class:danger disabled={busy} onclick={onconfirm}>
      {confirmLabel}
    </button>
  </div>
</dialog>

<style>
  .primary.danger {
    background: var(--danger);
    border-color: var(--danger);
    color: var(--on-danger);
  }
</style>
