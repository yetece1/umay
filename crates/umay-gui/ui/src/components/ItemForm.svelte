<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    createItem,
    itemView,
    revealField,
    updateItem,
    type CmdError,
    type FieldRef,
    type ItemKind,
    type ItemView,
    type NoticeDto,
  } from "../lib/api";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { startKeepAlive } from "../lib/keepalive";
  import {
    customFromView,
    emptyForm,
    formFromView,
    IDENTITY_FIELDS,
    isDirty,
    toPatch,
    wipeSecrets,
    type FormModel,
    type TextModel,
  } from "../lib/patch";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import CustomFieldsEditor from "./CustomFieldsEditor.svelte";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import ListEditor from "./ListEditor.svelte";
  import SecretInput from "./SecretInput.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  // The create and edit form. Built from the masked item view:
  // no stored secret is in it until the user reveals one field. Saving sends
  // a patch of what changed (lib/patch.ts). Secrets typed, generated or
  // revealed here live only in `model` and are wiped on save, cancel and
  // unmount. While mounted, the vault's idle lock is renewed as long as the
  // user is at the window (lib/keepalive.ts).
  let {
    vaultId,
    mode,
    dirty = $bindable(false),
    onsaved,
    oncancel,
    onrefresh,
    onnotices,
  }: {
    vaultId: string;
    mode: { new: ItemKind } | { edit: ItemView };
    /** Whether saving would change anything (for the parent's leave guard). */
    dirty?: boolean;
    /** Saved: the item to show. */
    onsaved: (itemId: string) => void;
    /** Left without saving (Cancel, or Discard after a conflict). */
    oncancel: () => void;
    /** The item list may be stale (the outcome of a save is unknown). */
    onrefresh: () => void;
    /** A write's notices, for the banner (also after unmount: the write landed). */
    onnotices: (notices: NoticeDto[]) => void;
  } = $props();

  function start(): {
    model: FormModel;
    itemId: string | null;
    revision: number | null;
    revId: string | null;
  } {
    if ("new" in mode) {
      return { model: emptyForm(mode.new), itemId: null, revision: null, revId: null };
    }
    const v = mode.edit;
    return { model: formFromView(v), itemId: v.id, revision: v.revision, revId: v.revId };
  }

  const init = start();
  const itemId = init.itemId;
  let model = $state(init.model);
  // The revision the update is based on, and the one the custom field list
  // (stored positions) comes from; they differ after "Apply my changes to the
  // newer version" until the save succeeds. The custom list's revision is
  // also named by its id, which the update sends as `rebasedFrom`: a sync
  // merge can reuse revision numbers.
  let base = $state(init.revision);
  let customBase = $state(init.revision);
  let customBaseRevId = $state(init.revId);

  let busy = $state(false);
  let error = $state<Message | null>(null);
  let invalidField = $state<string | null>(null);
  let conflict = $state(false);
  let customReloaded = $state(false);
  let outcomeUnknown = $state(false);
  let confirmLeave = $state(false);
  let generatorOpen = $state(false);
  let totpShown = $state(false);

  const formId = $props.id();
  const changed = $derived(isDirty(model));
  $effect(() => {
    dirty = changed;
  });

  let destroyed = false;

  onMount(() => startKeepAlive(vaultId));

  onDestroy(() => {
    destroyed = true;
    wipeSecrets(model);
  });

  const IDENTITY_LABELS: Record<string, MessageKey> = {
    given: "identity.given",
    family: "identity.family",
    full: "identity.full",
    email: "identity.email",
    phone: "identity.phone",
    address: "identity.address",
    city: "identity.city",
    postal: "identity.postal",
    region: "identity.region",
    country: "identity.country",
    birth: "identity.birth",
  };

  const heading = $derived<MessageKey>(itemId === null ? `form.new.${model.kind}` : "form.edit");
  // Only a new TOTP item may leave the title blank (Rust falls back to the
  // issuer, then the account, as `umay add`).
  const titleLabel = $derived<MessageKey>(
    itemId === null && model.kind === "totp" ? "form.titleOptional" : "form.title",
  );

  function showError(e: CmdError): void {
    if (e.code === "InvalidValue") {
      invalidField = e.field;
    }
    error = errorMessage(e);
  }

  function reveal(field: FieldRef): () => Promise<string | null> {
    return async () => {
      if (itemId === null || base === null) {
        return null;
      }
      error = null;
      try {
        const v = (await revealField(vaultId, itemId, base, field)).value;
        return destroyed ? null : v;
      } catch (e) {
        if (!destroyed) {
          showError(toCmdError(e));
        }
        return null;
      }
    };
  }

  function finish(id: string): void {
    wipeSecrets(model);
    onsaved(id);
  }

  /** Saves; with `rebase`, first moves the update onto the newest revision. */
  async function submit(rebase: boolean): Promise<void> {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    invalidField = null;
    conflict = false;
    outcomeUnknown = false;
    try {
      if (itemId === null) {
        const created = await createItem(vaultId, model.kind, toPatch(model));
        onnotices(created.notices);
        if (!destroyed) {
          finish(created.itemId);
        }
        return;
      }
      if (rebase) {
        // Untouched fields are `keep` in the patch, so they take the newer
        // values; only the fields the user changed are written over them.
        const fresh = await itemView(vaultId, itemId);
        if (destroyed) {
          return;
        }
        base = fresh.revision;
      }
      if (base === null) {
        return;
      }
      const saved = await updateItem(vaultId, itemId, base, toPatch(model), customBaseRevId ?? undefined);
      onnotices(saved.notices);
      if (!destroyed) {
        finish(itemId);
      }
    } catch (e) {
      if (!destroyed) {
        await failed(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        busy = false;
      }
    }
  }

  async function failed(e: CmdError): Promise<void> {
    switch (e.code) {
      case "Conflict":
        conflict = true;
        return;
      case "CustomFieldsChanged":
        await reloadCustom();
        return;
      case "OutcomeUnknown":
        // Never "saved": the write may or may not have happened.
        outcomeUnknown = true;
        error = { key: "form.outcomeUnknown" };
        onrefresh();
        return;
      default:
        showError(e);
    }
  }

  /**
   * The custom fields changed elsewhere: every other edit stays, the custom
   * list is replaced by the newer one, and the next save is based on it.
   */
  async function reloadCustom(): Promise<void> {
    if (itemId === null) {
      return;
    }
    try {
      const fresh = await itemView(vaultId, itemId);
      if (destroyed) {
        return;
      }
      for (const c of model.custom) {
        c.value = "";
      }
      model.custom = customFromView(fresh.custom);
      model.customOrig = fresh.custom.map((c) => c.index);
      base = fresh.revision;
      customBase = fresh.revision;
      customBaseRevId = fresh.revId;
      customReloaded = true;
    } catch (e) {
      if (!destroyed) {
        showError(toCmdError(e));
      }
    }
  }

  function discard(): void {
    wipeSecrets(model);
    oncancel();
  }

  function cancel(): void {
    if (changed) {
      confirmLeave = true;
      return;
    }
    discard();
  }

  /**
   * Enter in the generator popover's inputs must not submit the item form:
   * that would save the item with the password the field still holds, not
   * the one being generated. Enter elsewhere in the form still saves.
   * Attached as a listener so the popover stays a plain container.
   */
  function noSubmitOnEnter(node: HTMLElement): () => void {
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement) {
        e.preventDefault();
      }
    };
    node.addEventListener("keydown", onKey);
    return () => node.removeEventListener("keydown", onKey);
  }

  function useGenerated(value: string): void {
    model.password.state = "changed";
    model.password.value = value;
    generatorOpen = false;
  }

  function replaceText(t: TextModel): void {
    t.locked = false;
    t.value = "";
  }

  function undoReplace(t: TextModel): void {
    t.locked = true;
    t.value = "";
  }

  function hasLineBreak(s: string): boolean {
    return /[\r\n]/.test(s);
  }

  const strengthInput = $derived(
    model.password.state === "changed" || model.password.state === "revealed" ? model.password.value : "",
  );
</script>

{#snippet textField(t: TextModel, id: string, label: string, field: string)}
  <div class="row" class:invalid={invalidField === field}>
    {#if t.locked}
      <div class="label">{label}</div>
      <div class="line">
        <span class="value multiline">{t.orig}</span>
      </div>
      <div class="line">
        <span class="sub grow-text">{$i18n.t("form.multiline")}</span>
        <button type="button" class="tool" onclick={() => replaceText(t)}>{$i18n.t("form.replace")}</button>
      </div>
    {:else}
      <label class="label" for={id}>{label}</label>
      <div class="line">
        <input
          {id}
          class="grow-input"
          type="text"
          autocomplete="off"
          spellcheck="false"
          aria-invalid={invalidField === field}
          value={t.value}
          oninput={(e) => (t.value = e.currentTarget.value)}
        />
        {#if hasLineBreak(t.orig)}
          <button type="button" class="tool" onclick={() => undoReplace(t)}>{$i18n.t("secret.undo")}</button>
        {/if}
      </div>
      {#if hasLineBreak(t.orig)}
        <p class="sub">{$i18n.t("form.oneLine")}</p>
      {/if}
    {/if}
  </div>
{/snippet}

{#snippet totpField()}
  {@const t = model.totp}
  {@const id = `${formId}-totp`}
  <div class="row" class:invalid={invalidField === "totp"}>
    {#if t.mode === "replace"}
      <label class="label" for={id}>{$i18n.t("totp.label")}</label>
      <div class="line">
        <input
          {id}
          class="grow-input mono"
          type={totpShown ? "text" : "password"}
          autocomplete="off"
          spellcheck="false"
          placeholder={$i18n.t("form.totpPlaceholder")}
          aria-invalid={invalidField === "totp"}
          bind:value={model.totp.value}
        />
        {#if t.value !== ""}
          <button type="button" class="tool" onclick={() => (totpShown = !totpShown)}>
            <Icon name={totpShown ? "eyeOff" : "eye"} />
            <span>{$i18n.t(totpShown ? "secret.hide" : "secret.show")}</span>
          </button>
        {/if}
        {#if t.stored || model.kind === "login"}
          <button
            type="button"
            class="tool"
            onclick={() => {
              model.totp.mode = "keep";
              model.totp.value = "";
            }}>{$i18n.t("secret.undo")}</button
          >
        {/if}
      </div>
      <p class="sub">{$i18n.t("form.totpHint")}</p>
    {:else}
      <div class="label">{$i18n.t("totp.label")}</div>
      <div class="line">
        {#if t.mode === "remove"}
          <span class="value dim">{$i18n.t("secret.cleared")}</span>
          <button type="button" class="tool" onclick={() => (model.totp.mode = "keep")}>
            {$i18n.t("secret.undo")}
          </button>
        {:else}
          <span class="value dim">{$i18n.t(t.stored ? "form.totpSet" : "secret.notSet")}</span>
          <button
            type="button"
            class="tool"
            onclick={() => {
              model.totp.mode = "replace";
              model.totp.value = "";
              totpShown = false;
            }}>{$i18n.t(t.stored ? "form.replace" : "secret.set")}</button
          >
          {#if t.stored && model.kind === "login"}
            <button type="button" class="tool" onclick={() => (model.totp.mode = "remove")}>
              {$i18n.t("form.remove")}
            </button>
          {/if}
        {/if}
      </div>
    {/if}
  </div>
{/snippet}

<section class="detail item-form" aria-busy={busy}>
  <header>
    <Icon name={model.kind} />
    <h2>{$i18n.t(heading)}</h2>
  </header>

  {#if conflict}
    <div class="banner conflict" role="alert">
      <h2>{$i18n.t("form.conflictTitle")}</h2>
      <p>{$i18n.t("form.conflictBody")}</p>
      <div class="line wrap">
        <button type="button" class="primary" disabled={busy} onclick={() => void submit(true)}>
          {$i18n.t("form.conflictApply")}
        </button>
        <button type="button" class="tool" disabled={busy} onclick={discard}>
          {$i18n.t("form.conflictDiscard")}
        </button>
      </div>
    </div>
  {/if}
  {#if customReloaded}
    <p class="warn" role="status">
      <Icon name="warning" />
      {$i18n.t("form.customReloaded")}
    </p>
  {/if}
  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {#if outcomeUnknown && itemId !== null}
      <button type="button" class="tool" disabled={busy} onclick={discard}>
        {$i18n.t("form.conflictDiscard")}
      </button>
    {/if}
  {/if}

  <form
    onsubmit={(e) => {
      e.preventDefault();
      void submit(false);
    }}
  >
    <fieldset disabled={busy}>
      <legend class="visually-hidden">{$i18n.t(heading)}</legend>
      <div class="fields">
        {@render textField(
          model.title,
          `${formId}-title`,
          $i18n.t(titleLabel),
          "title",
        )}
        <div class="row">
          <label class="line check">
            <input type="checkbox" bind:checked={model.favourite.value} />
            {$i18n.t("item.favourite")}
          </label>
        </div>

        {#if model.kind === "login"}
          {@render textField(model.username, `${formId}-username`, $i18n.t("login.username"), "username")}
          <SecretInput
            label={$i18n.t("login.password")}
            stored={model.password.stored}
            bind:state={model.password.state}
            bind:value={model.password.value}
            onreveal={reveal({ field: "password" })}
            invalid={invalidField === "password"}
          />
          <div class="row tools-row">
            <button
              type="button"
              class="tool"
              aria-expanded={generatorOpen}
              onclick={() => (generatorOpen = !generatorOpen)}
            >
              <Icon name="wand" />
              <span>{$i18n.t("form.generate")}</span>
            </button>
            {#if generatorOpen}
              <div class="popover" {@attach noSubmitOnEnter}>
                <Generator {vaultId} onuse={useGenerated} />
              </div>
            {/if}
            <StrengthMeter password={strengthInput} hints={[model.username.value, model.title.value]} />
          </div>
          <ListEditor
            bind:items={model.urls.items}
            label={$i18n.t("form.urls")}
            addLabel={$i18n.t("form.addUrl")}
            removeLabel={$i18n.t("form.removeUrl")}
            invalid={invalidField === "url"}
          />
          {@render totpField()}
          {@render textField(model.notes, `${formId}-notes`, $i18n.t("item.notes"), "notes")}
        {:else if model.kind === "note"}
          {@render textField(model.noteBody, `${formId}-body`, $i18n.t("note.body"), "body")}
        {:else if model.kind === "card"}
          {@render textField(model.cardholder, `${formId}-cardholder`, $i18n.t("card.cardholder"), "cardholder")}
          <SecretInput
            label={$i18n.t("card.number")}
            stored={model.number.stored}
            bind:state={model.number.state}
            bind:value={model.number.value}
            maskedText={model.numberLast4 !== null ? `•••• ${model.numberLast4}` : undefined}
            onreveal={reveal({ field: "cardNumber" })}
            invalid={invalidField === "number"}
          />
          <div class="row" class:invalid={invalidField === "expiry"}>
            <div class="label" id={`${formId}-expiry`}>{$i18n.t("card.expiry")}</div>
            <div class="line" role="group" aria-labelledby={`${formId}-expiry`}>
              <input
                class="grow-input short"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                maxlength="2"
                placeholder={$i18n.t("form.month")}
                aria-label={$i18n.t("form.month")}
                aria-invalid={invalidField === "expiry"}
                bind:value={model.expiry.month}
              />
              <span aria-hidden="true">/</span>
              <input
                class="grow-input year"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                maxlength="4"
                placeholder={$i18n.t("form.year")}
                aria-label={$i18n.t("form.year")}
                aria-invalid={invalidField === "expiry"}
                bind:value={model.expiry.year}
              />
            </div>
          </div>
          <SecretInput
            label={$i18n.t("card.cvv")}
            stored={model.cvv.stored}
            bind:state={model.cvv.state}
            bind:value={model.cvv.value}
            onreveal={reveal({ field: "cvv" })}
            invalid={invalidField === "cvv"}
          />
          <SecretInput
            label={$i18n.t("card.pin")}
            stored={model.pin.stored}
            bind:state={model.pin.state}
            bind:value={model.pin.value}
            onreveal={reveal({ field: "pin" })}
            invalid={invalidField === "pin"}
          />
          {@render textField(model.notes, `${formId}-notes`, $i18n.t("item.notes"), "notes")}
        {:else if model.kind === "identity"}
          {#each IDENTITY_FIELDS as name (name)}
            {@render textField(
              model.identity[name],
              `${formId}-id-${name}`,
              $i18n.t(IDENTITY_LABELS[name]),
              "identity",
            )}
          {/each}
          {@render textField(model.notes, `${formId}-notes`, $i18n.t("item.notes"), "notes")}
        {:else if model.kind === "totp"}
          {@render totpField()}
          {@render textField(model.notes, `${formId}-notes`, $i18n.t("item.notes"), "notes")}
        {/if}

        <CustomFieldsEditor
          bind:entries={model.custom}
          {vaultId}
          {itemId}
          revision={customBase}
          invalid={invalidField === "custom"}
          onerror={showError}
        />
        <ListEditor
          bind:items={model.tags.items}
          label={$i18n.t("form.tags")}
          addLabel={$i18n.t("form.addTag")}
          removeLabel={$i18n.t("form.removeTag")}
          invalid={invalidField === "tag"}
        />
      </div>

      <div class="line actions">
        <button type="button" class="tool" onclick={cancel}>{$i18n.t("dialog.cancel")}</button>
        <button type="submit" class="primary" disabled={busy || (itemId !== null && !changed)}>
          {$i18n.t(busy ? "form.saving" : "form.save")}
        </button>
      </div>
    </fieldset>
  </form>

  {#if confirmLeave}
    <ConfirmDialog
      title={$i18n.t("form.leaveTitle")}
      body={$i18n.t("form.leaveBody")}
      confirmLabel={$i18n.t("form.leaveConfirm")}
      danger
      onconfirm={() => {
        confirmLeave = false;
        discard();
      }}
      oncancel={() => (confirmLeave = false)}
    />
  {/if}
</section>

<style>
  .item-form fieldset {
    border: none;
    margin: 0;
    padding: 0;
    min-width: 0;
  }
  .item-form header {
    margin-bottom: 0.75rem;
  }
  .conflict {
    border-color: var(--warn);
  }
  .conflict p {
    margin: 0.35rem 0 0.5rem;
  }
  .wrap {
    flex-wrap: wrap;
  }
  .check {
    gap: 0.4rem;
  }
  .grow-text {
    flex: 1;
  }
  .short {
    flex: none;
    width: 3.5rem;
  }
  .year {
    flex: none;
    width: 5rem;
  }
  .popover {
    margin: 0.5rem 0;
    padding: 0.75rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: var(--soft);
  }
  .actions {
    justify-content: flex-end;
    margin-top: 0.75rem;
  }
</style>
