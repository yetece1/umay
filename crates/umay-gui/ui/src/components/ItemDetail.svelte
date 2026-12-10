<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { changeItemState, itemView, type ItemView, type NoticeDto, type StateOp } from "../lib/api";
  import { i18n, lang, type MessageKey } from "../lib/i18n";
  import {
    errorMessage,
    formatExpiry,
    formatTime,
    shownTitle,
    toCmdError,
    type Message,
  } from "../lib/state";
  import Avatar from "./Avatar.svelte";
  import BreachCheck from "./BreachCheck.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import FieldRow from "./FieldRow.svelte";
  import Icon from "./Icon.svelte";
  import TotpCode from "./TotpCode.svelte";
  import UrlRow from "./UrlRow.svelte";

  // The open item, without secret values (decision 1). The rows below are
  // re-created whenever the item or its revision changes, which drops every
  // revealed value (THREAT_MODEL.md D2).
  let {
    vaultId,
    itemId,
    onchanged,
    onedit,
    onstatechanged,
    onnotices,
    glow = false,
  }: {
    vaultId: string;
    itemId: string;
    /** The item was reloaded because it changed elsewhere (the list may be stale). */
    onchanged: () => void;
    /** Opens the edit form on this view of the item. */
    onedit: (view: ItemView) => void;
    /** The item was trashed, restored or deleted. */
    onstatechanged: (op: StateOp) => void;
    /** A write's notices, for the banner (also after unmount: the write landed). */
    onnotices: (notices: NoticeDto[]) => void;
    /** Just saved: one accent ring around the header. */
    glow?: boolean;
  } = $props();

  let item = $state<ItemView | null>(null);
  let loading = $state(true);
  let error = $state<Message | null>(null);
  let changed = $state(false);

  // Set on unmount: an item view that arrives later is dropped.
  let destroyed = false;

  /** `true` if the item was loaded and the component is still mounted. */
  async function load(): Promise<boolean> {
    loading = true;
    error = null;
    try {
      const next = await itemView(vaultId, itemId);
      if (destroyed) {
        return false;
      }
      item = next;
      return true;
    } catch (e) {
      if (destroyed) {
        return false;
      }
      item = null;
      error = errorMessage(toCmdError(e));
      return false;
    } finally {
      if (!destroyed) {
        loading = false;
      }
    }
  }

  let acting = $state(false);
  let confirmDelete = $state(false);

  /** Trash and restore act at once (reversible); delete is confirmed first. */
  async function changeState(op: StateOp): Promise<void> {
    if (item === null || acting) {
      return;
    }
    const v = item;
    acting = true;
    error = null;
    changed = false;
    try {
      const saved = await changeItemState(vaultId, v.id, v.revision, op);
      onnotices(saved.notices);
      if (destroyed) {
        return;
      }
      confirmDelete = false;
      onstatechanged(op);
      if (op !== "delete") {
        await load();
      }
    } catch (e) {
      if (destroyed) {
        return;
      }
      confirmDelete = false;
      const err = toCmdError(e);
      if (err.code === "ItemChanged") {
        await reloadChanged();
      } else {
        error = errorMessage(err);
      }
    } finally {
      if (!destroyed) {
        acting = false;
      }
    }
  }

  async function reloadChanged(): Promise<void> {
    // Only a successful reload is "reloaded"; a failed one shows its error.
    if (!(await load())) {
      return;
    }
    changed = true;
    onchanged();
  }

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    destroyed = true;
    item = null;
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

  function identityLabel(name: string): string {
    const key = IDENTITY_LABELS[name];
    return key === undefined ? name : $i18n.t(key);
  }

  const title = $derived(item === null ? null : shownTitle(item.title));
  const modified = $derived(item === null ? null : formatTime(item.modifiedAt, $lang));
  const created = $derived(item === null ? null : formatTime(item.createdAt, $lang));
</script>

<section class="detail" aria-busy={loading}>
  <div class="readable" class:m-enter={item !== null}>
    {#if item === null}
      {#if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
        <button type="button" onclick={load}>{$i18n.t("fatal.retry")}</button>
      {:else}
        <p class="dim">{$i18n.t("loading")}</p>
      {/if}
    {:else}
      {@const v = item}
      {@const onrow = reloadChanged}
      <header class:m-glow={glow}>
        <Avatar title={title ?? ""} size="l" />
        <h2 class:dim={title === null}>{title ?? $i18n.t("item.untitled")}</h2>
        {#if v.favourite}
          <span class="star" title={$i18n.t("item.favourite")}>
            <Icon name="star" filled />
          </span>
        {/if}
      </header>
      <div class="badges">
        <span class="badge">{$i18n.t(`kind.${v.kind}`)}</span>
        {#if v.trashed}
          <span class="badge alert">{$i18n.t("item.inTrash")}</span>
        {/if}
        {#if v.conflictOf !== null}
          <span class="badge alert">{$i18n.t("item.conflictOf", { id: v.conflictOf })}</span>
        {/if}
      </div>
      <div class="line actions">
        {#if v.trashed}
          <button type="button" class="tool" disabled={acting} onclick={() => void changeState("restore")}>
            {$i18n.t("item.restore")}
          </button>
          <button type="button" class="tool danger" disabled={acting} onclick={() => (confirmDelete = true)}>
            <Icon name="trash" />
            <span>{$i18n.t("item.deletePermanently")}</span>
          </button>
        {:else}
          <button type="button" class="tool" disabled={acting} onclick={() => onedit(v)}>
            <Icon name="edit" />
            <span>{$i18n.t("item.edit")}</span>
          </button>
          <button type="button" class="tool" disabled={acting} onclick={() => void changeState("trash")}>
            <Icon name="trash" />
            <span>{$i18n.t("item.trash")}</span>
          </button>
        {/if}
      </div>
      {#if confirmDelete}
        <ConfirmDialog
          title={$i18n.t("item.deleteTitle")}
          body={$i18n.t("item.deleteBody", { title: title ?? $i18n.t("item.untitled") })}
          confirmLabel={$i18n.t("item.deletePermanently")}
          danger
          busy={acting}
          onconfirm={() => void changeState("delete")}
          oncancel={() => (confirmDelete = false)}
        />
      {/if}
      {#if changed}
        <p class="status" role="status">{$i18n.t("item.reloaded")}</p>
      {/if}
      {#if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
      {/if}

      {#key `${v.id}:${v.revision}`}
        <div class="fields">
          {#if v.body.kind === "login"}
            {@const b = v.body}
            {#if b.username !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("login.username")}
                field={{ field: "username" }}
                value={b.username}
                onchanged={onrow}
              />
            {/if}
            {#if b.hasPassword}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("login.password")}
                field={{ field: "password" }}
                masked
                onchanged={onrow}
              />
              <BreachCheck {vaultId} itemId={v.id} />
            {/if}
            {#each b.urls as url, index (index)}
              <UrlRow {vaultId} itemId={v.id} revision={v.revision} {index} {url} onchanged={onrow} />
            {/each}
            {#if b.totp !== null}
              <TotpCode {vaultId} itemId={v.id} revision={v.revision} info={b.totp} onchanged={onrow} />
            {/if}
            {#if b.notes !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("item.notes")}
                field={{ field: "notes" }}
                value={b.notes}
                multiline
                onchanged={onrow}
              />
            {/if}
            {#if b.historyCount > 0}
              <p class="sub">{$i18n.tn("login.history", b.historyCount)}</p>
            {/if}
          {:else if v.body.kind === "note"}
            <FieldRow
              {vaultId}
              itemId={v.id}
              revision={v.revision}
              label={$i18n.t("note.body")}
              field={{ field: "noteBody" }}
              value={v.body.body}
              multiline
              onchanged={onrow}
            />
          {:else if v.body.kind === "card"}
            {@const b = v.body}
            {#if b.cardholder !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("card.cardholder")}
                field={{ field: "cardholder" }}
                value={b.cardholder}
                onchanged={onrow}
              />
            {/if}
            {#if b.hasNumber}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("card.number")}
                field={{ field: "cardNumber" }}
                masked
                maskedText={b.numberLast4 !== undefined ? `•••• ${b.numberLast4}` : undefined}
                onchanged={onrow}
              />
            {/if}
            {#if b.expiry !== undefined}
              <div class="row">
                <div class="label">{$i18n.t("card.expiry")}</div>
                <div class="body">
                  <span class="value mono">{formatExpiry(b.expiry.month, b.expiry.year)}</span>
                </div>
              </div>
            {/if}
            {#if b.hasCvv}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("card.cvv")}
                field={{ field: "cvv" }}
                masked
                onchanged={onrow}
              />
            {/if}
            {#if b.hasPin}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("card.pin")}
                field={{ field: "pin" }}
                masked
                onchanged={onrow}
              />
            {/if}
            {#if b.notes !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("item.notes")}
                field={{ field: "notes" }}
                value={b.notes}
                multiline
                onchanged={onrow}
              />
            {/if}
          {:else if v.body.kind === "identity"}
            {@const b = v.body}
            {#each b.fields as f (f.name)}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={identityLabel(f.name)}
                field={{ field: "identity", name: f.name }}
                value={f.value}
                onchanged={onrow}
              />
            {/each}
            {#if b.notes !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("item.notes")}
                field={{ field: "notes" }}
                value={b.notes}
                multiline
                onchanged={onrow}
              />
            {/if}
          {:else if v.body.kind === "totp"}
            {@const b = v.body}
            <TotpCode {vaultId} itemId={v.id} revision={v.revision} info={b.totp} onchanged={onrow} />
            {#if b.notes !== undefined}
              <FieldRow
                {vaultId}
                itemId={v.id}
                revision={v.revision}
                label={$i18n.t("item.notes")}
                field={{ field: "notes" }}
                value={b.notes}
                multiline
                onchanged={onrow}
              />
            {/if}
          {/if}

          {#each v.custom as c (c.index)}
            <FieldRow
              {vaultId}
              itemId={v.id}
              revision={v.revision}
              label={c.name === "" ? $i18n.t("item.customUnnamed") : c.name}
              field={{ field: "custom", index: c.index }}
              value={c.value}
              masked={c.fieldType === "hidden"}
              onchanged={onrow}
            />
          {/each}
        </div>
      {/key}

      <footer class="sub">
        {#if v.tags.length > 0}
          <p>{$i18n.t("item.tags", { tags: v.tags.join(", ") })}</p>
        {/if}
        {#if modified !== null}
          <p>{$i18n.t("item.modified", { date: modified })}</p>
        {/if}
        {#if created !== null}
          <p>{$i18n.t("item.created", { date: created })}</p>
        {/if}
      </footer>
    {/if}
  </div>
</section>

<style>
  .actions {
    flex-wrap: wrap;
    margin-bottom: 0.75rem;
  }
  .danger {
    color: var(--danger);
  }
</style>
