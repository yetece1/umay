<script lang="ts">
  import { onDestroy } from "svelte";
  import { copyField, openItemUrl, type UrlInfo } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import ConfirmOpen from "./ConfirmOpen.svelte";
  import Icon from "./Icon.svelte";

  // A login URL. Shown as text, never as a link: the WebView never navigates.
  // "Open" sends only the item, revision and index; Rust reads the stored URL
  // and opens it in the system browser (THREAT_MODEL.md D8).
  let {
    vaultId,
    itemId,
    revision,
    index,
    url,
    onchanged,
  }: {
    vaultId: string;
    itemId: string;
    revision: number;
    index: number;
    url: UrlInfo;
    onchanged: () => void;
  } = $props();

  let confirming = $state(false);
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let copiedSecs = $state<number | null>(null);
  let opened = $state(false);

  // Set on unmount: a late reply must not reload the item or show a result.
  let destroyed = false;
  onDestroy(() => {
    destroyed = true;
  });

  function failed(e: unknown): void {
    if (destroyed) {
      return;
    }
    const err = toCmdError(e);
    if (err.code === "ItemChanged") {
      onchanged();
      return;
    }
    error = errorMessage(err);
  }

  function ask(): void {
    error = null;
    opened = false;
    confirming = true;
  }

  async function open(): Promise<void> {
    busy = true;
    try {
      await openItemUrl(vaultId, itemId, revision, index);
      opened = true;
    } catch (e) {
      failed(e);
    } finally {
      busy = false;
      confirming = false;
    }
  }

  async function copy(): Promise<void> {
    error = null;
    copiedSecs = null;
    opened = false;
    try {
      copiedSecs = (await copyField(vaultId, itemId, revision, { field: "url", index }))
        .clearAfterSecs;
    } catch (e) {
      failed(e);
    }
  }
</script>

<div class="row">
  <div class="label">{$i18n.t("login.url")}</div>
  <div class="body">
    <div class="line">
      <span class="value">{url.text}</span>
      {#if url.openable && url.host !== null}
        <button type="button" class="tool" onclick={ask}>
          <Icon name="external" />
          <span>{$i18n.t("open.button")}</span>
        </button>
      {/if}
      <button type="button" class="tool" onclick={copy}>
        <Icon name="copy" />
        <span>{$i18n.t("field.copy")}</span>
      </button>
    </div>
    {#if url.punycode}
      <p class="warn">
        <Icon name="warning" />
        {$i18n.t("open.punycodeShort")}
      </p>
    {/if}
    {#if opened}
      <p class="status" role="status">{$i18n.t("open.done")}</p>
    {/if}
    {#if copiedSecs !== null}
      <p class="status" role="status">{$i18n.t("field.copied", { secs: copiedSecs })}</p>
    {/if}
    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
  </div>
</div>

{#if confirming && url.host !== null}
  <ConfirmOpen
    host={url.host}
    text={url.text}
    punycode={url.punycode}
    {busy}
    onconfirm={open}
    oncancel={() => (confirming = false)}
  />
{/if}
