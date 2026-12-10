<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    browserSupport,
    installBrowserSupport,
    pairedBrowsers,
    removePairedBrowser,
    uninstallBrowserSupport,
    type BrowserSupport,
    type BrowserSupportState,
    type PairedBrowser,
  } from "../lib/api";
  import { i18n, lang, type MessageKey } from "../lib/i18n";
  import { pairedVersion } from "../lib/pairingEvents";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  // The browsers section of Settings: host manifests of the supported browsers and
  // the browsers paired with this device. Labels are the browsers' own
  // claims and are only ever interpolated as text.
  const STATE_KEY: Record<BrowserSupportState, MessageKey> = {
    Installed: "settings.browsers.installed",
    NotInstalled: "settings.browsers.notInstalled",
    NotFound: "settings.browsers.notFound",
    Removed: "settings.browsers.removed",
    Failed: "settings.browsers.failed",
  };
  let destroyed = false;
  let support = $state<BrowserSupport | null>(null);
  let paired = $state<PairedBrowser[] | null>(null);
  let browsersBusy = $state(false);
  let browsersError = $state<Message | null>(null);
  let supportError = $state<Message | null>(null);
  let pairedError = $state<Message | null>(null);
  let unpairing = $state<PairedBrowser | null>(null);

  // The two parts load independently: browser support needs the home
  // directory, the paired list does not. Each shows its own error.
  async function loadBrowsers(): Promise<void> {
    const [rows, list] = await Promise.allSettled([browserSupport(), pairedBrowsers()]);
    if (destroyed) {
      return;
    }
    if (rows.status === "fulfilled") {
      support = rows.value;
    }
    if (list.status === "fulfilled") {
      paired = list.value;
    }
    supportError = rows.status === "rejected" ? errorMessage(toCmdError(rows.reason)) : null;
    pairedError = list.status === "rejected" ? errorMessage(toCmdError(list.reason)) : null;
  }

  async function changeSupport(action: () => Promise<BrowserSupport>): Promise<void> {
    if (browsersBusy) {
      return;
    }
    browsersBusy = true;
    browsersError = null;
    try {
      const result = await action();
      if (!destroyed) {
        support = result;
      }
    } catch (e) {
      if (!destroyed) {
        browsersError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        browsersBusy = false;
      }
    }
  }

  async function unpair(): Promise<void> {
    if (unpairing === null || browsersBusy) {
      return;
    }
    const id = unpairing.id;
    browsersBusy = true;
    browsersError = null;
    try {
      await removePairedBrowser(id);
      if (!destroyed) {
        unpairing = null;
        paired = await pairedBrowsers();
      }
    } catch (e) {
      if (!destroyed) {
        unpairing = null;
        browsersError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        browsersBusy = false;
      }
    }
  }

  function pairedDate(unixSeconds: number): string {
    return new Date(unixSeconds * 1000).toLocaleDateString($lang);
  }


  // A pairing finished while this section is open: show it.
  $effect(() => {
    if ($pairedVersion > 0) {
      void refreshPaired();
    }
  });

  async function refreshPaired(): Promise<void> {
    try {
      const list = await pairedBrowsers();
      if (!destroyed) {
        paired = list;
      }
    } catch {
      // The list keeps what it showed; the next change or visit re-reads it.
    }
  }

  onMount(() => {
    void loadBrowsers();
  });

  onDestroy(() => {
    destroyed = true;
  });
</script>

<h3>{$i18n.t("settings.browsers")}</h3>
<div class="card" aria-busy={browsersBusy}>
  <p class="sub">{$i18n.t("settings.browsersNote")}</p>
  {#if support !== null}
    <ul class="vault-list">
      {#each support.rows as row (row.browser)}
        <li class="line">
          <span class="grow">{row.browser}</span>
          <span class="dim">
            {$i18n.t(STATE_KEY[row.state])}{row.state === "Failed" && row.error !== null
              ? `: ${row.error}`
              : ""}
          </span>
        </li>
      {/each}
    </ul>
    {#if support.sandboxed.length > 0}
      <p class="sub">{$i18n.t("settings.browsers.sandboxed")}</p>
      <ul class="vault-list">
        {#each support.sandboxed as dir (dir)}
          <li class="dim">{dir}</li>
        {/each}
      </ul>
    {/if}
  {/if}
  {#if supportError !== null}
    <p class="error" role="alert">{$i18n.t(supportError.key, supportError.params)}</p>
  {/if}
  <div class="line wrap">
    <button
      type="button"
      disabled={browsersBusy}
      onclick={() => void changeSupport(installBrowserSupport)}
    >
      {$i18n.t("settings.browsers.install")}
    </button>
    <button
      type="button"
      disabled={browsersBusy}
      onclick={() => void changeSupport(uninstallBrowserSupport)}
    >
      {$i18n.t("settings.browsers.uninstall")}
    </button>
  </div>

  <h4>{$i18n.t("settings.browsers.paired")}</h4>
  {#if paired !== null}
    {#if paired.length === 0}
      <p class="sub">{$i18n.t("settings.browsers.noPaired")}</p>
    {:else}
      <ul class="vault-list">
        {#each paired as b (b.id)}
          <li class="line">
            <span class="grow">{b.label}</span>
            <span class="dim">{pairedDate(b.pairedAt)}</span>
            <button type="button" class="tool" disabled={browsersBusy} onclick={() => (unpairing = b)}>
              {$i18n.t("settings.browsers.remove")}
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  {/if}
  {#if pairedError !== null}
    <p class="error" role="alert">{$i18n.t(pairedError.key, pairedError.params)}</p>
  {/if}
  {#if browsersError !== null}
    <p class="error" role="alert">{$i18n.t(browsersError.key, browsersError.params)}</p>
  {/if}
</div>


{#if unpairing !== null}
  <ConfirmDialog
    title={$i18n.t("settings.browsers.removeTitle", { label: unpairing.label })}
    body={$i18n.t("settings.browsers.removeBody")}
    confirmLabel={$i18n.t("settings.browsers.remove")}
    danger
    busy={browsersBusy}
    onconfirm={() => void unpair()}
    oncancel={() => {
      if (!browsersBusy) {
        unpairing = null;
      }
    }}
  />
{/if}

<style>
  h3 {
    margin: 1rem 0 0.5rem;
    font-size: 1rem;
  }
  h4 {
    margin: 0 0 0.25rem;
  }
  .vault-list {
    list-style: none;
    margin: 0 0 0.75rem;
    padding: 0;
  }
  .vault-list li {
    padding: 0.35rem 0;
    border-bottom: 1px solid var(--line);
  }
  .wrap {
    flex-wrap: wrap;
    gap: 0.5rem;
  }
</style>
