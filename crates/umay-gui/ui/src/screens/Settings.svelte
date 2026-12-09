<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import {
    forgetVault,
    getSettings,
    setDeviceSettings,
    setVaultSettings,
    showRecoveryKit,
    type AppStatus,
    type DeviceSettingsChange,
    type KitDto,
    type NoticeDto,
    type SettingPatch,
    type Settings,
    type VaultDto,
  } from "../lib/api";
  import { formatDuration, parseDuration } from "../lib/duration";
  import { i18n, type MessageKey } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";
  import AboutSection from "../components/AboutSection.svelte";
  import AppearanceSection from "../components/AppearanceSection.svelte";
  import VaultLookPicker from "../components/VaultLookPicker.svelte";
  import VaultMark from "../components/VaultMark.svelte";
  import BrowsersSection from "../components/BrowsersSection.svelte";
  import ChangePassword from "../components/ChangePassword.svelte";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import PasswordPrompt from "../components/PasswordPrompt.svelte";
  import CreateVault from "./CreateVault.svelte";
  import Enroll from "./Enroll.svelte";
  import RecoveryKit from "./RecoveryKit.svelte";

  // Settings of the current vault (stored in the vault, written in direct
  // mode with the master password) and of this device (local state file).
  // `get_settings` does not renew the idle lock; it is read when the screen
  // opens and after a save, never on a timer.
  let {
    vaultId,
    vaults,
    kitPending,
    onnotices,
    onvaultschanged,
  }: {
    vaultId: string;
    vaults: VaultDto[];
    /**
     * The profile's Recovery Kit is not confirmed yet (the start gate was
     * passed over for this run): the kit opened here can confirm it.
     */
    kitPending: boolean;
    onnotices: (notices: NoticeDto[]) => void;
    /** A vault was created, added, forgotten or made the default: re-read the status. */
    onvaultschanged: () => Promise<AppStatus | null>;
  } = $props();

  // Bounds of `umay-vault` (`AUTOLOCK_DESKTOP_SECS`, `CLIPBOARD_CLEAR_SECS`);
  // the core checks them again.
  const IDLE_MIN = 60;
  const IDLE_MAX = 86_400;
  const CLIP_MIN = 1;
  const CLIP_MAX = 3_600;
  /** `umay-app` `clipboard::DEFAULT_CLEAR_SECS`. */
  const CLIP_DEFAULT = 30;
  /** `umay-agent` `DEFAULT_IDLE`: the first value offered for a custom idle lock. */
  const IDLE_DEFAULT = 600;

  type Mode = "default" | "custom";

  const uid = $props.id();
  let settings = $state<Settings | null>(null);
  let loadError = $state<Message | null>(null);
  let destroyed = false;

  let idleMode = $state<Mode>("default");
  let idleText = $state("");
  let clipMode = $state<Mode>("default");
  let clipText = $state("");
  let idleInvalid = $state(false);
  let clipInvalid = $state(false);

  let prompt = $state(false);
  let saving = $state(false);
  let promptError = $state<Message | null>(null);
  let savedKey = $state<MessageKey | null>(null);
  let pending = $state<{ autolock: SettingPatch; clipboard: SettingPatch } | null>(null);

  let deviceBusy = $state(false);
  let deviceError = $state<Message | null>(null);
  // Bumped after a failed device change: the controls are re-created from
  // the stored settings. One-way `checked`/`value` would keep the clicked
  // state, because Svelte skips setting a value equal to the last one it set.
  let deviceEpoch = $state(0);

  let changing = $state(false);
  let passwordChanged = $state(false);

  const vaultName = $derived(vaults.find((v) => v.id === vaultId)?.name ?? "");

  // The vaults section. Create, add and the Recovery Kit replace
  // the settings while open.
  type Panel = "create" | "add" | "kit";
  let panel = $state<Panel | null>(null);
  let panelError = $state<Message | null>(null);
  let forgetting = $state<VaultDto | null>(null);
  let looking = $state<VaultDto | null>(null);
  let forgetBusy = $state(false);
  let vaultsBusy = $state(false);
  let kitPrompt = $state(false);
  let kitBusy = $state(false);
  let kitError = $state<Message | null>(null);
  // The kit between `show_recovery_kit` and the kit screen: handed over
  // once, then only the kit screen holds it. Not reactive on purpose.
  let heldKit: KitDto | null = null;

  function takeKit(): KitDto | null {
    const k = heldKit;
    heldKit = null;
    return k;
  }

  /** Closes the look dialog and puts focus back on its row's button. */
  function closeLook(): void {
    const id = looking?.id;
    looking = null;
    if (id !== undefined) {
      void focusLook(id);
    }
  }

  async function focusLook(id: string): Promise<void> {
    await tick();
    document.querySelector<HTMLElement>(`[data-look="${id}"]`)?.focus();
  }

  function openPanel(next: Panel): void {
    panelError = null;
    panel = next;
  }

  async function panelDone(notices: NoticeDto[]): Promise<void> {
    onnotices(notices);
    panel = null;
    // The new vault is unlocked and current now: the app opens it.
    await onvaultschanged();
  }

  /**
   * A create or add failed: re-read the status. If the vaults changed (a
   * create can fail after it wrote the vault), the form closes and the
   * error shows here.
   */
  async function panelFailed(error: Message): Promise<boolean> {
    const before = vaults.map((v) => v.id);
    const after = await onvaultschanged();
    if (destroyed) {
      return false;
    }
    if (
      after !== null &&
      after.hasProfile &&
      after.vaults.length === before.length &&
      after.vaults.every((v) => before.includes(v.id))
    ) {
      return true;
    }
    panel = null;
    panelError = error;
    return false;
  }

  async function makeDefault(id: string): Promise<void> {
    if (vaultsBusy) {
      return;
    }
    vaultsBusy = true;
    panelError = null;
    try {
      await setDeviceSettings({ defaultVault: id });
      await onvaultschanged();
    } catch (e) {
      if (!destroyed) {
        panelError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        vaultsBusy = false;
      }
    }
  }

  async function forget(): Promise<void> {
    const target = forgetting;
    if (target === null || forgetBusy) {
      return;
    }
    forgetBusy = true;
    panelError = null;
    try {
      await forgetVault(target.id);
      forgetting = null;
      // Forgetting the open vault closes it; the last one leaves the profile.
      await onvaultschanged();
    } catch (e) {
      if (!destroyed) {
        forgetting = null;
        panelError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        forgetBusy = false;
      }
    }
  }

  async function showKit(password: string): Promise<void> {
    if (kitBusy) {
      return;
    }
    kitBusy = true;
    kitError = null;
    try {
      // The password goes straight into the request; nothing keeps it.
      const shown = await showRecoveryKit(vaultId, password, false);
      if (destroyed) {
        return;
      }
      heldKit = shown.kit;
      kitPrompt = false;
      openPanel("kit");
    } catch (e) {
      if (!destroyed) {
        kitError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        kitBusy = false;
      }
    }
  }

  function fill(s: Settings): void {
    settings = s;
    idleMode = s.autolockSetting === null ? "default" : "custom";
    idleText = formatDuration(s.autolockSetting ?? IDLE_DEFAULT);
    clipMode = s.clipboardSetting === null ? "default" : "custom";
    clipText = String(s.clipboardSetting ?? CLIP_DEFAULT);
    idleInvalid = false;
    clipInvalid = false;
  }

  async function load(): Promise<void> {
    loadError = null;
    try {
      const s = await getSettings(vaultId);
      if (!destroyed) {
        fill(s);
      }
    } catch (e) {
      if (!destroyed) {
        loadError = errorMessage(toCmdError(e));
      }
    }
  }

  /** Seconds of a plain whole number, or null. */
  function parseSeconds(text: string): number | null {
    const t = text.trim();
    return /^\d{1,9}$/.test(t) ? Number(t) : null;
  }

  function patch(mode: Mode, value: number | null, stored: number | null): SettingPatch | null {
    if (mode === "default") {
      return stored === null ? { op: "keep" } : { op: "default" };
    }
    if (value === null) {
      return null;
    }
    return value === stored ? { op: "keep" } : { op: "set", value };
  }

  function inRange(v: number | null, min: number, max: number): number | null {
    return v !== null && v >= min && v <= max ? v : null;
  }

  // The change the form would save; null for a field that is not valid.
  const idlePatch = $derived(
    settings === null
      ? null
      : patch(idleMode, inRange(parseDuration(idleText), IDLE_MIN, IDLE_MAX), settings.autolockSetting),
  );
  const clipPatch = $derived(
    settings === null
      ? null
      : patch(clipMode, inRange(parseSeconds(clipText), CLIP_MIN, CLIP_MAX), settings.clipboardSetting),
  );
  const unchanged = $derived(idlePatch?.op === "keep" && clipPatch?.op === "keep");

  function startSave(event: SubmitEvent): void {
    event.preventDefault();
    savedKey = null;
    idleInvalid = idlePatch === null;
    clipInvalid = clipPatch === null;
    if (idlePatch === null || clipPatch === null || unchanged || saving) {
      return;
    }
    pending = { autolock: idlePatch, clipboard: clipPatch };
    promptError = null;
    prompt = true;
  }

  async function save(password: string): Promise<void> {
    if (saving || pending === null) {
      return;
    }
    const change = pending;
    saving = true;
    promptError = null;
    try {
      // The password goes straight into the request; nothing keeps it.
      const saved = await setVaultSettings(vaultId, password, change.autolock, change.clipboard);
      onnotices(saved.notices);
      if (destroyed) {
        return;
      }
      prompt = false;
      pending = null;
      savedKey = "settings.saved";
      await load();
    } catch (e) {
      if (!destroyed) {
        promptError = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        saving = false;
      }
    }
  }

  function closePrompt(): void {
    prompt = false;
    pending = null;
    promptError = null;
  }

  async function device(change: DeviceSettingsChange): Promise<void> {
    if (settings === null || deviceBusy) {
      return;
    }
    deviceBusy = true;
    deviceError = null;
    try {
      const d = await setDeviceSettings(change);
      if (!destroyed && settings !== null) {
        settings = { ...settings, ...d };
      }
    } catch (e) {
      if (!destroyed) {
        deviceError = errorMessage(toCmdError(e));
        // Re-read, then re-create the controls: they show what is stored,
        // not what was clicked.
        await load();
        deviceEpoch++;
      }
    } finally {
      if (!destroyed) {
        deviceBusy = false;
      }
    }
  }

  function toggled(event: Event): boolean {
    return (event.currentTarget as HTMLInputElement).checked;
  }

  function passwordDone(notices: NoticeDto[]): void {
    onnotices(notices);
    changing = false;
    passwordChanged = true;
  }

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    destroyed = true;
    heldKit = null;
  });
</script>

<section class="detail settings-screen">
  <div class="inner readable">
    {#if panel === "create"}
      <CreateVault newProfile={false} oncancel={() => (panel = null)} ondone={panelDone} onerror={panelFailed} />
    {:else if panel === "add"}
      <Enroll mode="add" oncancel={() => (panel = null)} ondone={panelDone} onerror={panelFailed} />
    {:else if panel === "kit"}
      <RecoveryKit
        take={takeKit}
        pending={kitPending}
        ondone={async () => {
          panel = null;
          // A confirmed kit is no longer pending: re-read the status.
          if (kitPending) {
            await onvaultschanged();
          }
        }}
        onback={() => {
          panel = null;
        }}
      />
    {:else}
    <h2>{$i18n.t("settings.title")}</h2>

    {#if loadError !== null}
      <p class="error" role="alert">{$i18n.t(loadError.key, loadError.params)}</p>
      <button type="button" onclick={() => void load()}>{$i18n.t("fatal.retry")}</button>
    {:else if settings === null}
      <p class="dim">{$i18n.t("loading")}</p>
    {:else}
      {@const s = settings}
      <h3>{$i18n.t("settings.vault", { name: vaultName })}</h3>
      <form class="card" onsubmit={startSave}>
        <p class="sub">{$i18n.t("settings.vaultNote")}</p>

        <fieldset>
          <legend>{$i18n.t("settings.idle")}</legend>
          <label class="choice">
            <input type="radio" value="default" bind:group={idleMode} disabled={saving} />
            {$i18n.t("settings.default")}
          </label>
          <label class="choice">
            <input type="radio" value="custom" bind:group={idleMode} disabled={saving} />
            {$i18n.t("settings.custom")}
          </label>
          {#if idleMode === "custom"}
            <label class="label" for={`${uid}-idle`}>{$i18n.t("settings.idleLabel")}</label>
            <input
              id={`${uid}-idle`}
              class="grow-input short"
              type="text"
              autocomplete="off"
              spellcheck="false"
              disabled={saving}
              aria-invalid={idleInvalid}
              bind:value={idleText}
              oninput={() => (idleInvalid = false)}
            />
            {#if idleInvalid}
              <p class="error">{$i18n.t("settings.idleInvalid")}</p>
            {/if}
          {/if}
          <p class="sub">
            {$i18n.t("settings.effective", { duration: formatDuration(s.effectiveIdleSecs) })}
          </p>
          {#if s.idleOverride}
            <p class="warn">{$i18n.t("settings.override")}</p>
          {/if}
        </fieldset>

        <fieldset>
          <legend>{$i18n.t("settings.clipboard")}</legend>
          <label class="choice">
            <input type="radio" value="default" bind:group={clipMode} disabled={saving} />
            {$i18n.t("settings.clipboardDefault", { secs: CLIP_DEFAULT })}
          </label>
          <label class="choice">
            <input type="radio" value="custom" bind:group={clipMode} disabled={saving} />
            {$i18n.t("settings.custom")}
          </label>
          {#if clipMode === "custom"}
            <label class="label" for={`${uid}-clip`}>{$i18n.t("settings.clipboardLabel")}</label>
            <input
              id={`${uid}-clip`}
              class="grow-input short"
              type="text"
              inputmode="numeric"
              autocomplete="off"
              spellcheck="false"
              disabled={saving}
              aria-invalid={clipInvalid}
              bind:value={clipText}
              oninput={() => (clipInvalid = false)}
            />
            {#if clipInvalid}
              <p class="error">{$i18n.t("settings.clipboardInvalid")}</p>
            {/if}
          {/if}
        </fieldset>

        {#if savedKey !== null}
          <p class="status" role="status">{$i18n.t(savedKey)}</p>
        {/if}
        <div class="line">
          <button type="submit" class="primary" disabled={saving || unchanged}>
            {$i18n.t(saving ? "settings.saving" : "settings.save")}
          </button>
        </div>
      </form>

      <div class="card">
        <h4>{$i18n.t("changePw.title")}</h4>
        <p class="sub">{$i18n.t("changePw.note")}</p>
        {#if passwordChanged}
          <p class="status" role="status">{$i18n.t("changePw.done")}</p>
        {/if}
        <button
          type="button"
          onclick={() => {
            passwordChanged = false;
            changing = true;
          }}
        >
          {$i18n.t("changePw.open")}
        </button>
      </div>

      <h3>{$i18n.t("settings.device")}</h3>
      <div class="card" aria-busy={deviceBusy}>
        <p class="sub">{$i18n.t("settings.deviceNote")}</p>

        {#key deviceEpoch}
          <label class="choice">
            <input
              type="checkbox"
              checked={s.captureSupported && s.captureExclusion}
              disabled={!s.captureSupported || deviceBusy}
              onchange={(e) => void device({ captureExclusion: toggled(e) })}
            />
            {$i18n.t("settings.capture")}
          </label>
          <p class="sub indent">
            {$i18n.t(s.captureSupported ? "settings.captureNote" : "settings.captureUnsupported")}
          </p>

          <label class="choice">
            <input
              type="checkbox"
              checked={s.keepInTray}
              disabled={deviceBusy}
              onchange={(e) => void device({ keepInTray: toggled(e) })}
            />
            {$i18n.t("settings.keepInTray")}
          </label>
          <p class="sub indent">{$i18n.t("settings.keepInTrayNote")}</p>

        {/key}

        {#if deviceError !== null}
          <p class="error" role="alert">{$i18n.t(deviceError.key, deviceError.params)}</p>
        {/if}
      </div>
    {/if}

    <AppearanceSection />

    <BrowsersSection />

    <h3>{$i18n.t("settings.vaults")}</h3>
    <div class="card" aria-busy={vaultsBusy || forgetBusy}>
      <p class="sub">{$i18n.t("settings.vaultsNote")}</p>
      <ul class="vault-list">
        {#each vaults as v (v.id)}
          <li class="vault-row">
            <div class="line row-line">
              <VaultMark color={v.color} icon={v.icon} />
              <span class="grow">{v.name}</span>
              {#if v.isDefault}
                <span class="badge">{$i18n.t("settings.isDefault")}</span>
              {:else}
                <button type="button" class="tool" disabled={vaultsBusy} onclick={() => void makeDefault(v.id)}>
                  {$i18n.t("settings.makeDefault")}
                </button>
              {/if}
              <button type="button" class="tool" data-look={v.id} onclick={() => (looking = v)}>
                {$i18n.t("vaultLook.change")}
              </button>
              <button type="button" class="tool" disabled={forgetBusy} onclick={() => (forgetting = v)}>
                {$i18n.t("settings.forget")}
              </button>
            </div>
            <p class="sub path mono">{$i18n.t("settings.vaultPath", { path: v.path })}</p>
          </li>
        {/each}
      </ul>
      {#if panelError !== null}
        <p class="error" role="alert">{$i18n.t(panelError.key, panelError.params)}</p>
      {/if}
      <div class="line wrap">
        <button type="button" onclick={() => openPanel("create")}>{$i18n.t("settings.createVault")}</button>
        <button type="button" onclick={() => openPanel("add")}>{$i18n.t("settings.addVault")}</button>
        <button
          type="button"
          onclick={() => {
            kitError = null;
            kitPrompt = true;
          }}
        >
          {$i18n.t("settings.showKit")}
        </button>
      </div>
    </div>

    <AboutSection />
    {/if}
  </div>
</section>

{#if looking !== null}
  <VaultLookPicker
    vault={looking}
    oncancel={() => closeLook()}
    ondone={async () => {
      const id = looking?.id;
      closeLook();
      await onvaultschanged();
      if (id !== undefined) {
        await focusLook(id);
      }
    }}
  />
{/if}

{#if kitPrompt}
  <PasswordPrompt
    title={$i18n.t("settings.kitTitle")}
    body={$i18n.t("settings.kitBody", { name: vaultName })}
    confirmLabel={$i18n.t("settings.kitShow")}
    busy={kitBusy}
    busyText={$i18n.t("settings.kitBusy")}
    error={kitError}
    onsubmit={(pw) => void showKit(pw)}
    oncancel={() => (kitPrompt = false)}
  />
{/if}

{#if forgetting !== null}
  <ConfirmDialog
    title={$i18n.t("settings.forgetTitle", { name: forgetting.name })}
    body={$i18n.t("settings.forgetBody")}
    confirmLabel={$i18n.t("settings.forgetConfirm")}
    danger
    busy={forgetBusy}
    onconfirm={() => void forget()}
    oncancel={() => {
      if (!forgetBusy) {
        forgetting = null;
      }
    }}
  >
    {#if vaults.length === 1}
      <p class="warn">{$i18n.t("settings.forgetLast")}</p>
    {/if}
  </ConfirmDialog>
{/if}

{#if prompt}
  <PasswordPrompt
    title={$i18n.t("settings.passwordTitle")}
    body={$i18n.t("settings.passwordBody")}
    confirmLabel={$i18n.t("settings.save")}
    busy={saving}
    busyText={$i18n.t("settings.saving")}
    error={promptError}
    onsubmit={(pw) => void save(pw)}
    oncancel={closePrompt}
  />
{/if}

{#if changing}
  <ChangePassword {vaultId} {vaultName} ondone={passwordDone} oncancel={() => (changing = false)} />
{/if}

<style>
  .settings-screen {
    flex: 1;
    min-height: 0;
  }
  .inner {
    max-width: 40rem;
  }
  h2 {
    margin: 0.5rem 0 0.75rem;
  }
  h3 {
    margin: 1rem 0 0.5rem;
    font-size: 1rem;
  }
  h4 {
    margin: 0 0 0.25rem;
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
  .choice {
    display: flex;
    gap: 0.4rem;
    align-items: center;
    margin: 0.2rem 0;
  }
  .label {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin: 0.5rem 0 0.2rem;
  }
  .short {
    max-width: 10rem;
  }
  .indent {
    margin-left: 1.6rem;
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
  /* Name first; the buttons wrap to their own line rather than shrink or
     overlap. (Not the global `.vault`, which is the unlocked-vault grid.) */
  .row-line {
    flex-wrap: wrap;
    row-gap: 0.3rem;
  }
  .row-line .grow {
    flex: 1 1 8rem;
  }
  .row-line :global(button.tool) {
    flex: none;
    white-space: nowrap;
  }
  .path {
    margin: 0.2rem 0 0;
    overflow-wrap: anywhere;
  }
  .wrap {
    flex-wrap: wrap;
    gap: 0.5rem;
  }
</style>
