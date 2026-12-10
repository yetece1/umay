<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { addVault, enrollDevice, pickExistingVaultPath, type NoticeDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { caretAfterGrouping, groupSecretKey } from "../lib/secretKey";
  import { errorMessage, passwordTooLong, toCmdError, type Message } from "../lib/state";
  import KeyringStep from "../components/KeyringStep.svelte";

  // Two flows on an existing vault file:
  // - `enroll`: a device without a profile joins with the Secret
  //   Key typed from the Recovery Kit and the master password. The keyring
  //   step comes before the Secret Key field.
  // - `add`: this profile registers another of its vaults with
  //   the master password (the Secret Key comes from this device's store).
  // Either way the vault is unlocked afterwards. The typed Secret Key and
  // password are wiped from this form as soon as the request is made.
  let {
    mode,
    oncancel,
    ondone,
    onerror,
  }: {
    mode: "enroll" | "add";
    oncancel: () => void;
    ondone: (notices: NoticeDto[]) => void | Promise<void>;
    /** As `CreateVault`'s: refresh the status; `false` closes this form. */
    onerror: (error: Message) => Promise<boolean>;
  } = $props();

  /** The Rust side's limit on the typed Secret Key, in bytes. */
  const MAX_SECRET_KEY_BYTES = 1024;

  type Step = "file" | "store" | "secrets" | "updated";

  const uid = $props.id();
  let step = $state<Step>("file");
  let location = $state<string | null>(null);
  let picking = $state(false);
  let allowFileStore = $state(false);
  let askStore = $state(false);
  let secretKey = $state("");
  let password = $state("");
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let cleared = $state(false);
  let first = $state<HTMLInputElement | null>(null);
  let destroyed = false;
  let doneNotices: NoticeDto[] = [];

  const enrolling = $derived(mode === "enroll");
  const ready = $derived(password !== "" && (!enrolling || secretKey.trim() !== ""));

  async function pick(): Promise<void> {
    if (picking) {
      return;
    }
    picking = true;
    error = null;
    try {
      const picked = await pickExistingVaultPath(
        $i18n.t(enrolling ? "enroll.pickTitle" : "addVault.pickTitle"),
      );
      if (!destroyed) {
        location = picked?.display ?? null;
      }
    } catch (e) {
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
      }
    } finally {
      if (!destroyed) {
        picking = false;
      }
    }
  }

  async function next(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (location === null) {
      return;
    }
    error = null;
    askStore = false;
    if (enrolling) {
      step = "store";
    } else {
      await toSecrets();
    }
  }

  async function toSecrets(): Promise<void> {
    step = "secrets";
    await tick();
    first?.focus();
  }

  function stored(allow: boolean): void {
    allowFileStore = allow;
    void toSecrets();
  }

  /** Regroups the typed key for display; the caret stays after the same character. */
  function typedKey(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const raw = input.value;
    const caret = input.selectionStart ?? raw.length;
    const grouped = groupSecretKey(raw);
    secretKey = grouped;
    if (grouped !== raw) {
      input.value = grouped;
      const at = caretAfterGrouping(raw, caret, grouped);
      input.setSelectionRange(at, at);
    }
  }

  function wipe(): void {
    secretKey = "";
    password = "";
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy || !ready) {
      return;
    }
    if (passwordTooLong(password) || new TextEncoder().encode(secretKey).length > MAX_SECRET_KEY_BYTES) {
      wipe();
      error = { key: "prompt.tooLong" };
      return;
    }
    // Both secrets go into the request; the fields are wiped before the
    // (long) command is awaited.
    const key = secretKey;
    const pw = password;
    wipe();
    busy = true;
    error = null;
    cleared = false;
    try {
      const opened = enrolling ? await enrollDevice(key, pw, allowFileStore) : await addVault(pw);
      if (destroyed) {
        return;
      }
      doneNotices = opened.notices;
      if (opened.updated) {
        step = "updated";
      } else {
        await ondone(doneNotices);
      }
    } catch (e) {
      const err = toCmdError(e);
      // One answer for a wrong password, a wrong Secret Key and a file that
      // is not a vault (no oracle on which was wrong).
      const msg: Message =
        err.code === "WrongPassword"
          ? { key: enrolling ? "enroll.wrong" : "addVault.wrong" }
          : errorMessage(err);
      const fits = await onerror(msg);
      if (destroyed || !fits) {
        return;
      }
      error = msg;
      cleared = true;
      switch (err.code) {
        case "NoPathPicked":
          location = null;
          step = "file";
          break;
        case "KeyringUnavailable":
          askStore = true;
          step = "store";
          break;
        default:
          break;
      }
    } finally {
      if (!destroyed) {
        busy = false;
        if (step === "secrets") {
          await tick();
          first?.focus();
        }
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
    wipe();
  });
</script>

<section class="wizard">
  <h1>{$i18n.t(enrolling ? "enroll.title" : "addVault.title")}</h1>

  {#if step === "file"}
    <form onsubmit={next}>
      <p>{$i18n.t(enrolling ? "enroll.intro" : "addVault.intro")}</p>
      <p class="label">{$i18n.t("enroll.file")}</p>
      <p class="mono path">{location ?? $i18n.t("enroll.noFile")}</p>
      <button type="button" disabled={picking} onclick={() => void pick()}>
        {$i18n.t(location === null ? "enroll.choose" : "enroll.chooseAgain")}
      </button>

      {#if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
      {/if}

      <div class="line actions-row">
        <button type="button" disabled={picking} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
        <button type="submit" class="primary" disabled={location === null || picking}>
          {$i18n.t("wizard.next")}
        </button>
      </div>
    </form>
  {:else if step === "store"}
    {#if error !== null}
      <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
    {/if}
    <KeyringStep ask={askStore} onresult={stored} {oncancel} />
  {:else if step === "secrets"}
    <form onsubmit={submit}>
      <p class="sub">{$i18n.t("enroll.fileChosen", { file: location ?? "" })}</p>

      {#if enrolling}
        <label class="label" for={`${uid}-key`}>{$i18n.t("enroll.secretKey")}</label>
        <input
          id={`${uid}-key`}
          bind:this={first}
          class="grow-input wide mono"
          type="text"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          placeholder={$i18n.t("enroll.secretKeyPlaceholder")}
          disabled={busy}
          value={secretKey}
          oninput={typedKey}
        />
        <p class="sub">{$i18n.t("enroll.secretKeyNote")}</p>
      {/if}

      <label class="label" for={`${uid}-pw`}>{$i18n.t("enroll.password")}</label>
      {#if enrolling}
        <input
          id={`${uid}-pw`}
          class="grow-input wide"
          type="password"
          autocomplete="current-password"
          spellcheck="false"
          disabled={busy}
          bind:value={password}
        />
      {:else}
        <input
          id={`${uid}-pw`}
          bind:this={first}
          class="grow-input wide"
          type="password"
          autocomplete="current-password"
          spellcheck="false"
          disabled={busy}
          bind:value={password}
        />
      {/if}

      {#if busy}
        <p class="sub" role="status">{$i18n.t("enroll.busy")}</p>
      {:else if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
        {#if cleared}
          <p class="sub">{$i18n.t(enrolling ? "enroll.cleared" : "addVault.cleared")}</p>
        {/if}
      {/if}

      <div class="line actions-row">
        <button
          type="button"
          disabled={busy}
          onclick={() => {
            wipe();
            error = null;
            step = "file";
          }}
        >
          {$i18n.t("wizard.back")}
        </button>
        <button type="submit" class="primary" disabled={busy || !ready}>
          {$i18n.t(enrolling ? "enroll.submit" : "addVault.submit")}
        </button>
      </div>
    </form>
  {:else}
    <h2>{$i18n.t("addVault.updatedTitle")}</h2>
    <p>{$i18n.t("addVault.updated")}</p>
    <button type="button" class="primary" onclick={() => void ondone(doneNotices)}>
      {$i18n.t("wizard.continue")}
    </button>
  {/if}
</section>
