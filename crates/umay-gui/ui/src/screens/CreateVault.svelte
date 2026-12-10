<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { createVault, pickNewVaultPath, type KitDto, type NoticeDto } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, passwordTooLong, toCmdError, type Message } from "../lib/state";
  import KeyringStep from "../components/KeyringStep.svelte";
  import StrengthMeter from "../components/StrengthMeter.svelte";
  import RecoveryKit from "./RecoveryKit.svelte";

  // Create a vault: name and location, then (new profile only)
  // where the Secret Key is kept, then the master password. One command does
  // the rest and leaves the vault unlocked. While the profile's Recovery Kit
  // is unconfirmed the kit comes back and is shown before the vault.
  let {
    newProfile,
    oncancel,
    ondone,
    onerror,
  }: {
    /** No profile yet: the keyring step comes before the password. */
    newProfile: boolean;
    oncancel: () => void;
    /** The vault is created and unlocked (and its kit confirmed, if shown). */
    ondone: (notices: NoticeDto[]) => void | Promise<void>;
    /**
     * A create failed: the caller refreshes the status and says whether
     * this form still fits it (`false`: it closes the form and shows the
     * error itself).
     */
    onerror: (error: Message) => Promise<boolean>;
  } = $props();

  /** The Rust side's limits (`MAX_VAULT_NAME_CHARS`, `MAX_PICK_NAME_BYTES`). */
  const MAX_NAME_CHARS = 64;
  const MAX_PICK_NAME_BYTES = 64;

  type Step = "name" | "store" | "password" | "kit";

  const uid = $props.id();
  let step = $state<Step>("name");
  let name = $state("");
  let location = $state<string | null>(null);
  let picking = $state(false);
  let allowFileStore = $state(false);
  let askStore = $state(false);
  let password = $state("");
  let repeat = $state("");
  let busy = $state(false);
  let error = $state<Message | null>(null);
  let first = $state<HTMLInputElement | null>(null);
  let destroyed = false;

  // The kit between `create_vault` and the kit screen: handed over once,
  // then only the kit screen holds it. Not reactive state on purpose.
  let heldKit: KitDto | null = null;
  let doneNotices: NoticeDto[] = [];

  function takeKit(): KitDto | null {
    const k = heldKit;
    heldKit = null;
    return k;
  }

  // As the core checks it: 1 to 64 characters, not blank, no control characters.
  const nameValid = $derived(
    name.trim() !== "" && [...name].length <= MAX_NAME_CHARS && !/\p{Cc}/u.test(name),
  );
  const mismatch = $derived(repeat !== "" && password !== repeat);
  const ready = $derived(password !== "" && password === repeat);

  async function pick(): Promise<void> {
    if (picking || !nameValid) {
      return;
    }
    picking = true;
    error = null;
    try {
      // The proposed file name is a convenience: a name too long for it is left out.
      const proposed = new TextEncoder().encode(name).length <= MAX_PICK_NAME_BYTES ? name : undefined;
      const picked = await pickNewVaultPath($i18n.t("create.pickTitle"), proposed);
      if (!destroyed) {
        // A cancelled dialog keeps nothing in Rust either.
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

  function next(event: SubmitEvent): void {
    event.preventDefault();
    if (!nameValid || location === null) {
      return;
    }
    error = null;
    askStore = false;
    step = newProfile ? "store" : "password";
  }

  async function stored(allow: boolean): Promise<void> {
    allowFileStore = allow;
    step = "password";
    await tick();
    first?.focus();
  }

  function wipe(): void {
    password = "";
    repeat = "";
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy || !ready) {
      return;
    }
    if (passwordTooLong(password)) {
      wipe();
      error = { key: "prompt.tooLong" };
      return;
    }
    // The password goes into the request; the fields are wiped before the
    // (long) command is awaited.
    const pw = password;
    wipe();
    busy = true;
    error = null;
    try {
      const created = await createVault(name, pw, allowFileStore);
      if (destroyed) {
        return;
      }
      doneNotices = created.notices;
      if (created.kit !== null) {
        heldKit = created.kit;
        step = "kit";
      } else {
        await ondone(doneNotices);
      }
    } catch (e) {
      const err = toCmdError(e);
      const msg = errorMessage(err);
      // The status decides first: a create can fail after it wrote the
      // profile or the vault.
      const fits = await onerror(msg);
      if (destroyed || !fits) {
        return;
      }
      error = msg;
      switch (err.code) {
        case "NoPathPicked":
        case "FileExists":
        case "DirectoryMissing":
          location = null;
          step = "name";
          break;
        case "KeyringUnavailable":
          askStore = true;
          step = "store";
          break;
        case "InvalidArgument":
          if (err.field === "name") {
            step = "name";
          }
          break;
        default:
          break;
      }
    } finally {
      if (!destroyed) {
        busy = false;
        if (step === "password") {
          await tick();
          first?.focus();
        }
      }
    }
  }

  async function kitDone(): Promise<void> {
    await ondone(doneNotices);
  }

  onDestroy(() => {
    destroyed = true;
    heldKit = null;
    wipe();
  });
</script>

{#if step === "kit"}
  <!-- No kit to show (not expected): the status routes to the kit gate. -->
  <RecoveryKit take={takeKit} pending={true} ondone={kitDone} onback={kitDone} />
{:else}
  <section class="wizard">
    <h1>{$i18n.t("create.title")}</h1>

    {#if step === "name"}
      <form onsubmit={next}>
        <label class="label" for={`${uid}-name`}>{$i18n.t("create.nameLabel")}</label>
        <input
          id={`${uid}-name`}
          class="grow-input wide"
          type="text"
          autocomplete="off"
          spellcheck="false"
          maxlength={MAX_NAME_CHARS * 2}
          aria-invalid={name !== "" && !nameValid}
          bind:value={name}
        />
        {#if name !== "" && !nameValid}
          <p class="error">{$i18n.t("create.nameInvalid")}</p>
        {/if}
        <p class="sub">{$i18n.t("create.nameNote")}</p>

        <p class="label">{$i18n.t("create.location")}</p>
        <p class="mono path">{location ?? $i18n.t("create.noLocation")}</p>
        <button type="button" disabled={!nameValid || picking} onclick={() => void pick()}>
          {$i18n.t(location === null ? "create.choose" : "create.chooseAgain")}
        </button>
        <p class="sub">{$i18n.t("create.locationNote")}</p>

        {#if error !== null}
          <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
        {/if}

        <div class="line actions-row">
          <button type="button" disabled={picking} onclick={oncancel}>{$i18n.t("dialog.cancel")}</button>
          <button type="submit" class="primary" disabled={!nameValid || location === null || picking}>
            {$i18n.t("wizard.next")}
          </button>
        </div>
      </form>
    {:else if step === "store"}
      {#if error !== null}
        <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
      {/if}
      <KeyringStep ask={askStore} onresult={(allow) => void stored(allow)} {oncancel} />
    {:else}
      <form onsubmit={submit}>
        <h2>{$i18n.t("create.passwordTitle")}</h2>
        <p class="sub">{$i18n.t("create.passwordNote")}</p>

        <label class="label" for={`${uid}-pw`}>{$i18n.t("create.password")}</label>
        <input
          id={`${uid}-pw`}
          bind:this={first}
          class="grow-input wide"
          type="password"
          autocomplete="new-password"
          spellcheck="false"
          disabled={busy}
          bind:value={password}
        />
        <StrengthMeter {password} hints={["umay", name]} />

        <label class="label" for={`${uid}-repeat`}>{$i18n.t("create.repeat")}</label>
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
          <p class="error">{$i18n.t("create.mismatch")}</p>
        {/if}
        <p class="sub">{$i18n.t("create.rule")}</p>

        {#if busy}
          <p class="sub" role="status">{$i18n.t("create.busy")}</p>
        {:else if error !== null}
          <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
        {/if}

        <div class="line actions-row">
          <button
            type="button"
            disabled={busy}
            onclick={() => {
              wipe();
              error = null;
              step = "name";
            }}
          >
            {$i18n.t("wizard.back")}
          </button>
          <button type="submit" class="primary" disabled={busy || !ready}>
            {$i18n.t("create.submit")}
          </button>
        </div>
      </form>
    {/if}
  </section>
{/if}
