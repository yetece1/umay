<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import {
    exportBackup,
    exportPlaintext,
    importItems,
    pickExportFile,
    pickImportFile,
    previewImport,
    type CmdError,
    type ExportKind,
    type Exported,
    type ImportWarning,
    type Imported,
    type ItemKind,
    type NoticeDto,
    type PlainExported,
    type Preview,
    type SourceFormatName,
  } from "../lib/api";
  import { i18n, type MessageKey, type PluralKey } from "../lib/i18n";
  import { warningText } from "../lib/importWarning";
  import { errorMessage, passwordTooLong, toCmdError, type Message } from "../lib/state";
  import Icon from "../components/Icon.svelte";
  import StrengthMeter from "../components/StrengthMeter.svelte";

  // The "Import and export" tool. Both halves act on the vault shown.
  // Paths stay in Rust: the pick commands return display text only. The
  // master and backup passwords live in this screen's fields only and are
  // wiped before each command is awaited. Previews and results carry counts
  // and the parser's warnings, never an imported or exported value.
  let {
    vaultId,
    vaultName,
    onimported,
    onnotices,
  }: {
    vaultId: string;
    /** The vault's alias: proposes export file names, rated as a hint. */
    vaultName: string;
    /** An import wrote items: the item list is read again. */
    onimported: () => void;
    onnotices: (notices: NoticeDto[]) => void;
  } = $props();

  /** The Rust side's limit for the name that proposes a file name (`MAX_VAULT_NAME_CHARS`). */
  const MAX_NAME_CHARS = 64;

  const FORMATS: readonly { value: SourceFormatName; key: MessageKey }[] = [
    { value: "auto", key: "transfer.format.auto" },
    { value: "bitwarden_json", key: "transfer.format.bitwarden_json" },
    { value: "bitwarden_csv", key: "transfer.format.bitwarden_csv" },
    { value: "chrome_csv", key: "transfer.format.chrome_csv" },
    { value: "firefox_csv", key: "transfer.format.firefox_csv" },
    { value: "keepass_xml", key: "transfer.format.keepass_xml" },
    { value: "keepassxc_csv", key: "transfer.format.keepassxc_csv" },
    { value: "umay_backup", key: "transfer.format.umay_backup" },
  ];

  const KINDS: readonly ItemKind[] = ["login", "note", "card", "identity", "totp"];

  const COUNT_KEYS: Record<ItemKind, PluralKey> = {
    login: "transfer.count.login",
    note: "transfer.count.note",
    card: "transfer.count.card",
    identity: "transfer.count.identity",
    totp: "transfer.count.totp",
  };

  const EXPORTS: readonly { value: ExportKind; key: MessageKey }[] = [
    { value: "backup", key: "transfer.export.backup" },
    { value: "bitwarden_json", key: "transfer.export.bitwarden_json" },
    { value: "bitwarden_csv", key: "transfer.export.bitwarden_csv" },
  ];

  const uid = $props.id();
  let destroyed = false;

  // The name Rust proposes file names from: 1 to 64 characters.
  const exportName = $derived(
    vaultName.trim() !== "" && [...vaultName].length <= MAX_NAME_CHARS
      ? vaultName
      : $i18n.t("transfer.defaultName"),
  );

  /** This screen's wording for codes whose general sentence fits another screen. */
  function transferError(e: CmdError): Message {
    switch (e.code) {
      case "TooWeak":
        return { key: "transfer.error.TooWeak" };
      case "PathRefused":
        return { key: "transfer.error.PathRefused" };
      case "TooLarge":
        return { key: "transfer.error.TooLarge" };
      default:
        return errorMessage(e);
    }
  }

  // ----- import -----

  /**
   * `start`: nothing picked. `picked`: a file is picked but its preview
   * failed (the format can be chosen by hand and the file read again).
   * `preview`: the preview card and the password. `result`: done.
   */
  type ImportStep = "start" | "picked" | "preview" | "result";

  let format = $state<SourceFormatName>("auto");
  let impStep = $state<ImportStep>("start");
  let impPicked = $state<string | null>(null);
  let preview = $state<Preview | null>(null);
  let tag = $state("");
  let impPassword = $state("");
  let impBackupPassword = $state("");
  let impBusy = $state<"pick" | "preview" | "import" | null>(null);
  let impError = $state<Message | null>(null);
  let imported = $state<Imported | null>(null);
  let impFirst = $state<HTMLInputElement | null>(null);
  // The preview failed in a way a format chosen by hand may fix.
  let formatHint = $state(false);

  const total = $derived(
    preview?.counts == null ? 0 : KINDS.reduce((n, k) => n + (preview?.counts?.[k] ?? 0), 0),
  );
  const nothingToImport = $derived(preview !== null && !preview.backup && total === 0);
  const impReady = $derived(
    impPassword !== "" && (preview === null || !preview.backup || impBackupPassword !== ""),
  );

  function wipeImport(): void {
    impPassword = "";
    impBackupPassword = "";
  }

  function resetImport(): void {
    wipeImport();
    impStep = "start";
    impPicked = null;
    preview = null;
    imported = null;
    tag = "";
  }

  async function chooseImport(): Promise<void> {
    if (impBusy !== null) {
      return;
    }
    impBusy = "pick";
    impError = null;
    try {
      const picked = await pickImportFile($i18n.t("transfer.import.pickTitle"));
      if (destroyed) {
        return;
      }
      // Rust keeps one picked file for both panels, and a new import pick
      // (even a cancelled one) also drops the last preview: a picked export
      // target and this panel's earlier file are gone either way.
      forgetExportPick();
      resetImport();
      if (picked === null) {
        return;
      }
      impPicked = picked.display;
      impStep = "picked";
    } catch (e) {
      if (!destroyed) {
        impError = transferError(toCmdError(e));
      }
      return;
    } finally {
      if (!destroyed) {
        impBusy = null;
      }
    }
    await runPreview();
  }

  async function runPreview(): Promise<void> {
    if (impBusy !== null || impStep !== "picked") {
      return;
    }
    impBusy = "preview";
    impError = null;
    try {
      const p = await previewImport(format);
      if (destroyed) {
        return;
      }
      preview = p;
      impStep = "preview";
    } catch (e) {
      if (destroyed) {
        return;
      }
      const err = toCmdError(e);
      impError = transferError(err);
      formatHint = err.code === "ImportFormatUnknown" || err.code === "ImportMalformed";
      if (err.code === "NoPathPicked") {
        resetImport();
      }
    } finally {
      if (!destroyed) {
        impBusy = null;
      }
    }
    if (!destroyed && impStep === "preview" && !nothingToImport) {
      await tick();
      impFirst?.focus();
    }
  }

  async function submitImport(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const p = preview;
    if (impBusy !== null || p === null || nothingToImport || !impReady) {
      return;
    }
    if (passwordTooLong(impPassword) || passwordTooLong(impBackupPassword)) {
      wipeImport();
      impError = { key: "prompt.tooLong" };
      return;
    }
    const trimmed = tag.trim();
    const pw = impPassword;
    const bpw = impBackupPassword;
    // The passwords go into the request; the fields are wiped before the
    // (long) command is awaited.
    wipeImport();
    impBusy = "import";
    impError = null;
    try {
      const req = {
        vaultId,
        format: p.format,
        password: pw,
        ...(trimmed === "" ? {} : { tag: trimmed }),
        ...(p.backup ? { backupPassword: bpw } : {}),
      };
      const result = await importItems(req);
      if (destroyed) {
        return;
      }
      imported = result;
      impStep = "result";
      onnotices(result.notices);
      onimported();
    } catch (e) {
      if (destroyed) {
        return;
      }
      const err = toCmdError(e);
      impError = transferError(err);
      // Nothing previewed any more, or the file changed since: pick again.
      if (err.code === "NoPathPicked" || err.code === "SourceChanged") {
        resetImport();
      }
    } finally {
      if (!destroyed) {
        impBusy = null;
        if (impStep === "preview") {
          await tick();
          impFirst?.focus();
        }
      }
    }
  }

  // ----- export -----

  /**
   * `start`: choose the kind. `confirm`: the plaintext warning (before any
   * dialog). `password`: a target is picked. `result`: done.
   */
  type ExportStep = "start" | "confirm" | "password" | "result";

  let kind = $state<ExportKind>("backup");
  let expStep = $state<ExportStep>("start");
  let understood = $state(false);
  let expPicked = $state<string | null>(null);
  let expPassword = $state("");
  let backupPw = $state("");
  let backupRepeat = $state("");
  let expBusy = $state<"pick" | "export" | null>(null);
  let expError = $state<Message | null>(null);
  let backupDone = $state<Exported | null>(null);
  let plainDone = $state<PlainExported | null>(null);
  let expFirst = $state<HTMLInputElement | null>(null);

  const plain = $derived(kind !== "backup");
  const backupMismatch = $derived(backupRepeat !== "" && backupPw !== backupRepeat);
  const expReady = $derived(
    expPassword !== "" && (plain || (backupPw !== "" && backupPw === backupRepeat)),
  );

  function wipeExport(): void {
    expPassword = "";
    backupPw = "";
    backupRepeat = "";
  }

  function resetExport(): void {
    wipeExport();
    expStep = "start";
    understood = false;
    expPicked = null;
    backupDone = null;
    plainDone = null;
  }

  function startExport(): void {
    expError = null;
    if (plain) {
      understood = false;
      expStep = "confirm";
    } else {
      void chooseTarget();
    }
  }

  // Rust keeps one picked file for the whole app: an export pick replaces a
  // picked import file that has no preview yet, and an import pick replaces
  // a picked export target. The other panel then goes back to its start.
  // (A previewed import is kept apart in Rust and survives an export pick.)

  function forgetImportPick(): void {
    if (impStep === "picked") {
      resetImport();
    }
  }

  function forgetExportPick(): void {
    if (expStep === "password") {
      resetExport();
    }
  }

  async function chooseTarget(): Promise<void> {
    if (expBusy !== null || (plain && !understood)) {
      return;
    }
    expBusy = "pick";
    expError = null;
    try {
      const titleKey: MessageKey = plain ? "transfer.export.pickPlainTitle" : "transfer.export.pickBackupTitle";
      const picked = await pickExportFile($i18n.t(titleKey), exportName, kind);
      if (destroyed) {
        return;
      }
      forgetImportPick();
      if (picked === null) {
        return;
      }
      wipeExport();
      expPicked = picked.display;
      expStep = "password";
    } catch (e) {
      if (!destroyed) {
        // A refused target is not kept: the user picks again.
        forgetImportPick();
        expError = transferError(toCmdError(e));
      }
      return;
    } finally {
      if (!destroyed) {
        expBusy = null;
      }
    }
    await tick();
    expFirst?.focus();
  }

  async function submitExport(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (expBusy !== null || !expReady) {
      return;
    }
    if (passwordTooLong(expPassword) || passwordTooLong(backupPw)) {
      wipeExport();
      expError = { key: "prompt.tooLong" };
      return;
    }
    const pw = expPassword;
    const bpw = backupPw;
    const which = kind;
    // Wiped before the (long) command is awaited.
    wipeExport();
    expBusy = "export";
    expError = null;
    try {
      if (which === "backup") {
        const result = await exportBackup(vaultId, pw, bpw);
        if (destroyed) {
          return;
        }
        backupDone = result;
        onnotices(result.notices);
      } else {
        const result = await exportPlaintext(vaultId, which, pw);
        if (destroyed) {
          return;
        }
        plainDone = result;
        onnotices(result.notices);
      }
      expStep = "result";
    } catch (e) {
      if (destroyed) {
        return;
      }
      const err = toCmdError(e);
      expError = transferError(err);
      switch (err.code) {
        // The pick is gone, or the target changed since it was picked: pick again.
        case "NoPathPicked":
        case "FileExists":
        case "PathRefused":
        case "DirectoryMissing":
          resetExport();
          break;
        default:
          break;
      }
    } finally {
      if (!destroyed) {
        expBusy = null;
        if (expStep === "password") {
          await tick();
          expFirst?.focus();
        }
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
    wipeImport();
    wipeExport();
  });
</script>

{#snippet warningList(warnings: ImportWarning[], more: number)}
  {#if warnings.length > 0}
    <details>
      <summary>{$i18n.tn("transfer.warnings", warnings.length + more)}</summary>
      <p class="sub">{$i18n.t("transfer.warningsNote")}</p>
      <ul class="warnings">
        {#each warnings as w, i (i)}
          <li>{warningText($i18n.t, w)}</li>
        {/each}
      </ul>
      {#if more > 0}
        <p class="sub">{$i18n.tn("transfer.moreWarnings", more)}</p>
      {/if}
    </details>
  {/if}
{/snippet}

<section class="detail transfer-screen">
  <div class="inner readable">
    <h2>{$i18n.t("transfer.title", { name: vaultName })}</h2>

    <!-- Import -->
    <h3>{$i18n.t("transfer.import.title")}</h3>
    <div class="card">
      {#if impStep === "result" && imported !== null}
        {@const r = imported}
        <p role="status">{$i18n.tn("transfer.import.added", r.added)}</p>
        {#if r.duplicates > 0}
          <p class="sub">{$i18n.tn("transfer.import.duplicates", r.duplicates)}</p>
        {/if}
        {#if r.warnings > 0}
          <p class="sub">{$i18n.tn("transfer.warnings", r.warnings)}</p>
        {/if}
        {#if r.plaintextSource}
          <p class="warn callout" role="alert">
            <Icon name="warning" />
            <span>{$i18n.t("transfer.import.deleteSource", { file: r.display })}</span>
          </p>
        {/if}
        <div class="line actions-row">
          <button type="button" onclick={resetImport}>{$i18n.t("transfer.import.again")}</button>
        </div>
      {:else}
        <label class="label" for={`${uid}-format`}>{$i18n.t("transfer.import.format")}</label>
        <select
          id={`${uid}-format`}
          class="grow-input wide"
          disabled={impBusy !== null || impStep === "preview"}
          bind:value={format}
        >
          {#each FORMATS as f (f.value)}
            <option value={f.value}>{$i18n.t(f.key)}</option>
          {/each}
        </select>

        {#if impPicked !== null}
          <p class="label">{$i18n.t("transfer.import.file")}</p>
          <p class="mono path">{impPicked}</p>
        {/if}

        <div class="line actions-row">
          <button type="button" disabled={impBusy !== null} onclick={() => void chooseImport()}>
            {$i18n.t(impPicked === null ? "transfer.import.choose" : "transfer.import.chooseAgain")}
          </button>
          {#if impStep === "picked"}
            <button type="button" disabled={impBusy !== null} onclick={() => void runPreview()}>
              {$i18n.t("transfer.import.readAgain")}
            </button>
          {/if}
        </div>

        {#if impBusy === "preview"}
          <p class="sub" role="status">{$i18n.t("transfer.import.reading")}</p>
        {/if}
        {#if impStep === "picked" && impError !== null}
          <p class="error" role="alert">{$i18n.t(impError.key, impError.params)}</p>
          {#if formatHint}
            <p class="sub">{$i18n.t("transfer.import.pickFormat")}</p>
          {/if}
        {:else if impStep === "start" && impError !== null}
          <p class="error" role="alert">{$i18n.t(impError.key, impError.params)}</p>
        {/if}

        {#if impStep === "preview" && preview !== null}
          {@const p = preview}
          <div class="preview">
            <p>
              {$i18n.t("transfer.import.detected", {
                format: $i18n.t(`transfer.format.${p.format}`),
              })}
            </p>
            {#if p.backup}
              <p class="sub">{$i18n.t("transfer.import.backupNote")}</p>
            {:else if p.counts !== null}
              {#if total === 0}
                <p class="warn">{$i18n.t("transfer.import.nothing")}</p>
              {:else}
                <p>{$i18n.tn("transfer.import.total", total)}</p>
                <ul class="counts">
                  {#each KINDS as k (k)}
                    {#if p.counts[k] > 0}
                      <li>{$i18n.tn(COUNT_KEYS[k], p.counts[k])}</li>
                    {/if}
                  {/each}
                </ul>
              {/if}
            {/if}
            {@render warningList(p.warnings, p.moreWarnings)}
          </div>

          {#if !nothingToImport}
            <form onsubmit={submitImport}>
              <label class="label" for={`${uid}-tag`}>{$i18n.t("transfer.import.tag")}</label>
              <input
                id={`${uid}-tag`}
                class="grow-input wide"
                type="text"
                autocomplete="off"
                spellcheck="false"
                maxlength={128}
                disabled={impBusy !== null}
                bind:value={tag}
              />
              <p class="sub">{$i18n.t("transfer.import.tagNote")}</p>

              <label class="label" for={`${uid}-imp-pw`}>{$i18n.t("prompt.password")}</label>
              <input
                id={`${uid}-imp-pw`}
                bind:this={impFirst}
                class="grow-input wide"
                type="password"
                autocomplete="current-password"
                spellcheck="false"
                disabled={impBusy !== null}
                bind:value={impPassword}
              />

              {#if p.backup}
                <label class="label" for={`${uid}-imp-bpw`}>{$i18n.t("transfer.backupPassword")}</label>
                <input
                  id={`${uid}-imp-bpw`}
                  class="grow-input wide"
                  type="password"
                  autocomplete="off"
                  spellcheck="false"
                  disabled={impBusy !== null}
                  bind:value={impBackupPassword}
                />
              {/if}

              {#if impBusy === "import"}
                <p class="sub" role="status">{$i18n.t("transfer.import.busy")}</p>
              {:else if impError !== null}
                <p class="error" role="alert">{$i18n.t(impError.key, impError.params)}</p>
              {/if}

              <div class="line actions-row">
                <button type="button" disabled={impBusy !== null} onclick={resetImport}>
                  {$i18n.t("dialog.cancel")}
                </button>
                <button type="submit" class="primary" disabled={impBusy !== null || !impReady}>
                  {$i18n.t("transfer.import.submit")}
                </button>
              </div>
            </form>
          {:else}
            <div class="line actions-row">
              <button type="button" onclick={resetImport}>{$i18n.t("dialog.cancel")}</button>
            </div>
          {/if}
        {/if}
      {/if}
    </div>

    <!-- Export -->
    <h3>{$i18n.t("transfer.export.title")}</h3>
    <div class="card">
      {#if expStep === "result"}
        {#if backupDone !== null}
          <p role="status">{$i18n.tn("transfer.export.backupDone", backupDone.items)}</p>
          <p class="mono path">{backupDone.display}</p>
          <p class="sub">{$i18n.t("transfer.export.backupNote")}</p>
        {:else if plainDone !== null}
          <p role="status">{$i18n.t("transfer.export.plainDone")}</p>
          <p class="mono path">{plainDone.display}</p>
          {#if plainDone.formulaLikeCells > 0}
            <p class="warn callout">
              <Icon name="warning" />
              <span>{$i18n.tn("transfer.export.formulas", plainDone.formulaLikeCells)}</span>
            </p>
          {/if}
          {@render warningList(plainDone.warnings, plainDone.moreWarnings)}
          <p class="warn callout" role="alert">
            <Icon name="warning" />
            <span>{$i18n.t("transfer.export.deleteSoon")}</span>
          </p>
        {/if}
        <div class="line actions-row">
          <button type="button" onclick={resetExport}>{$i18n.t("transfer.export.again")}</button>
        </div>
      {:else}
        <fieldset>
          <legend class="visually-hidden">{$i18n.t("transfer.export.kind")}</legend>
          {#each EXPORTS as e (e.value)}
            <label class="choice">
              <input
                type="radio"
                value={e.value}
                bind:group={kind}
                disabled={expStep !== "start" || expBusy !== null}
              />
              {$i18n.t(e.key)}
            </label>
          {/each}
        </fieldset>

        {#if expStep === "start"}
          {#if expError !== null}
            <p class="error" role="alert">{$i18n.t(expError.key, expError.params)}</p>
          {/if}
          <div class="line actions-row">
            <button type="button" class="primary" disabled={expBusy !== null} onclick={startExport}>
              {$i18n.t("transfer.export.start")}
            </button>
          </div>
        {:else if expStep === "confirm"}
          <div class="plain-warning">
            <p class="warn"><Icon name="warning" /><strong>{$i18n.t("transfer.plain.heading")}</strong></p>
            <ul>
              <li>{$i18n.t("transfer.plain.readable")}</li>
              <li>{$i18n.t("transfer.plain.synced")}</li>
              {#if kind === "bitwarden_csv"}
                <li>{$i18n.t("transfer.plain.csv")}</li>
              {/if}
              <li>{$i18n.t("transfer.plain.delete")}</li>
            </ul>
            <label class="choice">
              <input type="checkbox" bind:checked={understood} disabled={expBusy !== null} />
              {$i18n.t("transfer.plain.understand")}
            </label>
          </div>
          {#if expError !== null}
            <p class="error" role="alert">{$i18n.t(expError.key, expError.params)}</p>
          {/if}
          <div class="line actions-row">
            <button type="button" disabled={expBusy !== null} onclick={resetExport}>
              {$i18n.t("dialog.cancel")}
            </button>
            <button
              type="button"
              class="primary"
              disabled={!understood || expBusy !== null}
              onclick={() => void chooseTarget()}
            >
              {$i18n.t("transfer.plain.choose")}
            </button>
          </div>
        {:else}
          <form onsubmit={submitExport}>
            <p class="label">{$i18n.t("transfer.export.file")}</p>
            <p class="mono path">{expPicked}</p>

            <label class="label" for={`${uid}-exp-pw`}>{$i18n.t("prompt.password")}</label>
            <input
              id={`${uid}-exp-pw`}
              bind:this={expFirst}
              class="grow-input wide"
              type="password"
              autocomplete="current-password"
              spellcheck="false"
              disabled={expBusy !== null}
              bind:value={expPassword}
            />

            {#if !plain}
              <label class="label" for={`${uid}-bpw`}>{$i18n.t("transfer.backupPassword")}</label>
              <input
                id={`${uid}-bpw`}
                class="grow-input wide"
                type="password"
                autocomplete="new-password"
                spellcheck="false"
                disabled={expBusy !== null}
                bind:value={backupPw}
              />
              <StrengthMeter password={backupPw} hints={["umay", vaultName]} />

              <label class="label" for={`${uid}-brepeat`}>{$i18n.t("transfer.backupRepeat")}</label>
              <input
                id={`${uid}-brepeat`}
                class="grow-input wide"
                type="password"
                autocomplete="new-password"
                spellcheck="false"
                disabled={expBusy !== null}
                aria-invalid={backupMismatch}
                bind:value={backupRepeat}
              />
              {#if backupMismatch}
                <p class="error">{$i18n.t("create.mismatch")}</p>
              {/if}
              <p class="sub">{$i18n.t("transfer.backupRule")}</p>
              <p class="sub">{$i18n.t("transfer.export.backupNote")}</p>
            {/if}

            {#if expBusy === "export"}
              <p class="sub" role="status">
                {$i18n.t(plain ? "transfer.export.plainBusy" : "transfer.export.backupBusy")}
              </p>
            {:else if expError !== null}
              <p class="error" role="alert">{$i18n.t(expError.key, expError.params)}</p>
            {/if}

            <div class="line actions-row">
              <button type="button" disabled={expBusy !== null} onclick={resetExport}>
                {$i18n.t("dialog.cancel")}
              </button>
              <button type="submit" class="primary" disabled={expBusy !== null || !expReady}>
                {$i18n.t("transfer.export.submit")}
              </button>
            </div>
          </form>
        {/if}
      {/if}
    </div>
  </div>
</section>

<style>
  .transfer-screen {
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
  .label {
    display: block;
    font-size: 0.85em;
    color: var(--muted);
    margin: 0.5rem 0 0.2rem;
  }
  fieldset {
    border: none;
    margin: 0 0 0.5rem;
    padding: 0;
  }
  .choice {
    display: flex;
    gap: 0.4rem;
    align-items: center;
    margin: 0.2rem 0;
  }
  .preview {
    border-top: 1px solid var(--line);
    margin-top: 0.75rem;
    padding-top: 0.5rem;
  }
  .preview p {
    margin: 0.25rem 0;
  }
  .counts,
  .plain-warning ul {
    margin: 0.25rem 0;
    padding-left: 1.2rem;
  }
  .warnings {
    margin: 0.25rem 0;
    padding-left: 1.2rem;
    font-size: 0.85em;
    max-height: 14rem;
    overflow-y: auto;
    overflow-wrap: anywhere;
  }
  details {
    margin: 0.5rem 0;
  }
  summary {
    cursor: pointer;
  }
  .callout {
    display: flex;
    gap: 0.4rem;
    align-items: flex-start;
    border: 1px solid var(--warn);
    border-radius: var(--radius-s);
    padding: 0.5rem;
    margin: 0.5rem 0;
  }
  .plain-warning {
    border: 1px solid var(--danger);
    border-radius: var(--radius-s);
    padding: 0.5rem 0.75rem;
    margin: 0.5rem 0;
  }
  .plain-warning .warn {
    display: flex;
    gap: 0.4rem;
    align-items: center;
    margin: 0 0 0.25rem;
  }
</style>
