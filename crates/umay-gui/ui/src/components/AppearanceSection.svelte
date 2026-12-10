<script lang="ts">
  // Settings: theme, accent, decoration and language of this device (spec
  // §5.5). Every choice is applied at once and saved in the local state.
  import { onDestroy } from "svelte";
  import {
    setDeviceSettings,
    type Accent,
    type Decoration,
    type DeviceSettingsChange,
    type LanguagePref,
    type Theme,
  } from "../lib/api";
  import { appearance, applyAppearance } from "../lib/appearance";
  import { i18n, resolveLang, setLang, type MessageKey } from "../lib/i18n";
  import { errorMessage, toCmdError, type Message } from "../lib/state";

  const uid = $props.id();
  const THEMES: { value: Theme; label: MessageKey }[] = [
    { value: "system", label: "theme.system" },
    { value: "light", label: "theme.light" },
    { value: "dark", label: "theme.dark" },
  ];
  const ACCENTS: { value: Accent; label: MessageKey }[] = [
    { value: "gold", label: "accent.gold" },
    { value: "rose", label: "accent.rose" },
    { value: "lavender", label: "accent.lavender" },
    { value: "sea", label: "accent.sea" },
    { value: "sage", label: "accent.sage" },
  ];
  const DECORATIONS: { value: Decoration; label: MessageKey }[] = [
    { value: "lively", label: "decor.lively" },
    { value: "calm", label: "decor.calm" },
  ];
  const LANGUAGES: { value: LanguagePref; label: MessageKey }[] = [
    { value: "system", label: "lang.system" },
    { value: "tr", label: "lang.tr" },
    { value: "en", label: "lang.en" },
  ];

  let busy = $state(false);
  let error = $state<Message | null>(null);
  let destroyed = false;
  // Choices made while a save is in flight are merged here and saved next:
  // the radios stay enabled (a disabled radio would drop keyboard focus).
  let queued: DeviceSettingsChange = {};
  // Bumped when the stored look must be shown again (a failed save): the
  // radios are re-created, because a one-way `checked` keeps the clicked state.
  let epoch = $state(0);

  async function choose(change: DeviceSettingsChange): Promise<void> {
    queued = { ...queued, ...change };
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      while (Object.keys(queued).length > 0 && !destroyed) {
        const next = queued;
        queued = {};
        const saved = (await setDeviceSettings(next)).appearance;
        applyAppearance(saved);
        if (next.language !== undefined) {
          await setLang(resolveLang(saved.language, navigator.language));
        }
      }
    } catch (e) {
      queued = {};
      if (!destroyed) {
        error = errorMessage(toCmdError(e));
        epoch++;
      }
    } finally {
      if (!destroyed) {
        busy = false;
      }
    }
  }

  onDestroy(() => {
    destroyed = true;
  });
</script>

<h3>{$i18n.t("settings.appearance")}</h3>
<div class="card" aria-busy={busy}>
  <p class="sub">{$i18n.t("settings.appearanceNote")}</p>
  {#key epoch}

  <fieldset>
    <legend>{$i18n.t("appearance.theme")}</legend>
    {#each THEMES as o (o.value)}
      <label class="choice">
        <input
          type="radio"
          name={`${uid}-theme`}
          value={o.value}
          checked={$appearance.theme === o.value}
         
          onchange={() => void choose({ theme: o.value })}
        />
        {$i18n.t(o.label)}
      </label>
    {/each}
  </fieldset>

  <fieldset>
    <legend>{$i18n.t("appearance.accent")}</legend>
    <div class="options">
      {#each ACCENTS as o (o.value)}
        <label class="choice">
          <input
            type="radio"
            name={`${uid}-accent`}
            value={o.value}
            checked={$appearance.accent === o.value}
           
            onchange={() => void choose({ accent: o.value })}
          />
          <span class="swatch" data-accent={o.value} aria-hidden="true"></span>
          {$i18n.t(o.label)}
        </label>
      {/each}
    </div>
  </fieldset>

  <fieldset>
    <legend>{$i18n.t("appearance.decoration")}</legend>
    {#each DECORATIONS as o (o.value)}
      <label class="choice">
        <input
          type="radio"
          name={`${uid}-decor`}
          value={o.value}
          checked={$appearance.decoration === o.value}
         
          onchange={() => void choose({ decoration: o.value })}
        />
        {$i18n.t(o.label)}
      </label>
    {/each}
    <p class="sub">{$i18n.t("decor.calmNote")}</p>
  </fieldset>

  <fieldset>
    <legend>{$i18n.t("settings.language")}</legend>
    {#each LANGUAGES as o (o.value)}
      <label class="choice">
        <input
          type="radio"
          name={`${uid}-lang`}
          value={o.value}
          checked={$appearance.language === o.value}
         
          onchange={() => void choose({ language: o.value })}
        />
        {$i18n.t(o.label)}
      </label>
    {/each}
  </fieldset>

  {/key}

  {#if error !== null}
    <p class="error" role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
</div>

<style>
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
  .options {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem 1rem;
  }
  .swatch {
    width: 0.9rem;
    height: 0.9rem;
    border-radius: 50%;
    border: 1px solid var(--line);
    background: var(--swatch);
    flex: none;
  }
  .swatch[data-accent="gold"] {
    --swatch: var(--swatch-gold);
  }
  .swatch[data-accent="rose"] {
    --swatch: var(--swatch-rose);
  }
  .swatch[data-accent="lavender"] {
    --swatch: var(--swatch-lavender);
  }
  .swatch[data-accent="sea"] {
    --swatch: var(--swatch-sea);
  }
  .swatch[data-accent="sage"] {
    --swatch: var(--swatch-sage);
  }
</style>
