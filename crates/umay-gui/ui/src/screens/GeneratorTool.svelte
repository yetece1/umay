<script lang="ts">
  import { i18n } from "../lib/i18n";
  import Generator from "../components/Generator.svelte";
  import Icon from "../components/Icon.svelte";
  import StrengthMeter from "../components/StrengthMeter.svelte";

  // The sidebar's generator tool: the generator, and a field to rate any
  // password. Neither value leaves this screen except through Copy (Rust);
  // both are dropped when the screen is left.
  let { vaultId }: { vaultId: string | null } = $props();

  let checked = $state("");
  let shown = $state(false);
  const checkId = $props.id();
</script>

<section class="detail tool-screen">
  <div class="inner readable">
    <h2>{$i18n.t("tool.generator")}</h2>
    <div class="card">
      <Generator {vaultId} />
    </div>

    <h2>{$i18n.t("check.title")}</h2>
    <div class="card">
      <label class="label" for={checkId}>{$i18n.t("check.label")}</label>
      <div class="line">
        <input
          id={checkId}
          class="mono grow-input"
          type={shown ? "text" : "password"}
          autocomplete="off"
          spellcheck="false"
          bind:value={checked}
        />
        {#if checked !== ""}
          <button type="button" class="tool" onclick={() => (shown = !shown)}>
            <Icon name={shown ? "eyeOff" : "eye"} />
            <span>{$i18n.t(shown ? "secret.hide" : "secret.show")}</span>
          </button>
        {/if}
      </div>
      <p class="sub">{$i18n.t("check.note")}</p>
      <StrengthMeter password={checked} />
    </div>
  </div>
</section>

<style>
  .tool-screen {
    flex: 1;
    min-height: 0;
  }
  .inner {
    max-width: 40rem;
  }
  h2 {
    margin: 0.5rem 0 0.75rem;
  }
  .label {
    display: block;
    font-size: 0.8em;
    color: var(--muted);
    margin-bottom: 0.2rem;
  }
  .grow-input {
    flex: 1;
    min-width: 0;
    padding: 0.3rem 0.4rem;
    border: 1px solid var(--line);
    border-radius: var(--radius-s);
    background: none;
    color: inherit;
    font-size: 0.95em;
  }
</style>
