<script lang="ts">
  // Settings › About: version, the experimental and not-audited notices and
  // the licence. The notice text is the gate's, read-only.
  import { i18n } from "../lib/i18n";
  import Disclaimer from "../screens/Disclaimer.svelte";
</script>

<h3>{$i18n.t("settings.about")}</h3>
<div class="card">
  <p class="version">{$i18n.t("about.version", { version: __UMAY_VERSION__ })}</p>
  <p class="warn">{$i18n.t("about.experimental")}</p>
  <p>{$i18n.t("about.notAudited")}</p>
  <p class="sub">{$i18n.t("about.licenceLabel", { licence: $i18n.t("about.licence") })}</p>
  <Disclaimer />
</div>

<style>
  .version {
    margin: 0 0 0.5rem;
    font-weight: 600;
  }
</style>
