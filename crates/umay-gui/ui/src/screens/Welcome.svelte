<script lang="ts">
  import { i18n } from "../lib/i18n";

  // First run: this device has no profile.
  let { oncreate, onenroll }: { oncreate: () => void; onenroll: () => void } = $props();
</script>

<section class="welcome">
  <h1>{$i18n.t("welcome.title")}</h1>
  <p class="sub">{$i18n.t("welcome.tagline")}</p>
  <div class="choices">
    <button type="button" class="primary" onclick={oncreate}>{$i18n.t("welcome.create")}</button>
    <button type="button" onclick={onenroll}>{$i18n.t("welcome.enroll")}</button>
  </div>
</section>

<style>
  .welcome {
    margin-top: 3rem;
  }
  .choices {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 0.75rem;
    margin-top: 2rem;
    max-width: 22rem;
  }
  .choices button {
    padding: 0.6rem 0.8rem;
  }
</style>
