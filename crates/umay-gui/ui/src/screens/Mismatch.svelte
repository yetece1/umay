<script lang="ts">
  import { stopOtherAgent } from "../lib/api";
  import { i18n } from "../lib/i18n";
  import { errorMessage, toCmdError } from "../lib/state";

  let { onstopped }: { onstopped: () => void | Promise<void> } = $props();

  let busy = $state(false);
  let error = $state<ReturnType<typeof errorMessage> | null>(null);

  async function stop(): Promise<void> {
    busy = true;
    error = null;
    try {
      await stopOtherAgent();
    } catch (e) {
      error = errorMessage(toCmdError(e));
      busy = false;
      return;
    }
    busy = false;
    await onstopped();
  }
</script>

<section>
  <h1>{$i18n.t("mismatch.title")}</h1>
  <p>{$i18n.t("mismatch.body")}</p>
  {#if error !== null}
    <p role="alert">{$i18n.t(error.key, error.params)}</p>
  {/if}
  <button type="button" disabled={busy} onclick={stop}>{$i18n.t("mismatch.stop")}</button>
</section>
