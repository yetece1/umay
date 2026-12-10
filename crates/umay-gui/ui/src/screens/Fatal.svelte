<script lang="ts">
  import { i18n, type MessageKey } from "../lib/i18n";

  let { title, body, onretry }: { title: MessageKey; body: MessageKey; onretry: () => void } =
    $props();
</script>

<section>
  <h1>{$i18n.t(title)}</h1>
  <p>{$i18n.t(body)}</p>
  <button type="button" onclick={onretry}>{$i18n.t("fatal.retry")}</button>
</section>
