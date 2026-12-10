<script lang="ts">
  // A vault's colour dot and icon. Decorative: always shown next to the
  // vault's name, so the colour never carries information alone (§5.7).
  import type { VaultColor, VaultIcon } from "../lib/api";
  import Icon from "./Icon.svelte";

  let { color, icon }: { color: VaultColor; icon: VaultIcon } = $props();
</script>

<span class="mark" data-color={color} aria-hidden="true">
  <span class="dot"></span>
  <Icon name={icon} />
</span>

<style>
  .mark {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    color: var(--mark);
  }
  .dot {
    width: 0.55rem;
    height: 0.55rem;
    border-radius: 50%;
    background: var(--mark);
    flex: none;
  }
  .mark[data-color="gold"] {
    --mark: var(--vault-gold);
  }
  .mark[data-color="rose"] {
    --mark: var(--vault-rose);
  }
  .mark[data-color="lavender"] {
    --mark: var(--vault-lavender);
  }
  .mark[data-color="sea"] {
    --mark: var(--vault-sea);
  }
  .mark[data-color="sage"] {
    --mark: var(--vault-sage);
  }
  .mark[data-color="clay"] {
    --mark: var(--vault-clay);
  }
</style>
