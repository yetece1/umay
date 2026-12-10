<script lang="ts">
  // The "Kanat" wing emblem, copied from the desktop app (same geometry as
  // assets/emblem.svg) and coloured by the gold tokens in ui.css. Static and
  // decorative only: the popup is small and never animates it.
  let { size }: { size: number } = $props();

  // Gradient ids must be unique per instance.
  const uid = $props.id();
</script>

<svg class="emblem" viewBox="0 0 120 120" width={size} height={size} aria-hidden="true" focusable="false">
  <defs>
    <radialGradient id="{uid}-glow" cx="50%" cy="50%" r="50%">
      <stop class="glow-in" offset="0.7" />
      <stop class="glow-out" offset="1" />
    </radialGradient>
    <radialGradient id="{uid}-orb" cx="38%" cy="32%" r="72%">
      <stop class="orb-in" offset="0" />
      <stop class="orb-mid" offset="0.6" />
      <stop class="orb-out" offset="1" />
    </radialGradient>
    <linearGradient id="{uid}-wing" x1="0" y1="0" x2="0" y2="1">
      <stop class="wing-top" offset="0" />
      <stop class="wing-root" offset="1" />
    </linearGradient>
  </defs>
  <circle class="glow" cx="60" cy="60" r="59" fill="url(#{uid}-glow)" />
  <circle class="orb" cx="60" cy="60" r="46" fill="url(#{uid}-orb)" />
  <g class="wing-left">
    <path d="M60 82 C48 68 33 67 24 50 C37 54 46 52 55 61 C51 50 53 42 60 37 Z" fill="url(#{uid}-wing)" />
  </g>
  <g class="wing-right">
    <path
      d="M60 82 C72 68 87 67 96 50 C83 54 74 52 65 61 C69 50 67 42 60 37 Z"
      fill="url(#{uid}-wing)"
      opacity="0.85"
    />
  </g>
  <circle class="heart" cx="60" cy="67" r="4.5" />
</svg>

<style>
  .emblem {
    display: block;
    flex: none;
    overflow: visible;
  }
  .glow-in {
    stop-color: var(--accent-a);
    stop-opacity: 0.45;
  }
  .glow-out {
    stop-color: var(--accent-a);
    stop-opacity: 0;
  }
  .orb-in {
    stop-color: var(--glass-edge);
  }
  .orb-mid {
    stop-color: var(--accent-a);
    stop-opacity: 0.32;
  }
  .orb-out {
    stop-color: var(--accent-b);
    stop-opacity: 0.6;
  }
  .orb {
    stroke: var(--accent-b);
    stroke-width: 1.5;
  }
  .wing-top {
    stop-color: var(--wing-top);
  }
  .wing-root {
    stop-color: var(--wing-root);
  }
  .heart {
    fill: var(--heart);
  }
</style>
