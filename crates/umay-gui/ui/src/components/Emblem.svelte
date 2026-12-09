<script lang="ts" module>
  export type EmblemSize = "xl" | "m" | "s";
  export type EmblemState = "idle" | "open" | "fold";

  const PX: Record<EmblemSize, number> = { xl: 120, m: 36, s: 20 };
</script>

<script lang="ts">
  // The "Kanat" wing emblem (Umay Ana's wings on a glowing orb). Same
  // geometry as assets/emblem.svg, the source of the app and extension icons;
  // here every colour follows the accent tokens. Decorative only.
  //
  // `state`: idle flaps gently (class `flap`, so Calm, a hidden window and
  // reduced motion stop it, see tokens.css); open spreads the wings, fold
  // closes them around the orb. The wings move with a `transform` transition.
  let {
    size,
    state = "idle",
    breathe = false,
  }: {
    size: EmblemSize;
    state?: EmblemState;
    /** Slowly swells and fades (the empty vault); stopped like `flap`. */
    breathe?: boolean;
  } = $props();

  // Gradient ids must be unique per instance: several emblems can be on screen.
  const uid = $props.id();
  const idle = $derived(state === "idle");
</script>

<svg
  class="emblem"
  class:breathe
  data-state={state}
  viewBox="0 0 120 120"
  width={PX[size]}
  height={PX[size]}
  aria-hidden="true"
  focusable="false"
>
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
  <circle class="glow" class:pulse={idle} cx="60" cy="60" r="59" fill="url(#{uid}-glow)" />
  <circle class="orb" cx="60" cy="60" r="46" fill="url(#{uid}-orb)" />
  <g class="wing-left" class:flap={idle}>
    <path d="M60 82 C48 68 33 67 24 50 C37 54 46 52 55 61 C51 50 53 42 60 37 Z" fill="url(#{uid}-wing)" />
  </g>
  <g class="wing-right" class:flap={idle}>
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
    transform-origin: center;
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
  /* Light: accent wings darkening to the focus tone, a pale heart. Dark:
     lighter wings (the focus tone is light there) and an ink-coloured heart. */
  .wing-top {
    stop-color: var(--accent-b);
  }
  .wing-root {
    stop-color: var(--focus);
  }
  .heart {
    fill: var(--glass-edge);
  }
  :global(:root[data-theme="dark"]) .wing-top {
    stop-color: var(--accent-a);
  }
  :global(:root[data-theme="dark"]) .wing-root {
    stop-color: var(--accent-b);
  }
  :global(:root[data-theme="dark"]) .heart {
    fill: var(--ink);
  }

  /* Both wings turn around their shared root (60, 82). */
  .wing-left,
  .wing-right {
    transform-box: view-box;
    transform-origin: 60px 82px;
    transition: transform var(--t-wing) var(--ease);
  }
  .wing-left {
    --flap: -9deg;
  }
  .wing-right {
    --flap: 9deg;
  }
  /* Open: spread outwards and down. Fold: raised over the orb, crossing
     above it (wrapping it). */
  .emblem[data-state="open"] .wing-left {
    transform: rotate(-16deg);
  }
  .emblem[data-state="open"] .wing-right {
    transform: rotate(16deg);
  }
  .emblem[data-state="fold"] .wing-left {
    transform: rotate(34deg);
  }
  .emblem[data-state="fold"] .wing-right {
    transform: rotate(-34deg);
  }

  /* The unlock / lock animation: an ancestor of the overlay's .wing-emblem
     (App.svelte; the only emblem that plays it) carries data-wing while it
     runs (lib/motion.ts sets and removes it; Calm and reduced motion never
     get it, and tokens.css stops every animation under reduced motion).
     Open: from folded to spread. Fold: from spread to folded. */
  :global([data-wing="open"] .wing-emblem) .wing-left {
    animation: open-left var(--t-wing) var(--ease) both;
  }
  :global([data-wing="open"] .wing-emblem) .wing-right {
    animation: open-right var(--t-wing) var(--ease) both;
  }
  :global([data-wing="fold"] .wing-emblem) .wing-left {
    animation: fold-left var(--t-wing) var(--ease) both;
  }
  :global([data-wing="fold"] .wing-emblem) .wing-right {
    animation: fold-right var(--t-wing) var(--ease) both;
  }
  /* The vault switch sweep (screens/Vault.svelte): the same wing opening,
     stretched to the sweep's 620 ms. */
  :global([data-sweep] .sweep-emblem) .wing-left {
    animation: open-left var(--t-sweep) var(--ease) both;
  }
  :global([data-sweep] .sweep-emblem) .wing-right {
    animation: open-right var(--t-sweep) var(--ease) both;
  }
  @keyframes open-left {
    from {
      transform: rotate(34deg);
    }
    to {
      transform: rotate(-16deg);
    }
  }
  @keyframes open-right {
    from {
      transform: rotate(-34deg);
    }
    to {
      transform: rotate(16deg);
    }
  }
  @keyframes fold-left {
    from {
      transform: rotate(-16deg);
    }
    to {
      transform: rotate(34deg);
    }
  }
  @keyframes fold-right {
    from {
      transform: rotate(16deg);
    }
    to {
      transform: rotate(-34deg);
    }
  }

  /* Idle only. Zero specificity (:where), so the Calm, hidden-window and
     reduced-motion rules for `.flap` and `.glow` in tokens.css always win. */
  :where(.flap) {
    animation: flap 3.2s ease-in-out infinite;
  }
  :where(.glow.pulse) {
    animation: pulse 5s ease-in-out infinite;
  }
  :where(.breathe) {
    animation: breathe 4s ease-in-out infinite;
  }
  @keyframes breathe {
    50% {
      transform: scale(1.06);
      opacity: 0.8;
    }
  }
  @keyframes flap {
    50% {
      transform: rotate(var(--flap));
    }
  }
  @keyframes pulse {
    50% {
      opacity: 0.55;
    }
  }
</style>
