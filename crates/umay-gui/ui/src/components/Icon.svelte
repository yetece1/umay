<script lang="ts" module>
  export type IconName =
    | "all"
    | "login"
    | "note"
    | "card"
    | "identity"
    | "totp"
    | "trash"
    | "star"
    | "lock"
    | "unlocked"
    | "refresh"
    | "search"
    | "copy"
    | "eye"
    | "eyeOff"
    | "external"
    | "warning"
    | "wand"
    | "plus"
    | "close"
    | "edit"
    | "up"
    | "down"
    | "shield"
    | "settings"
    // Vault icons (VaultIcon in lib/api.ts; "star" and "shield" are above).
    | "wing"
    | "home"
    | "work"
    | "heart"
    | "key"
    | "leaf";
</script>

<script lang="ts">
  // Inline SVG icons: no icon font and no external file (CSP).
  // Decorative only; the button or row around an icon carries the text.
  // `size` in CSS pixels; 18 everywhere except small badges.
  let {
    name,
    filled = false,
    size = 18,
  }: { name: IconName; filled?: boolean; size?: number } = $props();
</script>

<svg
  class="icon"
  viewBox="0 0 24 24"
  width={size}
  height={size}
  fill={filled ? "currentColor" : "none"}
  stroke="currentColor"
  stroke-width="2"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  focusable="false"
>
  {#if name === "all"}
    <rect x="3" y="3" width="7" height="7" rx="1" />
    <rect x="14" y="3" width="7" height="7" rx="1" />
    <rect x="3" y="14" width="7" height="7" rx="1" />
    <rect x="14" y="14" width="7" height="7" rx="1" />
  {:else if name === "login"}
    <circle cx="8" cy="15" r="4" />
    <path d="M11 12l9-9M17 6l3 3M14 9l2 2" />
  {:else if name === "note"}
    <path d="M6 3h9l4 4v14H6z" />
    <path d="M15 3v4h4M9 12h7M9 16h7" />
  {:else if name === "card"}
    <rect x="2" y="5" width="20" height="14" rx="2" />
    <path d="M2 10h20M6 15h4" />
  {:else if name === "identity"}
    <circle cx="12" cy="8" r="4" />
    <path d="M4 21c0-4 4-6 8-6s8 2 8 6" />
  {:else if name === "totp"}
    <circle cx="12" cy="13" r="8" />
    <path d="M12 9v4l3 2M10 2h4" />
  {:else if name === "trash"}
    <path d="M3 6h18M8 6V4h8v2M6 6l1 15h10l1-15" />
  {:else if name === "star"}
    <path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z" />
  {:else if name === "lock"}
    <rect x="4" y="11" width="16" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 0 1 8 0v4" />
  {:else if name === "unlocked"}
    <rect x="4" y="11" width="16" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 0 1 7.5-2" />
  {:else if name === "refresh"}
    <path d="M20 11a8 8 0 0 0-14.3-4.6L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.6L20 16M20 20v-4h-4" />
  {:else if name === "search"}
    <circle cx="11" cy="11" r="7" />
    <path d="M21 21l-5-5" />
  {:else if name === "copy"}
    <rect x="9" y="9" width="12" height="12" rx="2" />
    <path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" />
  {:else if name === "eye"}
    <path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z" />
    <circle cx="12" cy="12" r="3" />
  {:else if name === "eyeOff"}
    <path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6 0 10 7 10 7a17 17 0 0 1-3 3.6M6.6 6.6C3.8 8.4 2 12 2 12s4 7 10 7a10 10 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2" />
  {:else if name === "external"}
    <path d="M14 3h7v7M21 3l-9 9M19 14v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h6" />
  {:else if name === "warning"}
    <path d="M12 3l10 18H2z" />
    <path d="M12 10v4M12 18h.01" />
  {:else if name === "wand"}
    <path d="M3 21l12-12M15 4V2M15 16v-2M8 9h2M20 9h2M17.8 11.8L19 13M17.8 6.2L19 5M12.2 6.2L11 5" />
  {:else if name === "plus"}
    <path d="M12 5v14M5 12h14" />
  {:else if name === "close"}
    <path d="M6 6l12 12M18 6L6 18" />
  {:else if name === "edit"}
    <path d="M4 20h4L19 9l-4-4L4 16z" />
    <path d="M13 7l4 4" />
  {:else if name === "up"}
    <path d="M12 19V5M6 11l6-6 6 6" />
  {:else if name === "down"}
    <path d="M12 5v14M6 13l6 6 6-6" />
  {:else if name === "shield"}
    <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />
    <path d="M9 12l2 2 4-4" />
  {:else if name === "settings"}
    <circle cx="12" cy="12" r="3" />
    <path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1" />
  {:else if name === "wing"}
    <path d="M12 20C9 16 5 15.5 3 11c3 1 5.5.5 7.5 2.5C9.5 10.5 10 7 12 5c2 2 2.5 5.5 1.5 8.5 2-2 4.5-1.5 7.5-2.5-2 4.5-6 5-9 9z" />
  {:else if name === "home"}
    <path d="M3 11l9-7 9 7M5 9.5V20h5v-6h4v6h5V9.5" />
  {:else if name === "work"}
    <rect x="3" y="7" width="18" height="13" rx="2" />
    <path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M3 13h18" />
  {:else if name === "heart"}
    <path d="M12 20s-8-4.7-8-10.2A4.3 4.3 0 0 1 12 7a4.3 4.3 0 0 1 8 2.8C20 15.3 12 20 12 20z" />
  {:else if name === "key"}
    <circle cx="7" cy="12" r="4" />
    <path d="M11 12h10M17 12v3M20 12v2" />
  {:else if name === "leaf"}
    <path d="M5 19C5 10 10 5 20 4c-1 10-6 15-15 15z" />
    <path d="M5 19l8-8" />
  {/if}
</svg>

<style>
  .icon {
    flex: none;
    vertical-align: middle;
  }
</style>
