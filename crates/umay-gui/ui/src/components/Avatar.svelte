<script lang="ts" module>
  export type AvatarSize = "m" | "l";

  const TINTS = ["gold", "rose", "lavender", "sea", "sage", "clay"] as const;
  type Tint = (typeof TINTS)[number] | "accent";

  /** A stable tint for a title (FNV-1a over its UTF-16 units); no title: the accent. */
  function tintOf(title: string): Tint {
    if (title === "") {
      return "accent";
    }
    let h = 0x811c9dc5;
    for (let i = 0; i < title.length; i++) {
      h ^= title.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return TINTS[(h >>> 0) % TINTS.length];
  }
</script>

<script lang="ts">
  // An item's avatar: the first letter of its title on a softly bevelled tile
  // in one of the vault colours, picked by the title (so it never changes
  // between sessions). Decorative only: the title is always shown next to it.
  import { lang } from "../lib/i18n";

  let { title, size = "m" }: { title: string; size?: AvatarSize } = $props();

  const shown = $derived(title.trim());
  const letter = $derived(Array.from(shown)[0]?.toLocaleUpperCase($lang) ?? "");
  const tint = $derived(tintOf(shown));
</script>

<span class="avatar" data-size={size} data-tint={tint} aria-hidden="true">{letter}</span>

<style>
  .avatar {
    --tile: var(--accent-b);
    flex: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 2rem;
    height: 2rem;
    border-radius: 10px;
    background: linear-gradient(
      135deg,
      color-mix(in srgb, var(--tile) 60%, var(--avatar-hi)),
      var(--tile)
    );
    color: var(--avatar-ink);
    font-weight: 700;
    font-size: 0.95rem;
    line-height: 1;
    /* The light 3D bevel: a lit top edge, a shaded bottom, a soft drop. */
    box-shadow:
      inset 0 1px 0 color-mix(in srgb, var(--avatar-hi) 55%, transparent),
      inset 0 -3px 6px color-mix(in srgb, var(--avatar-ink) 16%, transparent),
      var(--shadow-1);
    user-select: none;
  }
  .avatar[data-size="l"] {
    width: 2.75rem;
    height: 2.75rem;
    border-radius: var(--radius-m);
    font-size: 1.3rem;
  }
  .avatar[data-tint="accent"] {
    --tile: var(--accent-b);
    color: var(--on-accent);
  }
  .avatar[data-tint="gold"] {
    --tile: var(--vault-gold);
  }
  .avatar[data-tint="rose"] {
    --tile: var(--vault-rose);
  }
  .avatar[data-tint="lavender"] {
    --tile: var(--vault-lavender);
  }
  .avatar[data-tint="sea"] {
    --tile: var(--vault-sea);
  }
  .avatar[data-tint="sage"] {
    --tile: var(--vault-sage);
  }
  .avatar[data-tint="clay"] {
    --tile: var(--vault-clay);
  }
</style>
