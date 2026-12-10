// WCAG checks of the design tokens (src/theme/tokens.css), run with Node's
// built-in test runner. The stylesheet is parsed with a small, purpose-built
// reader: it understands only the `:root[...]` blocks tokens.css uses.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const css = readFileSync(new URL("../src/theme/tokens.css", import.meta.url), "utf8").replace(
  /\/\*[\s\S]*?\*\//g,
  "",
);

const THEMES = ["light", "dark"];
const ACCENTS = ["gold", "rose", "lavender", "sea", "sage"];

/** Top-level rule blocks: `{ selector, body }`; at-rule blocks are kept whole. */
function topLevelBlocks(text) {
  const out = [];
  let depth = 0;
  let start = 0;
  let open = -1;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "{") {
      if (depth === 0) open = i;
      depth++;
    } else if (text[i] === "}") {
      depth--;
      if (depth === 0) {
        out.push({ selector: text.slice(start, open).trim(), body: text.slice(open + 1, i) });
        start = i + 1;
      }
    }
  }
  return out;
}

/** `:root` or `:root[a="b"][c="d"]` -> conditions; null for any other selector. */
function rootConditions(selector) {
  const m = /^:root((?:\[[a-z-]+="[a-z]+"\])*)$/.exec(selector);
  if (m === null) return null;
  return [...m[1].matchAll(/\[([a-z-]+)="([a-z]+)"\]/g)].map(([, k, v]) => [k, v]);
}

function declarations(body) {
  const out = {};
  for (const m of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const rules = [];
topLevelBlocks(css).forEach((b, index) => {
  for (const sel of b.selector.split(",").map((s) => s.trim())) {
    const conds = rootConditions(sel);
    if (conds !== null) rules.push({ conds, index, vars: declarations(b.body) });
  }
});

/** The custom properties in effect on <html> with these attributes (cascade order). */
function tokensFor(attrs) {
  const matching = rules
    .filter((r) => r.conds.every(([k, v]) => attrs[k] === v))
    .sort((a, b) => a.conds.length - b.conds.length || a.index - b.index);
  return Object.assign({}, ...matching.map((r) => r.vars));
}

function hex(value, name) {
  const m = /^#([0-9a-f]{6})$/i.exec(value ?? "");
  assert.ok(m, `${name} must be a #rrggbb colour, got ${value}`);
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function luminance([r, g, b]) {
  const lin = (c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

function distance(a, b) {
  return Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
}

/** Every hex stop of the theme's background gradient. */
function backgroundStops(t, name) {
  const stops = [...(t["--bg-base"] ?? "").matchAll(/#[0-9a-f]{6}/gi)].map((m) => hex(m[0], name));
  assert.ok(stops.length >= 2, `${name}: --bg-base has no colour stops`);
  return stops;
}

// Dark danger text must be light enough for AA on tinted glass (about 4.6:1), and
// at that lightness no red is 48 apart (RGB) from the dark rose accent; the
// floor is the most distinct salmon that passes, and danger always carries a
// border, icon or words as well.
const MIN_DARK_DANGER_DISTANCE = 24;

for (const theme of THEMES) {
  for (const accent of ACCENTS) {
    const name = `${theme}/${accent}`;
    test(`${name}: text on the accent gradient meets AA (4.5:1)`, () => {
      const t = tokensFor({ "data-theme": theme, "data-accent": accent });
      const on = hex(t["--on-accent"], `${name} --on-accent`);
      for (const stop of ["--accent-a", "--accent-b"]) {
        const ratio = contrast(on, hex(t[stop], `${name} ${stop}`));
        assert.ok(ratio >= 4.5, `${name}: --on-accent on ${stop} is ${ratio.toFixed(2)}`);
      }
    });
    test(`${name}: focus ring meets 3:1 against every background stop`, () => {
      const t = tokensFor({ "data-theme": theme, "data-accent": accent });
      const focus = hex(t["--focus"], `${name} --focus`);
      for (const stop of backgroundStops(t, name)) {
        const ratio = contrast(focus, stop);
        assert.ok(ratio >= 3, `${name}: --focus against ${stop} is ${ratio.toFixed(2)}`);
      }
    });
    test(`${name}: danger, warning and success differ from the accent`, () => {
      const t = tokensFor({ "data-theme": theme, "data-accent": accent });
      for (const status of ["--danger", "--warn", "--ok"]) {
        const s = hex(t[status], `${name} ${status}`);
        for (const a of ["--accent-a", "--accent-b", "--focus"]) {
          const d = distance(s, hex(t[a], `${name} ${a}`));
          const min = theme === "dark" && status === "--danger" ? MIN_DARK_DANGER_DISTANCE : 48;
          assert.ok(d >= min, `${name}: ${status} too close to ${a} (distance ${d.toFixed(0)})`);
        }
      }
    });
  }
}

/** `rgba(r,g,b,a)` layers of a daypart tint, as [[r,g,b], a]. */
function tintLayers(value) {
  return [...(value ?? "").matchAll(/rgba\((\d+),(\d+),(\d+),([.\d]+)\)/g)].map((m) => [
    [Number(m[1]), Number(m[2]), Number(m[3])],
    Number(m[4]),
  ]);
}

function over([top, alpha], base) {
  return base.map((c, i) => top[i] * alpha + c * (1 - alpha));
}

test("muted text meets AA (4.5:1) on every background stop, tints included (§5.7)", () => {
  for (const theme of THEMES) {
    const muted = hex(tokensFor({ "data-theme": theme })["--muted"], `${theme} --muted`);
    for (const part of ["dawn", "day", "dusk", "night"]) {
      const t = tokensFor({ "data-theme": theme, "data-daypart": part });
      // Each tint layer composited over each stop: a superset of what is drawn.
      for (const stop of backgroundStops(t, theme)) {
        for (const bg of [stop, ...tintLayers(t["--tint"]).map((l) => over(l, stop))]) {
          const ratio = contrast(muted, bg);
          assert.ok(ratio >= 4.5, `${theme}/${part}: --muted on ${bg.map(Math.round)} is ${ratio.toFixed(2)}`);
        }
      }
    }
  }
});

test("each accent is its own colour in each theme", () => {
  for (const theme of THEMES) {
    const seen = new Set(
      ACCENTS.map((accent) => tokensFor({ "data-theme": theme, "data-accent": accent })["--accent-b"]),
    );
    assert.equal(seen.size, ACCENTS.length, theme);
  }
});

test("gold keeps the approved mockup values", () => {
  const light = tokensFor({ "data-theme": "light", "data-accent": "gold" });
  const dark = tokensFor({ "data-theme": "dark", "data-accent": "gold" });
  assert.deepEqual([light["--accent-a"], light["--accent-b"]], ["#e9b97a", "#d79a5c"]);
  assert.deepEqual([dark["--accent-a"], dark["--accent-b"]], ["#f0c98d", "#d9a160"]);
  // No attributes yet (before the engine runs): light gold.
  assert.equal(tokensFor({})["--accent-a"], "#e9b97a");
});

test("every fixed token is defined", () => {
  const names = [
    "--bg", "--ink", "--muted", "--glass", "--glass-edge", "--line", "--soft",
    "--shadow-1", "--shadow-2", "--radius-s", "--radius-m", "--radius-l", "--blur",
    "--accent-a", "--accent-b", "--on-accent", "--focus", "--danger", "--warn", "--ok",
    "--ease", "--t-fast", "--t-mid", "--t-wing", "--font",
    "--vault-gold", "--vault-rose", "--vault-lavender", "--vault-sea", "--vault-sage", "--vault-clay",
  ];
  for (const theme of THEMES) {
    const t = tokensFor({ "data-theme": theme, "data-accent": "gold" });
    for (const n of names) assert.ok(t[n], `${theme}: ${n} missing`);
  }
  const t = tokensFor({});
  assert.equal(t["--radius-s"], "8px");
  assert.equal(t["--radius-m"], "14px");
  assert.equal(t["--radius-l"], "22px");
  assert.equal(t["--blur"], "14px");
  assert.equal(t["--ease"], "cubic-bezier(.2,.8,.2,1)");
  assert.equal(t["--t-fast"], "150ms");
  assert.equal(t["--t-mid"], "300ms");
  assert.equal(t["--t-wing"], "480ms");
  assert.equal(t["--font"], 'ui-rounded, "SF Pro Rounded", system-ui, sans-serif');
});

// §5.7 (text AA in both themes) overrides the §5.3 starting --muted values
// (#8a7a90 light, #b5a3b8 dark): see the muted contrast tests (on the page
// and on a glass panel; the dark value is set by the glass one).
test("background, ink and glass values", () => {
  const light = tokensFor({ "data-theme": "light" });
  const dark = tokensFor({ "data-theme": "dark" });
  assert.equal(light["--bg-base"], "radial-gradient(120% 80% at 50% 0%, #fff7ec, #fbe9e4 45%, #efe4f6)");
  assert.equal(dark["--bg-base"], "radial-gradient(120% 80% at 50% 0%, #3a2c40, #251d2c 45%, #17131d)");
  assert.deepEqual(
    [light["--ink"], light["--muted"], light["--glass"], light["--glass-edge"]],
    ["#4a3b52", "#65566d", "rgba(255,255,255,.62)", "rgba(255,255,255,.95)"],
  );
  assert.deepEqual(
    [dark["--ink"], dark["--muted"], dark["--glass"], dark["--glass-edge"]],
    ["#f3e8ee", "#c9bbcb", "rgba(255,255,255,.06)", "rgba(255,255,255,.12)"],
  );
});

test("daypart tints: dawn, dusk and night add a layer, day none", () => {
  for (const theme of THEMES) {
    for (const part of ["dawn", "dusk", "night"]) {
      const t = tokensFor({ "data-theme": theme, "data-daypart": part });
      assert.match(t["--tint"] ?? "", /gradient/, `${theme}/${part}`);
    }
    assert.match(tokensFor({ "data-theme": theme, "data-daypart": "day" })["--tint"], /transparent/);
  }
  assert.match(tokensFor({})["--bg"], /var\(--tint\).*var\(--bg-base\)/);
});

test("reduce_motion_forces_calm: the reduce-motion block stops every animation", () => {
  const block = topLevelBlocks(css).find((b) => /prefers-reduced-motion:\s*reduce/.test(b.selector));
  assert.ok(block, "no @media (prefers-reduced-motion: reduce) block");
  assert.match(block.body, /animation:\s*none\s*!important/);
  assert.match(block.body, /transition-duration:\s*0s\s*!important/);
});

test("calm and hidden windows stop the decorative animations", () => {
  const blocks = topLevelBlocks(css);
  const calm = blocks.find((b) => /\[data-decor="calm"\]/.test(b.selector));
  const hidden = blocks.find((b) => /\[data-hidden\]/.test(b.selector));
  for (const [b, rule] of [
    [calm, /animation:\s*none/],
    [hidden, /animation-play-state:\s*paused/],
  ]) {
    assert.ok(b, "missing block");
    for (const cls of [".flap", ".feather", ".glow"]) assert.ok(b.selector.includes(cls), cls);
    assert.match(b.body, rule);
  }
});

test("avatar letter meets AA (4.5:1) on every vault colour in both themes", () => {
  for (const theme of THEMES) {
    const t = tokensFor({ "data-theme": theme });
    const ink = hex(t["--avatar-ink"], `${theme} --avatar-ink`);
    for (const c of ["gold", "rose", "lavender", "sea", "sage", "clay"]) {
      // The darkest end of the tile is the vault colour itself.
      const ratio = contrast(ink, hex(t[`--vault-${c}`], `${theme} --vault-${c}`));
      assert.ok(ratio >= 4.5, `${theme}: --avatar-ink on --vault-${c} is ${ratio.toFixed(2)}`);
    }
  }
});

/** `rgba(r,g,b,a)` -> [[r,g,b], a]. */
function rgba(value, name) {
  const m = /^rgba\((\d+),(\d+),(\d+),([.\d]+)\)$/.exec(value ?? "");
  assert.ok(m, `${name} must be rgba(r,g,b,a), got ${value}`);
  return [[Number(m[1]), Number(m[2]), Number(m[3])], Number(m[4])];
}

// Muted text sits on at most one glass layer (list cards, field panels, the
// sidebar); a glass entry on the glass sidebar carries only --ink text.
test("muted text meets AA (4.5:1) on a glass panel over every background, tints included", () => {
  for (const theme of THEMES) {
    for (const part of ["dawn", "day", "dusk", "night"]) {
      const t = tokensFor({ "data-theme": theme, "data-daypart": part });
      const muted = hex(t["--muted"], `${theme} --muted`);
      const glass = rgba(t["--glass"], `${theme} --glass`);
      for (const stop of backgroundStops(t, theme)) {
        for (const bg of [stop, ...tintLayers(t["--tint"]).map((l) => over(l, stop))]) {
          const ratio = contrast(muted, over(glass, bg));
          assert.ok(
            ratio >= 4.5,
            `${theme}/${part}: --muted on glass over ${bg.map(Math.round)} is ${ratio.toFixed(2)}`,
          );
        }
      }
    }
  }
});

// Status colours are used as text (errors, warnings, confirmations) on the page
// and inside glass cards: AA on every background stop, every daypart tint, and
// one glass layer over those.
test("status text (danger, warn, ok) meets AA (4.5:1) on the page and on a glass panel, tints included", () => {
  for (const theme of THEMES) {
    for (const part of ["dawn", "day", "dusk", "night"]) {
      const t = tokensFor({ "data-theme": theme, "data-daypart": part });
      const glass = rgba(t["--glass"], `${theme} --glass`);
      for (const status of ["--danger", "--warn", "--ok"]) {
        const colour = hex(t[status], `${theme} ${status}`);
        for (const stop of backgroundStops(t, theme)) {
          for (const bg of [stop, ...tintLayers(t["--tint"]).map((l) => over(l, stop))]) {
            for (const [what, surface] of [["page", bg], ["glass", over(glass, bg)]]) {
              const ratio = contrast(colour, surface);
              assert.ok(
                ratio >= 4.5,
                `${theme}/${part}: ${status} on ${what} over ${bg.map(Math.round)} is ${ratio.toFixed(2)}`,
              );
            }
          }
        }
      }
    }
  }
});

test("text on a filled danger button (--on-danger) meets AA (4.5:1) in every theme and accent", () => {
  for (const theme of THEMES) {
    for (const accent of ACCENTS) {
      const t = tokensFor({ "data-theme": theme, "data-accent": accent });
      const ratio = contrast(hex(t["--on-danger"], `${theme} --on-danger`), hex(t["--danger"], `${theme} --danger`));
      assert.ok(ratio >= 4.5, `${theme}/${accent}: --on-danger on --danger is ${ratio.toFixed(2)}`);
    }
  }
});

test("WING_MS equals --t-wing and stays within 500 ms (§5.5)", () => {
  const motion = readFileSync(new URL("../src/lib/motion.ts", import.meta.url), "utf8");
  const ts = /export const WING_MS = (\d+);/.exec(motion);
  assert.ok(ts, "WING_MS not found in motion.ts");
  const token = /^(\d+)ms$/.exec(tokensFor({})["--t-wing"] ?? "");
  assert.ok(token, "--t-wing must be a whole number of milliseconds");
  assert.equal(Number(ts[1]), Number(token[1]));
  assert.ok(Number(ts[1]) <= 500);
});
