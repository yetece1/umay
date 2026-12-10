// Every .svelte file must style itself through the Kanat tokens only: no
// colour literals and none of the removed tokens or system colours.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// fileURLToPath, not URL.pathname: on Windows the latter is "/D:/...".
const root = fileURLToPath(new URL("../src", import.meta.url));

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : p.endsWith(".svelte") ? [p] : [];
  });
}

const banned = [
  /#[0-9a-fA-F]{3,8}\b/,
  /\brgba?\(/,
  /\bhsla?\(/,
  /var\(--accent\)/,
  /--accent;/,
  /CanvasText/,
  /\bCanvas\b\s*;/,
];

test("no colour literals or removed tokens in .svelte files", () => {
  const bad = [];
  for (const f of walk(root)) {
    const src = readFileSync(f, "utf8");
    src.split("\n").forEach((line, i) => {
      for (const re of banned) {
        if (re.test(line)) bad.push(`${f.slice(root.length + 1)}:${i + 1}: ${line.trim()}`);
      }
    });
  }
  assert.deepEqual(bad, []);
});

test("the temporary --accent alias is gone from tokens.css", () => {
  const css = readFileSync(join(root, "theme/tokens.css"), "utf8");
  assert.doesNotMatch(css, /--accent:/);
});

// Radii come from --radius-* tokens. Round shapes and a few deliberate
// small values are allowed.
const radiusAllow = new Set([
  "999px",
  "50%",
  "components/Avatar.svelte:10px",
  "components/StrengthMeter.svelte:3px",
]);

test("no bare pixel border-radius in .svelte files", () => {
  const bad = [];
  for (const f of walk(root)) {
    // Forward slashes on every platform, so the allow list matches on Windows.
    const rel = f.slice(root.length + 1).replaceAll("\\", "/");
    readFileSync(f, "utf8").split("\n").forEach((line, i) => {
      const m = /border-radius:\s*(\d+px)\b/.exec(line);
      if (m && !radiusAllow.has(m[1]) && !radiusAllow.has(`${rel}:${m[1]}`)) {
        bad.push(`${rel}:${i + 1}: ${line.trim()}`);
      }
    });
  }
  assert.deepEqual(bad, []);
});
