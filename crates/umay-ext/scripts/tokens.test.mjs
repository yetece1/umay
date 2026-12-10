// The popup's colours are copied from the desktop app: the text and status
// tokens must not drift (the desktop contrast tests cover the desktop values).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "");
const desktop = strip(
  readFileSync(new URL("../../umay-gui/ui/src/theme/tokens.css", import.meta.url), "utf8"),
);
const ext = strip(readFileSync(new URL("../src/ui.css", import.meta.url), "utf8"));

/** Every value of `--name`, in file order; light comes first, dark last. */
function values(css, name) {
  return [...css.matchAll(new RegExp(`${name}\\s*:\\s*([^;]+);`, "g"))].map((m) => m[1].trim());
}

for (const name of ["--ink", "--muted", "--danger", "--on-danger", "--warn", "--ok"]) {
  test(`ext_token_${name.slice(2)}_matches_desktop`, () => {
    const d = values(desktop, name);
    const e = values(ext, name);
    assert.equal(e.length, 2, `${name}: expected a light and a dark value in ui.css`);
    assert.equal(d.length, 2, `${name}: expected a light and a dark value in tokens.css`);
    assert.deepEqual(e, d);
  });
}
