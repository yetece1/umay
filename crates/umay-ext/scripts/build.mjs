// Two-pass build into dist/chromium and dist/firefox (same files, different
// manifest.json): pages (popup, pair) as a normal Vite multi-page build, the
// background as ONE classic (IIFE) script so it runs both as a Chromium
// service worker and as a Firefox `background.scripts` entry.
import { cpSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { manifest } from "./manifest.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const dist = join(root, "dist");
const out = join(dist, "chromium");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
// `--store`: dist/chromium is the Chrome Web Store upload (no dev `key`, see
// manifest.mjs). Firefox is the same either way.
const store = process.argv.slice(2).includes("--store");

rmSync(dist, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

// Pass 1: pages, plus public/ (the icons) copied as is. Vite keeps the
// source-relative path of an HTML entry (dist/src/popup/popup.html); the
// manifest wants them at the root. Asset URLs are root-absolute
// ("/assets/..."), so moving the files is safe.
await build({
  root,
  logLevel: "warn",
  build: {
    outDir: out,
    emptyOutDir: true,
    rollupOptions: {
      input: {
        popup: join(root, "src/popup/popup.html"),
        pair: join(root, "src/pair/pair.html"),
      },
    },
  },
});
for (const page of ["popup", "pair"]) {
  renameSync(join(out, `src/${page}/${page}.html`), join(out, `${page}.html`));
}
rmSync(join(out, "src"), { recursive: true, force: true });

// Pass 2: background, one IIFE file. Not minified (the injected fill function
// must stay a recognisable top-level function; also eases review).
await build({
  root,
  configFile: false,
  logLevel: "warn",
  publicDir: false,
  build: {
    outDir: out,
    emptyOutDir: false,
    target: "es2022",
    minify: false,
    sourcemap: false,
    lib: {
      entry: join(root, "src/background/main.ts"),
      formats: ["iife"],
      name: "umayBackground",
      fileName: () => "background.js",
    },
  },
});

// Third-party notices: the extension bundles only npm packages (the svelte
// runtime), so ship the npm part of the repository's THIRD-PARTY-NOTICES.md
// with a pointer to the whole file. Included in both builds, so it is in
// the Web Store zip and the Firefox .xpi.
const notices = readFileSync(join(root, "../../THIRD-PARTY-NOTICES.md"), "utf8");
const npmStart = notices.indexOf("\n## npm packages");
if (npmStart < 0) throw new Error("THIRD-PARTY-NOTICES.md has no npm section");
writeFileSync(
  join(out, "THIRD-PARTY-NOTICES.md"),
  "# Third-party notices\n\n" +
    "Umay is licensed MIT OR Apache-2.0. This extension bundles the npm packages\n" +
    "below; the complete notices of the Umay project, including the Rust crates of\n" +
    "the other programs, are in THIRD-PARTY-NOTICES.md in the source repository,\n" +
    "https://github.com/yetece1/umay.\n" +
    notices.slice(npmStart),
);

cpSync(out, join(dist, "firefox"), { recursive: true });
for (const target of ["chromium", "firefox"]) {
  writeFileSync(
    join(dist, target, "manifest.json"),
    `${JSON.stringify(manifest(target, version, { store }), null, 2)}\n`,
  );
}
console.log(`build: dist/chromium and dist/firefox written (version ${version}${store ? ", store" : ""})`);
