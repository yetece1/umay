// Post-build check: no remote content, no inline script, manifest permissions
// exactly as reviewed. Dependency-free.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL("../dist", import.meta.url));
// `--store`: the Chromium build must have no `key` (Web Store upload); a
// normal build must keep the dev key so the dev extension id stays fixed.
const store = process.argv.slice(2).includes("--store");
const PERMS = ["nativeMessaging", "activeTab", "scripting", "storage"];
const FORBIDDEN_KEYS = ["host_permissions", "content_scripts", "externally_connectable", "web_accessible_resources"];
// Framework error-doc links inside string literals: never fetched.
const SVELTE_DOCS = /^https:\/\/svelte\.dev\//;
// XML namespace identifiers (svelte's DOM runtime): names, never fetched.
const XML_NAMESPACES = new Set([
  "http://www.w3.org/1999/xhtml",
  "http://www.w3.org/2000/svg",
  "http://www.w3.org/1998/Math/MathML",
  "http://www.w3.org/1999/xlink",
]);

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else out.push(path);
  }
  return out;
}

const problems = [];
const targets = ["chromium", "firefox"];
let count = 0;
for (const target of targets) {
  const dir = join(dist, target);
  let files;
  try {
    files = walk(dir);
  } catch {
    console.error(`check-dist: ${dir} missing (run the build first)`);
    process.exit(1);
  }
  if (!files.some((f) => f === join(dir, "THIRD-PARTY-NOTICES.md"))) problems.push(`${target}/THIRD-PARTY-NOTICES.md missing`);
  for (const file of files) {
    count += 1;
    const rel = `${target}/${file.slice(dir.length + 1)}`;
    if (/\.(png|jpe?g|gif|ico|woff2?|ttf)$/i.test(file)) continue;
    const text = readFileSync(file, "utf8");
    if (file.endsWith(".html")) {
      if (/https?:\/\//i.test(text)) problems.push(`${rel}: remote URL`);
      for (const m of text.matchAll(/<script\b([^>]*)>/gi)) {
        if (!/(^|\s)src\s*=/i.test(m[1])) problems.push(`${rel}: inline <script> without src`);
      }
      if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(text)) problems.push(`${rel}: inline event-handler attribute`);
      if (/<style\b/i.test(text)) problems.push(`${rel}: <style> element`);
    } else if (file.endsWith(".js") || file.endsWith(".mjs")) {
      // The injected fill function must survive as a plain function declaration (inside the IIFE).
      if (file.endsWith("/background.js") && !/^\s*function fillPage\(/m.test(text)) {
        problems.push(`${rel}: no "function fillPage" declaration`);
      }
      for (const m of text.matchAll(/https?:\/\/[^\s"'`)]*/gi)) {
        // Only quoted string literals under the allowlisted prefix pass.
        if (!SVELTE_DOCS.test(m[0]) && !XML_NAMESPACES.has(m[0])) problems.push(`${rel}: URL ${m[0]}`);
      }
    } else if (file.endsWith(".css")) {
      if (/https?:\/\//i.test(text)) problems.push(`${rel}: remote URL`);
    } else if (file.endsWith("manifest.json")) {
      const m = JSON.parse(text);
      if (JSON.stringify(m.permissions) !== JSON.stringify(PERMS)) {
        problems.push(`${rel}: permissions are ${JSON.stringify(m.permissions)}`);
      }
      for (const k of FORBIDDEN_KEYS) if (k in m) problems.push(`${rel}: forbidden key ${k}`);
      if (target === "chromium" && "key" in m === store) {
        problems.push(`${rel}: ${store ? "store build has a key" : "dev build has no key"}`);
      }
      if (/https?:\/\//i.test(text)) problems.push(`${rel}: URL in manifest`);
      const icons = [...Object.values(m.icons ?? {}), ...Object.values(m.action?.default_icon ?? {})];
      if (icons.length === 0) problems.push(`${rel}: no icons`);
      for (const icon of icons) {
        let png;
        try {
          png = readFileSync(join(dir, icon));
        } catch {
          problems.push(`${rel}: icon ${icon} missing`);
          continue;
        }
        if (png.subarray(1, 4).toString("latin1") !== "PNG") problems.push(`${rel}: icon ${icon} is not a PNG`);
      }
    }
  }
}
if (problems.length > 0) {
  for (const p of problems) console.error(`check-dist: ${p}`);
  process.exit(1);
}
console.log(`check-dist: ${count} file(s) in ${targets.join(" and ")} clean`);
