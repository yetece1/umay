// Post-build check (CSP): the built HTML must hold no inline
// script, no inline event handler, no <style> element and no style attribute. Dependency-free.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL("../dist", import.meta.url));

function htmlFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      out.push(...htmlFiles(path));
    } else if (name.endsWith(".html")) {
      out.push(path);
    }
  }
  return out;
}

const files = htmlFiles(dist);
if (files.length === 0) {
  console.error("check-dist: no HTML files in dist (run the build first)");
  process.exit(1);
}

let failed = false;
for (const file of files) {
  const html = readFileSync(file, "utf8");
  const problems = [];
  for (const m of html.matchAll(/<script\b([^>]*)>/gi)) {
    if (!/(^|\s)src\s*=/i.test(m[1])) problems.push("inline <script> without src");
  }
  if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(html)) problems.push("inline event-handler attribute");
  if (/<style\b/i.test(html)) problems.push("<style> element");
  if (/<[a-z][^>]*\sstyle\s*=/i.test(html)) problems.push("style attribute");
  for (const p of problems) {
    console.error(`check-dist: ${file}: ${p}`);
    failed = true;
  }
}
if (failed) process.exit(1);
console.log(`check-dist: ${files.length} HTML file(s) clean`);
