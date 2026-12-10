// Usage: node npm-notices.mjs <dir>...
//
// Each <dir> holds a package-lock.json and a node_modules/ installed from it
// with `npm ci --omit=dev` (notices.sh does that in a temporary copy). Prints
// a Markdown section on stdout listing every production package once
// (name@version), with its licence and the full licence file text, sorted so
// the output is deterministic. Dev dependencies are not shipped and not listed.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const LICENCE_FILE = /^(licen[cs]e|copying|notice)([-_.].*)?$/i;
const found = new Map();

function mitText(author) {
  return `MIT License

Copyright (c) ${author}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`;
}

for (const dir of process.argv.slice(2)) {
  const lock = JSON.parse(readFileSync(join(dir, "package-lock.json"), "utf8"));
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (key === "" || entry.dev || entry.devOptional) continue;
    const pkgDir = join(dir, key);
    if (!existsSync(pkgDir)) {
      console.error(`npm-notices: ${key} is in the lockfile but not installed`);
      process.exit(1);
    }
    const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
    const id = `${pkg.name}@${pkg.version}`;
    if (found.has(id)) continue;
    const files = readdirSync(pkgDir)
      .filter((f) => LICENCE_FILE.test(f))
      .sort();
    let texts = files.map((f) => ({ file: f, text: readFileSync(join(pkgDir, f), "utf8").replace(/\r\n/g, "\n").trimEnd() }));
    if (texts.length === 0) {
      // A package that ships no licence file (is-reference at the time of
      // writing): its package.json still declares MIT and names the author,
      // so print the standard MIT text with that copyright line, and say so.
      const author = typeof pkg.author === "string" ? pkg.author : pkg.author?.name;
      if (pkg.license !== "MIT" || !author) {
        console.error(`npm-notices: ${id} has no licence file and no MIT licence with an author in package.json`);
        process.exit(1);
      }
      texts = [{ file: "(no licence file in the package; standard MIT text, author from package.json)", text: mitText(author) }];
    }
    const repo = typeof pkg.repository === "string" ? pkg.repository : pkg.repository?.url;
    found.set(id, {
      name: pkg.name,
      version: pkg.version,
      licence: pkg.license ?? entry.license ?? "unknown",
      source: `https://www.npmjs.com/package/${pkg.name}/v/${pkg.version}`,
      repo: repo ? repo.replace(/^git\+/, "").replace(/\.git$/, "") : null,
      texts,
    });
  }
}

const out = [];
out.push("## npm packages (desktop app interface and browser extension)\n");
out.push(
  "The interface of the desktop app and the browser extension are bundled from the\n" +
    "production npm packages below. Development tools are not shipped and not listed.\n",
);
for (const id of [...found.keys()].sort()) {
  const p = found.get(id);
  out.push(`### ${p.name} ${p.version}\n`);
  out.push(`Licence: ${p.licence}. Source: <${p.source}>${p.repo ? ` (<${p.repo}>)` : ""}\n`);
  for (const t of p.texts) {
    out.push(`\`${t.file}\`:\n`);
    out.push("```text\n" + t.text + "\n```\n");
  }
}
process.stdout.write(out.join("\n"));
