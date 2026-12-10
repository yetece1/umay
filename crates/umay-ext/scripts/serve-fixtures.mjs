// Static fixture site for the manual extension tests (docs/EXTENSION_MANUAL_TESTS.md).
// Node `http` only, no dependencies, loopback only. Any `*.localhost` Host
// header gets the same pages, so lookalike names work without hosts edits.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const SITE = fileURLToPath(new URL("../fixtures/site/", import.meta.url));
const PAGES = new Set(["/login.html", "/iframe.html", "/navigate.html", "/navigate-away.html", "/other.html"]);
export const MAIN_PORT = 8765;
export const OTHER_PORT = 8766;

/** @returns {import("node:http").Server} */
export function createFixtureServer() {
  return createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://fixture.invalid").pathname;
    const route = path === "/" ? "/login.html" : path;
    if ((req.method !== "GET" && req.method !== "HEAD") || !PAGES.has(route)) {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      res.end("not found\n");
      return;
    }
    const body = readFileSync(SITE + route.slice(1));
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(req.method === "HEAD" ? undefined : body);
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const port of [MAIN_PORT, OTHER_PORT]) {
    createFixtureServer().listen(port, "127.0.0.1", () => {
      console.log(`fixture site: http://127.0.0.1:${port}/login.html`);
    });
  }
  console.log(`iframe page:  http://127.0.0.1:${MAIN_PORT}/iframe.html`);
  console.log(`navigation:   http://127.0.0.1:${MAIN_PORT}/navigate.html`);
  console.log(`cross-site:   http://bank.localhost:${MAIN_PORT}/navigate-away.html`);
  console.log(`lookalike:    http://bank.localhost:${MAIN_PORT}/login.html`);
}
