import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { readFileSync } from "node:fs";

// The app version comes from the workspace manifest at build time: reading
// it at run time (`getVersion()`) would need a core permission, and the main
// window holds none (THREAT_MODEL D1).
const manifest = readFileSync(new URL("../../../Cargo.toml", import.meta.url), "utf8");
const version = /^version\s*=\s*"([^"]+)"/m.exec(manifest)?.[1] ?? "0.0.0";

// Tauri serves the built files from `ui/dist`; the dev server is only for
// `cargo tauri dev` and listens on localhost alone.
export default defineConfig({
  plugins: [svelte()],
  define: { __UMAY_VERSION__: JSON.stringify(version) },
  clearScreen: false,
  server: {
    host: "localhost",
    port: 5173,
    strictPort: true,
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    // Disables data-URI inlining of assets: every asset stays a separate file.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
  },
});
