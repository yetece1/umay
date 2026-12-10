import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

// Used by scripts/build.mjs for the page build (popup, pair). The background
// is built separately as one classic script, see that file.
export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  base: "/",
  build: {
    target: "es2022",
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
  },
});
