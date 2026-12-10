import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";

export default {
  preprocess: vitePreprocess(),
  compilerOptions: {
    // Component CSS goes into the emitted stylesheet, never into injected
    // <style> elements: the extension CSP has no 'unsafe-inline'.
    css: "external",
  },
};
