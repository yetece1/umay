// The WebExtension namespace: Firefox exposes `browser`, Chromium `chrome`.
// Resolved at module load; in node (tests) both are undefined and `ext` is
// undefined, which is fine as long as nothing calls it there.
export const ext: ExtApi = (globalThis.browser ?? globalThis.chrome) as ExtApi;
