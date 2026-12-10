import { mount } from "svelte";
import App from "./App.svelte";
import "./theme/tokens.css";
import "./print.css";
import { appStatus } from "./lib/api";
import { applyAppearance, applyInitial, watchSystem } from "./lib/appearance";
import { initLang } from "./lib/i18n";

const target = document.getElementById("app");
if (target === null) {
  throw new Error("missing #app");
}

// Theme from the system colour scheme first, synchronously: no flash.
applyInitial();
watchSystem();
void initLang(navigator.language);

// Mount at once, with the system-resolved theme already applied: App shows
// its own loading state meanwhile. The device's saved look is applied as soon
// as the status arrives (it may take a moment while the agent is probed); a
// failure keeps the defaults, and App reports status errors itself.
function applySavedLook(): void {
  appStatus()
    .then(async ({ appearance }) => {
      applyAppearance(appearance);
      await initLang(navigator.language, appearance.language);
    })
    .catch(() => {
      // Defaults stay.
    });
}

const app = mount(App, { target });
applySavedLook();

export default app;
