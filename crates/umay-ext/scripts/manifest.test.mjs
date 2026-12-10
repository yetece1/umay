import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { manifest } from "./manifest.mjs";

const PERMS = ["nativeMessaging", "activeTab", "scripting", "storage"];
const CSP = "script-src 'self'; object-src 'none'";
const idsRs = readFileSync(
  fileURLToPath(new URL("../../umay-app/src/native/ids.rs", import.meta.url)),
  "utf8",
);

function common(m) {
  assert.equal(m.manifest_version, 3);
  assert.equal(m.name, "Umay");
  assert.equal(m.version, "1.2.3");
  assert.deepEqual(m.permissions, PERMS);
  assert.equal(m.action.default_popup, "popup.html");
  // Icons generated from assets/emblem.svg by scripts/icons.sh (repo root).
  const icons = { 16: "icons/16.png", 32: "icons/32.png", 48: "icons/48.png", 128: "icons/128.png" };
  assert.deepEqual(m.icons, icons);
  assert.deepEqual(m.action.default_icon, { 16: icons[16], 32: icons[32] });
  assert.equal(m.content_security_policy.extension_pages, CSP);
  for (const k of ["host_permissions", "content_scripts", "externally_connectable", "web_accessible_resources"]) {
    assert.equal(k in m, false, k);
  }
}

test("manifest_icons_are_shipped", () => {
  const m = manifest("chromium", "1.2.3");
  for (const path of [...Object.values(m.icons), ...Object.values(m.action.default_icon)]) {
    const png = readFileSync(fileURLToPath(new URL(`../public/${path}`, import.meta.url)));
    assert.equal(png.subarray(1, 4).toString("latin1"), "PNG", path);
  }
});

test("chromium_manifest_shape", () => {
  const m = manifest("chromium", "1.2.3");
  common(m);
  assert.equal(m.background.service_worker, "background.js");
  assert.equal(m.minimum_chrome_version, "120");
  assert.equal(typeof m.key, "string");
  assert.equal("browser_specific_settings" in m, false);
});

test("chromium_store_manifest_has_no_key", () => {
  const dev = manifest("chromium", "1.2.3");
  const store = manifest("chromium", "1.2.3", { store: true });
  common(store);
  assert.equal("key" in store, false);
  // Apart from `key`, the store upload is the reviewed dev manifest.
  const { key, ...rest } = dev;
  assert.equal(typeof key, "string");
  assert.deepEqual(store, rest);
});

test("firefox_manifest_ignores_store", () => {
  assert.deepEqual(manifest("firefox", "1.2.3", { store: true }), manifest("firefox", "1.2.3"));
});

test("firefox_manifest_shape", () => {
  const m = manifest("firefox", "1.2.3");
  common(m);
  assert.deepEqual(m.background.scripts, ["background.js"]);
  assert.equal(m.browser_specific_settings.gecko.id, "{00a20166-701a-4a32-8558-067bea4cf43a}");
  assert.equal(m.browser_specific_settings.gecko.strict_min_version, "140.0");
  assert.deepEqual(m.browser_specific_settings.gecko.data_collection_permissions, { required: ["none"] });
  assert.equal("key" in m, false);
  assert.equal("service_worker" in m.background, false);
});

test("chromium_key_matches_rust", () => {
  const rust = /CHROMIUM_DEV_PUBLIC_KEY: &str = "([^"]+)"/.exec(idsRs)[1];
  assert.equal(manifest("chromium", "1.2.3").key, rust);
});

test("firefox_id_matches_rust", () => {
  const rust = /FIREFOX_IDS: &\[&str\] = &\["([^"]+)"/.exec(idsRs)[1];
  assert.equal(manifest("firefox", "1.2.3").browser_specific_settings.gecko.id, rust);
});

test("chromium_id_from_key", () => {
  const der = Buffer.from(manifest("chromium", "1.2.3").key, "base64");
  const id = [...createHash("sha256").update(der).digest().subarray(0, 16)]
    .flatMap((b) => [b >> 4, b & 15])
    .map((n) => String.fromCharCode(97 + n))
    .join("");
  assert.equal(id, "aljpbahmalfagloehhkmmemiiheimkmo");
});
