// Unit tests of the start routing and the kit date (src/lib/state.ts), run
// with Node's built-in test runner (`node --test`; Node strips the TS types).
import assert from "node:assert/strict";
import { test } from "node:test";

import { DISCLAIMER_VERSION, needsDisclaimer } from "../src/lib/disclaimer.ts";
import { kitDate, route } from "../src/lib/state.ts";

const VAULT = { id: "a".repeat(32), name: "Personal", isDefault: true };

function status(over = {}) {
  return {
    hasProfile: true,
    kitPending: false,
    vaults: [VAULT],
    agent: { state: "NotRunning" },
    current: null,
    appearance: {
      theme: "system",
      accent: "gold",
      decoration: "lively",
      language: "system",
      disclaimerAck: DISCLAIMER_VERSION,
    },
    ...over,
  };
}

test("routes by profile, vaults and the kit first", () => {
  assert.equal(route(status({ hasProfile: false, vaults: [] })), "welcome");
  assert.equal(route(status({ vaults: [] })), "noVault");
  assert.equal(route(status({ vaults: [], kitPending: true })), "noVault");
  assert.equal(route(status({ kitPending: true })), "kitGate");
  assert.equal(route(status({ kitPending: true, agent: { state: "OtherBuild" } })), "kitGate");
  assert.equal(route(status()), "unlock");
});

test("a deferred kit routes as the normal table says", () => {
  assert.equal(route(status({ kitPending: true }), true), "unlock");
  assert.equal(route(status({ kitPending: true, agent: { state: "OtherBuild" } }), true), "mismatch");
  assert.equal(route(status({ kitPending: true, agent: { state: "Unreachable" } }), true), "unreachable");
  assert.equal(
    route(status({ kitPending: true, current: VAULT.id, agent: { state: "Running", unlocked: [VAULT.id] } }), true),
    "unlocked",
  );
  assert.equal(route(status({ kitPending: true, vaults: [] }), true), "noVault");
  assert.equal(route(status({ hasProfile: false, vaults: [] }), true), "welcome");
});

/** `status(over)` with the disclaimer acknowledged at version `ack`. */
function acked(ack, over = {}) {
  const s = status(over);
  return { ...s, appearance: { ...s.appearance, disclaimerAck: ack } };
}

test("the disclaimer is needed until its current version is acknowledged", () => {
  assert.equal(DISCLAIMER_VERSION, 1);
  assert.equal(needsDisclaimer(0), true);
  assert.equal(needsDisclaimer(1), false);
  assert.equal(needsDisclaimer(DISCLAIMER_VERSION + 1), false);
});

test("the disclaimer comes before every other screen", () => {
  // No profile yet: before Welcome (and so before creating the first vault).
  assert.equal(route(acked(0, { hasProfile: false, vaults: [] })), "disclaimer");
  // A profile from before the notice, locked: before Unlock.
  assert.equal(route(acked(0)), "disclaimer");
  assert.equal(route(acked(0, { vaults: [] })), "disclaimer");
  assert.equal(route(acked(0, { kitPending: true })), "disclaimer");
  assert.equal(route(acked(0, { kitPending: true }), true), "disclaimer");
  assert.equal(route(acked(0, { agent: { state: "OtherBuild" } })), "disclaimer");
  assert.equal(
    route(acked(0, { current: VAULT.id, agent: { state: "Running", unlocked: [VAULT.id] } })),
    "disclaimer",
  );
  // Acknowledged: the normal table.
  assert.equal(route(acked(1, { hasProfile: false, vaults: [] })), "welcome");
  assert.equal(route(acked(1)), "unlock");
});

test("the kit date is the UTC day, as in the saved file", () => {
  assert.equal(kitDate(0), "1970-01-01");
  assert.equal(kitDate(1_796_255_999), "2026-12-02");
  assert.equal(kitDate(1_796_256_000), "2026-12-03");
  assert.equal(kitDate(-1), "1969-12-31");
  assert.equal(kitDate(Number.NaN), "");
  assert.equal(kitDate(1e20), "");
});
