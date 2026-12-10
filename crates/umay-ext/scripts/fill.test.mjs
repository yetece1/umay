import assert from "node:assert/strict";
import test from "node:test";
import { fillPage } from "../src/fill.ts";

function input(type, opts = {}) {
  return {
    type,
    disabled: opts.disabled ?? false,
    readOnly: opts.readOnly ?? false,
    hidden: opts.hidden ?? false,
    visibility: opts.visibility ?? "visible",
    value: "",
    writes: 0,
    events: [],
    index: 0,
    getClientRects() {
      return this.hidden ? [] : [{}];
    },
    dispatchEvent(e) {
      this.events.push({ type: e.type, bubbles: e.bubbles });
      return true;
    },
    compareDocumentPosition(other) {
      return other.index > this.index ? 4 : other.index < this.index ? 2 : 0;
    },
  };
}

function withDom(origin, inputs, fn, protoSetter = false) {
  inputs.forEach((el, i) => (el.index = i));
  const saved = ["location", "document", "getComputedStyle", "HTMLInputElement"].map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)]);
  Object.defineProperty(globalThis, "location", { value: { origin }, configurable: true, writable: true });
  Object.defineProperty(globalThis, "document", { value: { querySelectorAll: (s) => (s === "input" ? inputs : []) }, configurable: true, writable: true });
  Object.defineProperty(globalThis, "getComputedStyle", { value: (el) => ({ visibility: el.visibility }), configurable: true, writable: true });
  if (protoSetter) {
    const proto = {};
    Object.defineProperty(proto, "value", {
      set(v) {
        this.viaProto = true;
        this.value2 = v;
      },
      configurable: true,
    });
    Object.defineProperty(globalThis, "HTMLInputElement", { value: { prototype: proto }, configurable: true, writable: true });
  }
  try {
    return fn();
  } finally {
    for (const [k, d] of saved) {
      if (d) Object.defineProperty(globalThis, k, d);
      else delete globalThis[k];
    }
  }
}

const O = "https://example.com";

function cases(fill, tag) {
  test(tag + "fill_login_form", () => {
    const u = input("text");
    const p = input("password");
    withDom(O, [u, p], () => assert.equal(fill("me", "pw", O), "filled"));
    assert.equal(u.value, "me");
    assert.equal(p.value, "pw");
    for (const el of [u, p]) assert.deepEqual(el.events, [{ type: "input", bubbles: true }, { type: "change", bubbles: true }]);
  });

  test(tag + "fill_password_only", () => {
    const p = input("password");
    withDom(O, [p], () => assert.equal(fill(null, "pw", O), "filled"));
    assert.equal(p.value, "pw");
  });

  test(tag + "fill_skips_hidden_and_disabled", () => {
    const decoy = input("password", { hidden: true });
    const decoy2 = input("password", { visibility: "hidden" });
    const off = input("password", { disabled: true });
    const ro = input("password", { readOnly: true });
    const uOff = input("text", { disabled: true });
    const u = input("email");
    const p = input("password");
    withDom(O, [uOff, decoy, decoy2, off, ro, u, p], () => assert.equal(fill("me", "pw", O), "filled"));
    assert.equal(p.value, "pw");
    assert.equal(u.value, "me");
    for (const el of [decoy, decoy2, off, ro, uOff]) {
      assert.equal(el.value, "");
      assert.equal(el.events.length, 0);
    }
  });

  test(tag + "fill_nothing_without_visible_password", () => {
    const u = input("text");
    const p = input("password", { hidden: true });
    withDom(O, [u, p], () => assert.equal(fill("me", "pw", O), "nothing"));
    assert.equal(u.value, "");
    withDom(O, [input("text")], () => assert.equal(fill("me", "pw", O), "nothing"));
    const p2 = input("password");
    withDom(O, [p2], () => assert.equal(fill("me", null, O), "nothing"));
    assert.equal(p2.value, "");
  });

  test(tag + "fill_aborts_on_other_origin", () => {
    const u = input("text");
    const p = input("password");
    withDom("https://evil.example", [u, p], () => assert.equal(fill("me", "pw", O), "origin_changed"));
    assert.equal(u.value, "");
    assert.equal(p.value, "");
    assert.equal(u.events.length + p.events.length, 0);
  });

  test(tag + "fill_username_must_precede_password", () => {
    const first = input("text");
    const p = input("password");
    const after = input("email");
    withDom(O, [first, input("checkbox"), p, after], () => assert.equal(fill("me", "pw", O), "filled"));
    assert.equal(first.value, "me");
    assert.equal(after.value, "");
    const p2 = input("password");
    const after2 = input("email");
    withDom(O, [p2, after2], () => assert.equal(fill("me", "pw", O), "filled"));
    assert.equal(after2.value, "");
  });

  test(tag + "fill_uses_the_last_preceding_username", () => {
    const a = input("text");
    const b = input("tel");
    const p = input("password");
    withDom(O, [a, b, p], () => fill("me", "pw", O));
    assert.equal(a.value, "");
    assert.equal(b.value, "me");
  });

  test(tag + "fill_prefers_prototype_setter", () => {
    const p = input("password");
    withDom(O, [p], () => assert.equal(fill(null, "pw", O), "filled"), true);
    assert.equal(p.viaProto, true);
    assert.equal(p.value2, "pw");
  });
}

cases(fillPage, "");

test("fill_is_self_contained", () => {
  const src = fillPage.toString();
  assert.doesNotMatch(src, /\bimport\b/);
  assert.doesNotMatch(src, /\brequire\b/);
});

// Same cases against a copy rebuilt from source alone (no module scope).
cases(new Function("return " + fillPage.toString())(), "rebuilt_");
