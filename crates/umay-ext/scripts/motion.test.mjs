// Unit tests of the popup motion helpers (src/lib/motion.ts).
import assert from "node:assert/strict";
import test, { mock } from "node:test";
import { closeDelay, releaseFeather, staggerDelay } from "../src/lib/motion.ts";

test("staggerDelay steps by 40 ms and caps at 400", () => {
  assert.equal(staggerDelay(0), 0);
  assert.equal(staggerDelay(-1), 0);
  assert.equal(staggerDelay(Number.NaN), 0);
  assert.equal(staggerDelay(3), 120);
  assert.equal(staggerDelay(50), 400);
});

test("closeDelay is 350 ms, zero under reduced motion", () => {
  assert.equal(closeDelay(false), 350);
  assert.equal(closeDelay(true), 0);
});

function fakeDoc() {
  const mk = (tag) => {
    const n = {
      tag,
      attrs: {},
      props: {},
      children: [],
      listeners: {},
      parent: null,
      style: { setProperty(k, v) { n.props[k] = v; } },
      setAttribute(k, v) { n.attrs[k] = v; },
      appendChild(c) { c.parent = n; n.children.push(c); return c; },
      addEventListener(t, f) { n.listeners[t] = f; },
      remove() {
        if (n.parent) n.parent.children = n.parent.children.filter((c) => c !== n);
        n.parent = null;
      },
    };
    return n;
  };
  const body = mk("body");
  return { body, createElementNS: (_ns, tag) => mk(tag) };
}
const button = { getBoundingClientRect: () => ({ top: 100, right: 300, left: 200, bottom: 130 }) };

test("releaseFeather adds nothing when motion is not allowed", () => {
  const doc = fakeDoc();
  releaseFeather(button, doc, false);
  assert.equal(doc.body.children.length, 0);
});

test("releaseFeather appends one decorative feather and removes it after 1200 ms", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const doc = fakeDoc();
    releaseFeather(button, doc, true);
    const svg = doc.body.children[0];
    assert.equal(svg.attrs.class, "feather");
    assert.equal(svg.attrs["aria-hidden"], "true");
    assert.equal(svg.props["--fx"], "300px");
    assert.equal(svg.props["--fy"], "100px");
    assert.equal(svg.children.length, 1);
    assert.deepEqual(Object.keys(svg.children[0].attrs), ["d"]);
    mock.timers.tick(1199);
    assert.equal(doc.body.children.length, 1);
    mock.timers.tick(1);
    assert.equal(doc.body.children.length, 0);
  } finally {
    mock.timers.reset();
  }
});

test("releaseFeather removes the feather on animationend", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const doc = fakeDoc();
    releaseFeather(button, doc, true);
    doc.body.children[0].listeners.animationend();
    assert.equal(doc.body.children.length, 0);
  } finally {
    mock.timers.reset();
  }
});

test("releaseFeather is a no-op without a document", () => {
  releaseFeather(button);
});

test("releaseFeather drifts left from the right half", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  const saved = Object.getOwnPropertyDescriptor(globalThis, "innerWidth");
  Object.defineProperty(globalThis, "innerWidth", { value: 360, configurable: true, writable: true });
  try {
    const doc = fakeDoc();
    releaseFeather(button, doc, true); // right = 300 > 180
    assert.equal(doc.body.children[0].attrs.class, "feather left");
    releaseFeather({ getBoundingClientRect: () => ({ top: 1, right: 100 }) }, doc, true);
    assert.equal(doc.body.children[1].attrs.class, "feather");
  } finally {
    if (saved) Object.defineProperty(globalThis, "innerWidth", saved);
    else delete globalThis.innerWidth;
    mock.timers.reset();
  }
});
