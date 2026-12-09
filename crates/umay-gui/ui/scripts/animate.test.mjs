// Unit tests of the pure motion decisions (src/lib/animate.ts).
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { releaseFeather } from "../src/lib/feather.ts";
import { mayAnimate, motionAllowed, requestSweep, staggerDelay, takeSweep } from "../src/lib/animate.ts";

test("staggerDelay steps by 40 ms and caps at 400 ms", () => {
  assert.equal(staggerDelay(0), 0);
  assert.equal(staggerDelay(1), 40);
  assert.equal(staggerDelay(10), 400);
  assert.equal(staggerDelay(499), 400);
  assert.equal(staggerDelay(-3), 0);
});

test("mayAnimate only when lively and motion is not reduced", () => {
  assert.equal(mayAnimate("lively", false), true);
  assert.equal(mayAnimate("lively", true), false);
  assert.equal(mayAnimate("calm", false), false);
  assert.equal(mayAnimate("calm", true), false);
});

test("motionAllowed is false without a document", () => {
  assert.equal(motionAllowed(), false);
});

test("a sweep request is taken once and expires", () => {
  assert.equal(takeSweep(0), false);
  requestSweep(1000);
  assert.equal(takeSweep(1500), true);
  assert.equal(takeSweep(1600), false);
  requestSweep(1000);
  assert.equal(takeSweep(5000), false);
});

// A just-enough fake document: nodes with children, listeners and style.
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
  return {
    body,
    createElementNS: (_ns, tag) => mk(tag),
  };
}
const button = { getBoundingClientRect: () => ({ top: 100, right: 300, left: 200, bottom: 130 }) };

test("releaseFeather adds nothing when motion is not allowed", () => {
  const doc = fakeDoc();
  releaseFeather(button, doc, false);
  assert.equal(doc.body.children.length, 0);
});

test("releaseFeather appends one positioned feather and removes it after 1200 ms", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const doc = fakeDoc();
    releaseFeather(button, doc, true);
    assert.equal(doc.body.children.length, 1);
    const svg = doc.body.children[0];
    assert.equal(svg.tag, "svg");
    assert.equal(svg.attrs.class, "feather");
    assert.equal(svg.props["--fx"], "300px");
    assert.equal(svg.props["--fy"], "100px");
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
    mock.timers.tick(1200);
    assert.equal(doc.body.children.length, 0);
  } finally {
    mock.timers.reset();
  }
});

test("five quick feathers leave no node behind", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const doc = fakeDoc();
    for (let i = 0; i < 5; i++) releaseFeather(button, doc, true);
    assert.equal(doc.body.children.length, 5);
    mock.timers.tick(1200);
    assert.equal(doc.body.children.length, 0);
  } finally {
    mock.timers.reset();
  }
});

test("releaseFeather is a no-op without a document", () => {
  releaseFeather(button);
});
