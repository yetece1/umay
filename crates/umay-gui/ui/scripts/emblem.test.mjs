// Checks of the wing emblem: the static SVG that every app, tray and
// extension icon is generated from (assets/emblem.svg, scripts/icons.sh) and
// the Svelte component (src/components/Emblem.svelte). Node's built-in test
// runner; no dependency, so the XML check is a small well-formedness reader.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const svg = readFileSync(new URL("../../../../assets/emblem.svg", import.meta.url), "utf8");
const component = readFileSync(new URL("../src/components/Emblem.svelte", import.meta.url), "utf8");

/**
 * Well-formedness check for the XML subset an SVG icon needs: an optional
 * declaration, comments, elements with quoted attributes, text. Returns the
 * root element's name; throws on anything else (CDATA, DOCTYPE, processing
 * instructions, unbalanced or duplicate-attribute tags, stray `<` or `&`).
 */
function parseXml(text) {
  let i = text.startsWith("<?xml") ? text.indexOf("?>") + 2 : 0;
  if (i === 1) throw new Error("unterminated XML declaration");
  const stack = [];
  let root = null;
  let closedRoot = false;
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    const chunk = lt === -1 ? text.slice(i) : text.slice(i, lt);
    if (/&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/.test(chunk)) throw new Error("bad entity");
    if (stack.length === 0 && chunk.trim() !== "") throw new Error("text outside the root");
    if (lt === -1) break;
    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      if (end === -1) throw new Error("unterminated comment");
      i = end + 3;
      continue;
    }
    if (text.startsWith("<!", lt) || text.startsWith("<?", lt)) throw new Error("unsupported markup");
    const gt = text.indexOf(">", lt);
    if (gt === -1) throw new Error("unterminated tag");
    const tag = text.slice(lt + 1, gt);
    i = gt + 1;
    const close = /^\/([A-Za-z][\w.:-]*)\s*$/.exec(tag);
    if (close) {
      if (stack.pop() !== close[1]) throw new Error(`mismatched </${close[1]}>`);
      if (stack.length === 0) closedRoot = true;
      continue;
    }
    const open = /^([A-Za-z][\w.:-]*)((?:\s+[A-Za-z_:][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)$/.exec(tag);
    if (!open) throw new Error(`malformed tag <${tag.slice(0, 40)}>`);
    if (closedRoot || (stack.length === 0 && root !== null)) throw new Error("second root element");
    const names = [...open[2].matchAll(/([A-Za-z_:][\w.:-]*)\s*=/g)].map((m) => m[1]);
    if (new Set(names).size !== names.length) throw new Error(`duplicate attribute in <${open[1]}>`);
    if (root === null) root = open[1];
    if (open[3] !== "/") stack.push(open[1]);
    else if (stack.length === 0) closedRoot = true;
  }
  if (stack.length !== 0) throw new Error(`unclosed <${stack.at(-1)}>`);
  if (root === null) throw new Error("no root element");
  return root;
}

test("parse_xml_rejects_malformed", () => {
  assert.equal(parseXml('<svg a="1"><g/></svg>'), "svg");
  for (const bad of ["<svg><g></svg>", '<svg a="1" a="2"/>', "<svg>&nope;</svg>", "<svg/><svg/>", "<svg>"]) {
    assert.throws(() => parseXml(bad), bad);
  }
});

test("emblem_svg_is_well_formed_svg", () => {
  assert.equal(parseXml(svg), "svg");
  assert.match(svg, /<svg\b[^>]*\sxmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /<svg\b[^>]*\sviewBox="0 0 120 120"/);
});

test("emblem_svg_is_inert", () => {
  assert.doesNotMatch(svg, /<script\b/i);
  assert.doesNotMatch(svg, /<image\b/i);
  assert.doesNotMatch(svg, /<foreignObject\b/i);
  assert.doesNotMatch(svg, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(svg, /href\s*=\s*["']\s*(https?:|data:|javascript:)/i);
  assert.doesNotMatch(svg, /url\(\s*["']?(?!#)/i, "only local url(#id) references");
  // The one http(s) string allowed is the SVG namespace name, never fetched.
  for (const m of svg.matchAll(/https?:\/\/[^\s"']*/gi)) {
    assert.equal(m[0], "http://www.w3.org/2000/svg");
  }
});

test("emblem_svg_has_both_wings_and_the_orb", () => {
  assert.match(svg, /class="wing-left"/);
  assert.match(svg, /class="wing-right"/);
  assert.match(svg, /class="orb"/);
});

test("emblem_component_shape", () => {
  assert.match(component, /class="wing-left\b/);
  assert.match(component, /class="wing-right\b/);
  assert.match(component, /aria-hidden="true"/);
  assert.match(component, /var\(--accent-a\)/);
  assert.match(component, /var\(--accent-b\)/);
  // Idle flap only through the shared `.flap` class (Calm, hidden window and
  // reduced motion stop it in tokens.css).
  assert.match(component, /\bflap\b/);
});

test("emblem_component_has_no_inline_style_or_colour_literal", () => {
  assert.doesNotMatch(component, /\sstyle\s*=/);
  assert.doesNotMatch(component, /#[0-9a-fA-F]{3,8}\b/);
  assert.doesNotMatch(component, /\b(rgba?|hsla?)\(/);
});

test("emblem_wing_geometry_matches", () => {
  // Same wing paths in the static source and the component.
  const paths = (text) => [...text.matchAll(/\sd="([^"]+)"/g)].map((m) => m[1]);
  const fromSvg = paths(svg);
  assert.ok(fromSvg.length >= 2);
  for (const d of fromSvg) assert.ok(paths(component).includes(d), `component lacks path ${d}`);
});
