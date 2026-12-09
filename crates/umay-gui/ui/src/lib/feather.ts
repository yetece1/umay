// A small feather that drifts up from a button after a copy. Decorative
// only: it carries no field value, text or label.
import { motionAllowed } from "./animate.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const FEATHER_TTL_MS = 1200;
const FEATHER_PATH =
  "M20 4c-7 0-12 4-13 11l-3 5 5-3c7-1 11-6 11-13zM9 15c2-3 5-6 9-8";

/**
 * Releases one feather at the top-right corner of `from`. Does nothing
 * unless motion is allowed (lively look, no reduced motion). The node
 * removes itself on `animationend` or after 1200 ms, whichever comes first.
 * `doc` and `allowed` exist for tests.
 */
export function releaseFeather(
  from: Element,
  doc: Document | undefined = typeof document === "undefined" ? undefined : document,
  allowed: boolean = motionAllowed(),
): void {
  if (!allowed || doc === undefined) return;
  const rect = from.getBoundingClientRect();
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "feather");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "18");
  svg.setAttribute("height", "18");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.style.setProperty("--fx", `${rect.right}px`);
  svg.style.setProperty("--fy", `${rect.top}px`);
  const path = doc.createElementNS(SVG_NS, "path");
  path.setAttribute("d", FEATHER_PATH);
  svg.appendChild(path);
  doc.body.appendChild(svg);
  const done = (): void => {
    clearTimeout(timer);
    svg.remove();
  };
  const timer = setTimeout(done, FEATHER_TTL_MS);
  svg.addEventListener("animationend", done);
}
