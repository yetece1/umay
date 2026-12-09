// Popup motion helpers. The extension has no Calm setting: motion is allowed
// unless the system asks for reduced motion. Copied from the desktop app
// (crates/umay-gui/ui/src/lib/{animate,feather}.ts); packages build separately.

export const STAGGER_STEP_MS = 40;
export const STAGGER_CAP_MS = 400;
/** Time the popup stays open after a successful fill, for the spring-out. */
export const CLOSE_DELAY_MS = 350;

const SVG_NS = "http://www.w3.org/2000/svg";
const FEATHER_TTL_MS = 1200;
const FEATHER_PATH = "M20 4c-7 0-12 4-13 11l-3 5 5-3c7-1 11-6 11-13zM9 15c2-3 5-6 9-8";

/** Delay for the index-th item of a staggered entrance. */
export function staggerDelay(index: number): number {
  if (!(index > 0)) return 0;
  return Math.min(index * STAGGER_STEP_MS, STAGGER_CAP_MS);
}

/** True when the system asks for reduced motion; false when unknown. */
export function reducedMotion(): boolean {
  return typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** How long to wait before closing the popup after a successful fill. */
export function closeDelay(reduced: boolean = reducedMotion()): number {
  return reduced ? 0 : CLOSE_DELAY_MS;
}

/**
 * Releases one decorative feather at the top-right corner of `from`. Does
 * nothing under reduced motion. The node carries no text or field value and
 * removes itself on `animationend` or after 1200 ms. `doc` and `allowed`
 * exist for tests.
 */
export function releaseFeather(
  from: Element,
  doc: Document | undefined = typeof document === "undefined" ? undefined : document,
  allowed: boolean = !reducedMotion(),
): void {
  if (!allowed || doc === undefined) return;
  const rect = from.getBoundingClientRect();
  const svg = doc.createElementNS(SVG_NS, "svg");
  // Drift left when the button is in the right half so the feather is not clipped.
  const left = typeof innerWidth === "number" && rect.right > innerWidth / 2;
  svg.setAttribute("class", left ? "feather left" : "feather");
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
