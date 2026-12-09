// Injected into the top frame by `scripting.executeScript({ func })`, which
// serialises the function: it must reference nothing outside its own body (no
// imports, no module-level helpers, no closures). Do not move it into a
// closure or rely on minification: the build keeps it a top-level function.

export function fillPage(
  username: string | null,
  password: string | null,
  expectedOrigin: string,
): "filled" | "nothing" | "origin_changed" {
  // The user may have navigated or switched tabs since the agent checked.
  if (globalThis.location.origin !== expectedOrigin) return "origin_changed";
  if (password === null || password === "") return "nothing";

  const usable = (el: HTMLInputElement): boolean =>
    !el.disabled &&
    !el.readOnly &&
    el.getClientRects().length > 0 &&
    globalThis.getComputedStyle(el).visibility !== "hidden";

  const inputs = Array.from(globalThis.document.querySelectorAll("input")).filter(usable);
  const pw = inputs.find((el) => el.type === "password");
  if (!pw) return "nothing";

  let user: HTMLInputElement | undefined;
  if (username !== null) {
    for (const el of inputs) {
      const kind = el.type;
      if (kind !== "text" && kind !== "email" && kind !== "tel" && kind !== "") continue;
      // DOCUMENT_POSITION_FOLLOWING (4): the password field comes after `el`.
      if (el.compareDocumentPosition(pw) & 4) user = el;
    }
  }

  // Everything the flash needs lives here: this function is serialised. The
  // colour is a literal because the page it lands in has no Umay tokens.
  const FLASH_COLOR = "#d79a5c";
  const flash = (el: HTMLInputElement): void => {
    try {
      if (typeof el.animate !== "function") return;
      if (
        typeof globalThis.matchMedia === "function" &&
        globalThis.matchMedia("(prefers-reduced-motion: reduce)").matches
      ) {
        return;
      }
      el.animate(
        [{ boxShadow: `0 0 0 3px ${FLASH_COLOR}` }, { boxShadow: "0 0 0 3px transparent" }],
        { duration: 700, easing: "ease-out" },
      );
    } catch {
      // Decoration only: never let it break the fill.
    }
  };

  const set = (el: HTMLInputElement, value: string): void => {
    // The prototype setter bypasses framework-patched instance properties.
    const proto = globalThis.HTMLInputElement?.prototype;
    const setter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : undefined;
    if (setter) setter.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    flash(el);
  };

  if (user && username !== null) set(user, username);
  set(pw, password);
  return "filled";
}
