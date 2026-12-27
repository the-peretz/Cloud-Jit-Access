// web/src/test/readOnly.ts
//
// The shared DOM-level read-only guard for Phase 3b pages.
//
// WHY THIS IS SHARED. Task 11 hardened the Audit page's guard after proving two
// evasions against the original `container.querySelectorAll("button")` form:
// `<div role="button">Revoke</div>` and `<input type="submit" value="Revoke">`
// both slipped through it silently. Explorer, Requests and Home still carried
// the older word-ban shape and had the SAME two gaps. Promoting the hardened
// enumeration here is what closes them on every page at once, instead of
// leaving three copies to drift apart again.
//
// WHAT IT IS NOT. This is not a replacement for a per-page word ban — it is the
// layer UNDERNEATH one. The enumeration is stronger on unlisted and icon-only
// copy (it catches a "Terminate session" button nobody thought to ban) and it
// says nothing at all about non-interactive text. Pages whose vocabulary safely
// permits a word ban should keep theirs ON TOP of this, never instead of it.
// The Audit page deliberately has NO word ban: "Grant revoked" and "Request
// approved" are members of the shipped ACTION vocabulary and appear there as
// legitimate row text and `<option>` labels, so banning the words would forbid
// the page's own subject matter.
//
// KNOWN LIMITATION, ACCEPTED. A `<div onClick={…}>` carrying NO role and no
// interactive tag is invisible to this enumeration. That was weighed and
// accepted rather than engineered around: such an element is independently
// unreachable by keyboard and absent from the accessibility tree, so it fails
// on accessibility grounds anyway, and a React-tree walk hunting bare onClick
// props is disproportionate in a phase whose API client issues no writes at all
// (enforced separately and statically by src/__tests__/readonly-guard.test.ts).
import { expect } from "vitest";

/**
 * Every element that can ACT, by any of the four routes a control reaches the
 * accessibility tree: the native tag, an explicit ARIA role, an `<input>` whose
 * type makes it a button, or an `href` (which makes ANY element a link).
 *
 * Enumerating `<button>` alone leaves `<div role="button">` and
 * `<input type="submit">` invisible — both were PROVEN to slip through the
 * first version of this guard, which is the entire reason the list is explicit.
 *
 * `[href]` IS SEPARATE FROM `[role='link']` AND BOTH ARE REQUIRED. A native
 * `<a href="…">` carries no literal `role` ATTRIBUTE — its link role is
 * implicit — so it never matches `[role='link']`, which is an attribute
 * selector. Before `[href]` was added, `<a href="/requests/r-1005">Revoke</a>`
 * was enumerated by NOTHING: only its href was checked, and an internal href
 * passes. It rendered silently on Home, Requests, Audit and RequestDetail.
 * Audit was the most exposed, since by design it carries no word ban.
 *
 * The href-pattern check further down is a SEPARATE layer over the same
 * elements, not a replacement: it constrains where a link may point, while this
 * constrains what a link may be CALLED. A "Revoke" link to a legitimate
 * internal path passes the former and must fail the latter.
 */
export const CONTROL_SELECTOR = [
  "button",
  "[role='button']",
  "[role='link']",
  "[role='menuitem']",
  "input[type='submit']",
  "input[type='button']",
  "input[type='image']",
  // Native <a href> and any other element carrying an href.
  "[href]",
].join(", ");

/**
 * The accessible name, read from every source a control can carry one in.
 *
 * `textContent` is empty on `<input type="submit" value="Revoke">` (the label
 * lives in `value`) and is only the glyph on an icon-only
 * `<button aria-label="Revoke">×</button>`. Reading textContent alone would let
 * both present themselves as unnamed and pass an allowlist check on "".
 */
export function controlName(el: Element): string {
  const aria = el.getAttribute("aria-label") ?? "";
  const value = el.getAttribute("value") ?? "";
  const text = el.textContent ?? "";
  return [aria, value, text]
    .map((s) => s.replace(/\s+/g, " ").trim())
    .filter(Boolean)
    .join(" ");
}

export interface ReadOnlyGuardOptions {
  /**
   * The controls this page is allowed to render. Every enumerated control must
   * match at least one pattern; anything else fails the guard. Per-page rather
   * than global because the affordances genuinely differ — Home has a disabled
   * "Request again", Requests has row expanders, Audit has neither.
   */
  allow: RegExp[];
  /**
   * Assert the enumeration found something. Defaults to true so the guard can
   * never pass vacuously by finding no controls at all — the classic way a
   * loop-over-nothing check stays green forever while proving nothing.
   */
  expectAny?: boolean;
  /**
   * Which hrefs are acceptable. The DEFAULT is the portable invariant: an
   * internal, non-scheme-relative path. It is deliberately not Audit's tighter
   * `^/requests/` — RequestDetailPage links to "/requests" with no trailing
   * slash, so the tight pattern is a per-page override, not the baseline.
   */
  allowedHref?: RegExp;
}

/** Internal navigation only: a single leading slash, never "//" (scheme-relative). */
const INTERNAL_HREF = /^\/(?!\/)/;

/**
 * Assert a rendered subtree contains no control outside the page's allowlist.
 *
 * Throws (via expect) on the first violation, naming the offending control so a
 * failure says WHICH control appeared rather than just that one did.
 */
export function expectOnlyReadOnlyControls(
  container: HTMLElement,
  { allow, expectAny = true, allowedHref = INTERNAL_HREF }: ReadOnlyGuardOptions,
): void {
  const controls = Array.from(container.querySelectorAll(CONTROL_SELECTOR));
  if (expectAny) {
    // POSITIVE: this state really did render controls, so the enumeration
    // cannot pass vacuously by finding nothing at all.
    expect(
      controls.length,
      "read-only guard enumerated zero controls — it would pass vacuously here",
    ).toBeGreaterThan(0);
  }
  for (const control of controls) {
    const name = controlName(control);
    expect(
      allow.some((pattern) => pattern.test(name)),
      `unexpected control on a read-only page: "${name}" (<${control.tagName.toLowerCase()}>)`,
    ).toBe(true);
  }
  // Links may only navigate WITHIN the app — never off-origin, and never to a
  // mutating endpoint.
  for (const link of container.querySelectorAll("a")) {
    const href = link.getAttribute("href") ?? "";
    expect(allowedHref.test(href), `link escapes the read-only surface: "${href}"`).toBe(true);
  }
  // And no form could submit anything even if one appeared.
  expect(container.querySelector("form"), "a read-only page rendered a <form>").toBeNull();
}
