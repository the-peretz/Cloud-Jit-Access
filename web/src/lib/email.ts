/**
 * Email comparison for "is this row mine?", matched to the backend as closely
 * as the standard library allows -- and NO closer.
 *
 * The API normalises with Python's `str.strip().casefold()` (`_normalize_email`
 * in `src/api/routers/requests.py`, mirrored in `src/api/mcp_tools.py`).
 * JavaScript has no `casefold`. The closest is `.trim().toLowerCase()`, which
 * agrees with Python on every address made of ASCII, and on the overwhelming
 * majority of non-ASCII ones.
 *
 * THE KNOWN, DELIBERATE DIVERGENCE. Full case folding differs from lowercasing
 * where a character folds to a DIFFERENT LENGTH. The practical case is the
 * German sharp s: `"ß".casefold()` is `"ss"`, while `"ß".toLowerCase()` stays
 * `"ß"`. So the backend considers `STRAßE@x.com` and `strasse@x.com` the same
 * principal and this function does not.
 *
 * That divergence FAILS CLOSED: a viewer whose own address contains `ß` can
 * see one of their own rows filtered out of the Home page. They can never see
 * somebody else's row, because a false negative hides data and a false
 * positive is what would leak it. That is the right way round, and it is why
 * this is documented rather than worked around.
 *
 * DO NOT "fix" this with `.normalize("NFKC")`. It does not fold `ß` at all, so
 * it does not close the gap -- and it opens a WIDER one in the dangerous
 * direction: NFKC maps fullwidth `ａ` to `a` and the ligature `ﬁ` to `fi`,
 * neither of which `casefold()` touches. The client would then treat as equal
 * two addresses the server treats as distinct, which is the failure mode this
 * whole helper exists to avoid. (Verified: `'ß'.casefold()` -> `'ss'` but
 * `'ß'.normalize('NFKC').toLowerCase()` -> `'ß'`; `'ａ@x.com'.casefold()` is
 * unchanged but NFKC yields `'a@x.com'`.)
 *
 * `toLocaleLowerCase` is likewise wrong: it is locale sensitive, so a Turkish
 * locale folds `I` to `ı` and diverges from the server in yet another way.
 *
 * A missing side NEVER matches. While `useMe()` is pending there is no viewer
 * to compare against, and two blanks must not be "equal" -- the backend scopes
 * a principal with no usable email to NOTHING rather than to everything
 * (routers/requests.py, routers/grants.py), and this mirrors that.
 */
export function normalizeEmail(value: string | null | undefined): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase();
}

/** True when both sides are present and normalise to the same address. */
export function sameEmail(a: string | null | undefined, b: string | null | undefined): boolean {
  const left = normalizeEmail(a);
  if (!left) return false;
  return left === normalizeEmail(b);
}
