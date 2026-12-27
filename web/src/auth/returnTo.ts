/** sessionStorage key the provider writes and CallbackPage consumes. */
export const RETURN_TO_KEY = "cloud-access:returnTo";

/**
 * Narrow a stored returnTo to a same-origin relative path, or fall back to "/".
 *
 * This is an OPEN-REDIRECT guard, not a tidy-up. `window.location.pathname` can
 * legitimately begin with "//": a victim who loads `https://app//evil.com/x`
 * while unauthenticated produces `returnTo === "//evil.com/x"`, and navigating
 * to a scheme-relative URL LEAVES THE ORIGIN. Browsers also normalise
 * backslashes to forward slashes, so "/\evil.com" is the same attack.
 *
 * Validation deliberately runs at CONSUME time, immediately before navigating —
 * not only where the value is produced. A future producer (e.g. a `?returnTo=`
 * query param) would otherwise silently lose this protection.
 *
 * Two rules exist only to stop bypasses, and BOTH are required:
 *
 *  1. Control characters are rejected outright. Browsers strip TAB/LF/CR from
 *     URLs BEFORE parsing, so "/\t//evil.com" passes a naive startsWith("//")
 *     check and then collapses to https://evil.com/. A `?returnTo=` param makes
 *     this reachable: URLSearchParams auto-decodes %09 to a raw TAB.
 *  2. The NORMALISED string is what gets returned. Validating one string and
 *     returning another is the classic open-redirect bypass shape — every
 *     transformation applied during checking must survive into the output.
 */
export function safeReturnTo(value: string | null | undefined): string {
  if (!value) return "/";
  // eslint-disable-next-line no-control-regex -- matching control chars is the point
  if (/[\u0000-\u001F\u007F]/.test(value)) return "/";
  // Treat backslashes as their normalised forward-slash form before testing, so
  // "/\evil.com" and "\\/evil.com" cannot slip past the "//" check.
  const normalised = value.replace(/\\/g, "/");
  if (!normalised.startsWith("/")) return "/"; // absolute URLs, javascript:, data:, bare paths
  if (normalised.startsWith("//")) return "/"; // scheme-relative — leaves the origin
  return normalised;
}
