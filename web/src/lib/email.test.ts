import { describe, expect, it } from "vitest";
import { normalizeEmail, sameEmail } from "./email";

describe("normalizeEmail", () => {
  it("strips surrounding whitespace like Python's str.strip", () => {
    expect(normalizeEmail("  a@x.com  ")).toBe("a@x.com");
  });

  it("lowercases ASCII", () => {
    expect(normalizeEmail("A@X.COM")).toBe("a@x.com");
  });

  it("returns an empty string for a missing value", () => {
    expect(normalizeEmail(null)).toBe("");
    expect(normalizeEmail(undefined)).toBe("");
    expect(normalizeEmail("   ")).toBe("");
  });

  /**
   * Pins the NON-normalisation, which is the load-bearing part: `casefold()`
   * does NOT apply NFKC, so neither may this. Were NFKC added, fullwidth "ａ"
   * would fold to "a" here while the server keeps them distinct -- the client
   * would then match rows the server considers a different principal, which
   * is the one failure direction that leaks rather than hides.
   */
  it("does NOT apply NFKC, matching casefold()", () => {
    expect(normalizeEmail("ａ@x.com")).toBe("ａ@x.com");
    expect(normalizeEmail("ﬁ@x.com")).toBe("ﬁ@x.com");
  });

  /**
   * The documented, deliberate divergence: full case folding maps "ß" to "ss"
   * and lowercasing does not. JavaScript cannot express casefold, so this
   * pins the gap as KNOWN rather than leaving a future reader to "fix" it
   * with NFKC (which does not fold "ß" either, and breaks the case above).
   * It fails closed -- a viewer misses one of their OWN rows, never gains
   * somebody else's.
   */
  it("does not fold the sharp s, the known gap against casefold()", () => {
    expect(normalizeEmail("STRAßE@x.com")).toBe("straße@x.com");
    expect(sameEmail("STRAßE@x.com", "strasse@x.com")).toBe(false);
  });
});

describe("sameEmail", () => {
  it("matches addresses differing only in case and padding", () => {
    expect(sameEmail(" Alex.Lee@Example.Org ", "alex.lee@example.org")).toBe(true);
  });

  it("never matches when either side is missing", () => {
    expect(sameEmail(null, "a@x.com")).toBe(false);
    expect(sameEmail("a@x.com", undefined)).toBe(false);
    // Two blanks are NOT the same principal: the backend scopes a principal
    // with no usable email to nothing, not to everything.
    expect(sameEmail("", "")).toBe(false);
    expect(sameEmail("  ", null)).toBe(false);
  });

  it("does not match different addresses", () => {
    expect(sameEmail("a@x.com", "b@x.com")).toBe(false);
  });
});
