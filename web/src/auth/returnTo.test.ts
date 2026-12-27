import { safeReturnTo, RETURN_TO_KEY } from "./returnTo";

describe("safeReturnTo", () => {
  it("accepts a same-origin relative path, preserving the query string", () => {
    expect(safeReturnTo("/requests?status=pending")).toBe("/requests?status=pending");
    expect(safeReturnTo("/")).toBe("/");
    expect(safeReturnTo("/audit")).toBe("/audit");
  });

  it("rejects scheme-relative URLs that would leave the origin", () => {
    // `window.location.pathname` can legitimately begin with `//`: a victim who
    // loads https://app//evil.com/x while unauthenticated produces exactly this
    // returnTo, and navigate("//evil.com/x") is a scheme-relative URL that
    // leaves the origin. This is the open-redirect the guard exists to stop.
    expect(safeReturnTo("//evil.com/x")).toBe("/");
    expect(safeReturnTo("///evil.com/x")).toBe("/");
  });

  it("rejects backslash variants browsers normalise to a scheme-relative URL", () => {
    expect(safeReturnTo("/\\evil.com")).toBe("/");
    expect(safeReturnTo("\\\\/evil.com")).toBe("/");
    expect(safeReturnTo("/\\/evil.com")).toBe("/");
  });

  it.each([
    ["/\t//evil.com"],
    ["/\t/evil.com"],
    ["/\n/evil.com"],
    ["/\r/evil.com"],
    ["/\t\\evil.com"],
    ["/\n\\evil.com"],
    ["/\r\\evil.com"],
  ])("rejects control characters that browsers strip before parsing: %j", (hostile) => {
    // Browsers strip TAB/LF/CR from URLs BEFORE parsing, so a control char
    // placed between the slashes survives a naive startsWith("//") check and
    // then collapses into a scheme-relative URL. Verified: each of these
    // resolves to https://evil.com/ via new URL(x, "https://app.example").
    expect(safeReturnTo(hostile)).toBe("/");
  });

  it("returns the normalised string, never the raw input", () => {
    // Validating one string and returning another is the open-redirect bypass
    // shape this helper was fixed for. With the control-char guard in place no
    // *hostile* input can currently observe the difference, so this pins the
    // property directly on a benign input rather than relying on an attack to
    // catch a future regression.
    const backslash = String.fromCharCode(92);
    expect(safeReturnTo(`/a${backslash}b`)).toBe("/a/b");
    expect(safeReturnTo(`/docs${backslash}intro`)).toBe("/docs/intro");
  });

  it("never returns a string that resolves off-origin", () => {
    // The property that actually matters, asserted directly rather than via a
    // proxy for it. Guards against a future "validate one string, return
    // another" regression, which is the exact bug this test was added for.
    const hostile = [
      "//evil.com/x", "/\\evil.com", "\\\\/evil.com", "https://evil.com",
      "/\t//evil.com", "/\t/evil.com", "/\n/evil.com", "/\r/evil.com",
      "/\t\\evil.com", "/\n\\evil.com", "/\r\\evil.com",
    ];
    for (const input of hostile) {
      const out = safeReturnTo(input);
      expect(new URL(out, "https://app.example").origin).toBe("https://app.example");
    }
  });

  it("rejects absolute URLs and non-http schemes", () => {
    expect(safeReturnTo("https://evil.com")).toBe("/");
    expect(safeReturnTo("http://evil.com")).toBe("/");
    expect(safeReturnTo("javascript:alert(1)")).toBe("/");
    expect(safeReturnTo("data:text/html,<script>alert(1)</script>")).toBe("/");
  });

  it("rejects anything that is not an absolute path", () => {
    expect(safeReturnTo("requests")).toBe("/");
    expect(safeReturnTo("../admin")).toBe("/");
    expect(safeReturnTo("")).toBe("/");
  });

  it("falls back to / when nothing was stored", () => {
    expect(safeReturnTo(null)).toBe("/");
  });

  it("exposes the storage key CallbackPage and AuthProvider must agree on", () => {
    expect(RETURN_TO_KEY).toBe("cloud-access:returnTo");
  });
});
