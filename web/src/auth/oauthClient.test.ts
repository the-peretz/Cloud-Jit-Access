import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/ApiError";
import { isInvalidGrant } from "./oauthClient";
import {
  buildAuthorizeUrl,
  createPkcePair,
  exchangeCode,
  refreshTokens,
  revokeTokens,
} from "./oauthClient";

const API = "https://api.test";

function transport() {
  return { postForm: vi.fn().mockResolvedValue({}) };
}

describe("createPkcePair", () => {
  it("produces a base64url verifier and a matching S256 challenge", async () => {
    const { verifier, challenge } = await createPkcePair();

    // RFC 7636: unpadded base64url, 43-128 chars.
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // Recompute independently: the challenge must be S256(verifier), not the
    // verifier itself. A "plain" challenge is the exact downgrade PKCE exists
    // to prevent, and our AS rejects it -- but a client that produced one
    // would fail only at redemption, with no local signal.
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const expected = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    expect(challenge).toBe(expected);
  });

  it("is different on every call", async () => {
    const a = await createPkcePair();
    const b = await createPkcePair();

    expect(a.verifier).not.toBe(b.verifier);
  });
});

describe("buildAuthorizeUrl", () => {
  const base = {
    apiBaseUrl: API,
    clientId: "spa-console",
    redirectUri: "https://app.test/auth/callback",
    state: "state-123",
    challenge: "c".repeat(43),
  };

  it("targets OUR authorization endpoint, never the identity provider", () => {
    const url = new URL(buildAuthorizeUrl(base));

    expect(url.origin).toBe(API);
    expect(url.pathname).toBe("/oauth/authorize");
  });

  it("requests an authorization CODE with S256 -- never an implicit token", () => {
    const url = new URL(buildAuthorizeUrl(base));

    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toBe(base.challenge);
    // The implicit flow is what PKCE replaces; a token ever appearing in a URL
    // fragment is the failure this asserts against.
    expect(url.searchParams.get("response_type")).not.toContain("token");
  });

  it("carries the client id, redirect uri and state", () => {
    const url = new URL(buildAuthorizeUrl(base));

    expect(url.searchParams.get("client_id")).toBe("spa-console");
    expect(url.searchParams.get("redirect_uri")).toBe(base.redirectUri);
    expect(url.searchParams.get("state")).toBe("state-123");
  });

  it("never carries the verifier", () => {
    const url = buildAuthorizeUrl(base);

    expect(url).not.toContain("code_verifier");
  });
});

describe("exchangeCode", () => {
  it("posts the authorization_code grant with the verifier", async () => {
    const t = transport();

    await exchangeCode(t, {
      clientId: "spa-console",
      code: "flow.secret",
      verifier: "v".repeat(43),
      redirectUri: "https://app.test/auth/callback",
    });

    expect(t.postForm).toHaveBeenCalledWith("/oauth/token", {
      grant_type: "authorization_code",
      client_id: "spa-console",
      code: "flow.secret",
      code_verifier: "v".repeat(43),
      redirect_uri: "https://app.test/auth/callback",
    });
  });
});

describe("refreshTokens", () => {
  it("posts the refresh_token grant", async () => {
    const t = transport();

    await refreshTokens(t, { clientId: "spa-console", refreshToken: "mrt_a_b" });

    expect(t.postForm).toHaveBeenCalledWith(
      "/oauth/token",
      {
        grant_type: "refresh_token",
        client_id: "spa-console",
        refresh_token: "mrt_a_b",
      },
      undefined,
    );
  });
});

describe("revokeTokens", () => {
  it("posts the token to the revocation endpoint", async () => {
    const t = transport();

    await revokeTokens(t, { clientId: "spa-console", token: "mrt_a_b" });

    expect(t.postForm).toHaveBeenCalledWith("/oauth/revoke", {
      client_id: "spa-console",
      token: "mrt_a_b",
    });
  });

  it("resolves even when the endpoint rejects", async () => {
    // Logout must always end the local session. A network failure or a 429
    // from the revoke endpoint cannot be allowed to leave the user staring at
    // a console they believe they signed out of.
    const t = { postForm: vi.fn().mockRejectedValue(new Error("offline")) };

    await expect(revokeTokens(t, { clientId: "spa-console", token: "x" })).resolves.toBeUndefined();
  });
});

describe("refreshTokens deadline options (F6)", () => {
  it("forwards the caller's timeout and signal to the transport unchanged", async () => {
    const t = transport();
    const signal = new AbortController().signal;
    await refreshTokens(t, { clientId: "spa", refreshToken: "mrt_1" }, { timeoutMs: 1_234, signal });
    expect(t.postForm).toHaveBeenCalledWith(
      "/oauth/token",
      { grant_type: "refresh_token", client_id: "spa", refresh_token: "mrt_1" },
      { timeoutMs: 1_234, signal },
    );
  });
});

describe("isInvalidGrant", () => {
  it("is true only for a 400 invalid_grant from the token endpoint", () => {
    const definitive = new ApiError({ code: "http_400", message: "x", requestId: null, status: 400, oauthError: "invalid_grant" });
    expect(isInvalidGrant(definitive)).toBe(true);
  });

  it("is false for invalid_grant on any other status", () => {
    const notA400 = new ApiError({ code: "http_401", message: "x", requestId: null, status: 401, oauthError: "invalid_grant" });
    expect(isInvalidGrant(notA400)).toBe(false);
  });

  it.each([
    ["a request timeout", new ApiError({ code: "request_timeout", message: "x", requestId: null, status: 0 })],
    ["a 503", new ApiError({ code: "http_503", message: "x", requestId: null, status: 503 })],
    ["a 429 temporarily_unavailable", new ApiError({ code: "http_429", message: "x", requestId: null, status: 429, oauthError: "temporarily_unavailable" })],
    ["a network TypeError", new TypeError("Failed to fetch")],
  ])("is false for %s", (_label, error) => {
    expect(isInvalidGrant(error)).toBe(false);
  });
});
