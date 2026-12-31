import { readFileSync } from "node:fs";
import { join } from "node:path";
import { useState } from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiProvider, useApi } from "../api/ApiProvider";
import { AuthProvider } from "./AuthProvider";
import { useAuth } from "./useAuth";
import { RETURN_TO_KEY } from "./returnTo";
import type { AppConfig } from "../config/runtime";
import type { FormTransport } from "./oauthClient";

const AUTH_PROVIDER_SRC = join(__dirname, "AuthProvider.tsx");

const CONFIG: AppConfig = {
  apiBaseUrl: "https://api.test",
  oauth: { clientId: "spa-console" },
  environment: "test",
  allowTestTokenInjection: false,
};

const REFRESH_KEY = "cloud-access:rt";
const PKCE_KEY = "cloud-access:pkce";

/**
 * `window.localStorage` is UNDEFINED in this jsdom environment, and the
 * refresh token now lives there behind sessionStore's idle cap — so the suite
 * installs a real working double. Tests assert against the STAMPED payload,
 * not a bare string.
 */
function installLocalStorage(): Map<string, string> {
  const store = new Map<string, string>();
  Object.defineProperty(window, "localStorage", {
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
      clear: () => store.clear(),
    },
    configurable: true,
    writable: true,
  });
  return store;
}

/** The token inside the stamped payload, or null. Mirrors sessionStore's read. */
function storedRefreshToken(): string | null {
  const raw = window.localStorage.getItem(REFRESH_KEY);
  if (raw === null) return null;
  return (JSON.parse(raw) as { token: string }).token;
}

/** Persists `token` the way sessionStore does, with a live (future) stamp. */
function seedStoredSession(token: string): void {
  window.localStorage.setItem(
    REFRESH_KEY,
    JSON.stringify({ token, expiresAt: Date.now() + 60 * 60 * 1000 }),
  );
}

/** A double for the `postForm`-shaped transport the provider drives all HTTP through. */
function fakeTransport(impl?: (path: string, fields: Record<string, string>) => unknown): FormTransport {
  return {
    postForm: vi.fn(async (path: string, fields: Record<string, string>) => {
      if (impl) return impl(path, fields);
      throw new Error(`fakeTransport: no stub for ${path}`);
    }) as unknown as FormTransport["postForm"],
  };
}

function tokenResponse(overrides: Partial<{
  access_token: string; refresh_token: string; token_type: string; expires_in: number;
}> = {}) {
  return {
    access_token: "ACCESS-SENTINEL",
    refresh_token: "REFRESH-SENTINEL",
    token_type: "Bearer",
    expires_in: 3600,
    ...overrides,
  };
}

function Probe() {
  const { status, accessToken, signIn } = useAuth();
  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="token">{accessToken ?? "none"}</span>
      <button onClick={() => void signIn()}>go</button>
    </div>
  );
}

/** Exposes signOut so the revoke path can be driven from a test. */
function SignOutProbe() {
  const { status, signOut } = useAuth();
  return (
    <div>
      <span data-testid="status">{status}</span>
      <button onClick={() => void signOut()}>out</button>
    </div>
  );
}

/** Drives completeSignIn the way CallbackPage does, exposing its outcome. */
function CallbackProbe({ search }: { search: string }) {
  const { completeSignIn, status } = useAuth();
  const [returnTo, setReturnTo] = useState<string | null>(null);
  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="returnTo">{returnTo ?? "none"}</span>
      <button
        onClick={() =>
          void completeSignIn(search).then((result) => {
            if (result.ok) setReturnTo(result.returnTo);
          })
        }
      >
        complete
      </button>
    </div>
  );
}

let assignSpy: ReturnType<typeof vi.fn>;
const originalAssign = window.location.assign.bind(window.location);

beforeEach(() => {
  window.sessionStorage.clear();
  installLocalStorage();
  assignSpy = vi.fn();
  // jsdom's `window.location.assign` is not a configurable own property, so
  // `vi.spyOn` cannot redefine it directly — replace `window.location` itself
  // with a stub carrying every real property plus a mockable `assign`.
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, assign: assignSpy },
  });
});

afterEach(() => {
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, assign: originalAssign },
  });
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

describe("AuthProvider", () => {
  it("useAuth throws a clear error outside the provider", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(() => render(<Probe />)).toThrow(/useAuth must be used within AuthProvider/);
    spy.mockRestore();
  });

  // 1. signIn navigates to OUR /oauth/authorize with response_type=code and
  //    code_challenge_method=S256 — never an implicit/token response type.
  //    (PKCE-not-implicit invariant.)
  it("signIn navigates to our own /oauth/authorize with an authorization-code, S256 request", async () => {
    const transport = fakeTransport();
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));

    await userEvent.click(screen.getByRole("button", { name: "go" }));
    await waitFor(() => expect(assignSpy).toHaveBeenCalled());

    const url = new URL(assignSpy.mock.calls[0]![0] as string);
    expect(url.origin + url.pathname).toBe("https://api.test/oauth/authorize");
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("client_id")).toBe("spa-console");
  });

  // 2. signIn writes verifier+state to sessionStorage and the verifier NEVER
  //    appears in the navigated URL. (Storage-split invariant, first half.)
  it("stores the PKCE verifier and state in sessionStorage, never in the navigated URL", async () => {
    const transport = fakeTransport();
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));

    await userEvent.click(screen.getByRole("button", { name: "go" }));
    await waitFor(() => expect(assignSpy).toHaveBeenCalled());

    const stored = window.sessionStorage.getItem(PKCE_KEY);
    expect(stored).not.toBeNull();
    const { verifier, state } = JSON.parse(stored!) as { verifier: string; state: string };
    expect(verifier.length).toBeGreaterThan(0);
    expect(state.length).toBeGreaterThan(0);

    const navigatedUrl = assignSpy.mock.calls[0]![0] as string;
    expect(navigatedUrl).not.toContain(verifier);
    // The digest (challenge), not the verifier, is what travels.
    const url = new URL(navigatedUrl);
    expect(url.searchParams.get("state")).toBe(state);
    expect(url.searchParams.get("code_challenge")).not.toBe(verifier);
  });

  // 3. An adopted session keeps the access token in React state only — it is
  //    never written to sessionStorage or localStorage. (Storage split, second
  //    half; assert both stores are free of the access token string.)
  it("keeps the access token in React state only, never in sessionStorage or localStorage", async () => {
    const transport = fakeTransport(() => tokenResponse());
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));
    render(
      <AuthProvider config={CONFIG} transport={transport}><CallbackProbe search="?code=abc&state=s" /></AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));

    // SUPERSEDES the former `.localStorage` source grep. That grep was a PROXY
    // for the real rule — "the access token never reaches storage" — and it
    // held only while the provider had no legitimate reason to touch
    // localStorage. The refresh token now lives there behind a 1h idle cap, so
    // the proxy is replaced by assertions on the property itself, scanning
    // BOTH stores. This is a WIDER guard, not a weaker one: it additionally
    // pins that the persisted payload is capped.
    const persistedDump = window.localStorage.getItem(REFRESH_KEY) ?? "";
    const sessionDump = JSON.stringify(window.sessionStorage);

    // Liveness check FIRST: prove the scan actually sees storage contents at
    // all, the same "a scan over zero files proves nothing" doctrine
    // readonly-guard.test.ts enforces on itself. Without this, an empty/broken
    // dump would make the assertions below pass vacuously.
    expect(persistedDump).toContain("REFRESH-SENTINEL");

    // The invariant the old grep existed to protect: the access token is in
    // React state ONLY, in NEITHER store.
    expect(persistedDump).not.toContain("ACCESS-SENTINEL");
    expect(sessionDump).not.toContain("ACCESS-SENTINEL");

    // New, and the reason persisting the refresh token is acceptable at all:
    // what lands in localStorage is capped, never a bare token.
    const payload = JSON.parse(persistedDump) as { token: string; expiresAt: number };
    expect(typeof payload.expiresAt).toBe("number");
    expect(payload.expiresAt).toBeGreaterThan(Date.now());

    // The provider must not reach for storage directly: every persisted read
    // and write goes through sessionStore, which is where the cap is enforced.
    // A direct `.localStorage` call in this file would bypass it.
    const providerSrc = readFileSync(AUTH_PROVIDER_SRC, "utf8");
    expect(providerSrc).not.toContain(".localStorage");
  });

  // 4. The refresh token IS in sessionStorage after adoption, so a reload can
  //    restore. (Storage split, third half.)
  it("stores the refresh token in sessionStorage after adoption, so a reload can restore", async () => {
    const transport = fakeTransport(() => tokenResponse());
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));
    render(
      <AuthProvider config={CONFIG} transport={transport}><CallbackProbe search="?code=abc&state=s" /></AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));

    // The token is persisted (so a reopened tab restores) AND carries a future
    // expiry stamp. The stamp is the cap; a bare token would be an uncapped
    // 30-day session.
    expect(storedRefreshToken()).toBe("REFRESH-SENTINEL");
    const payload = JSON.parse(window.localStorage.getItem(REFRESH_KEY) as string) as {
      expiresAt: number;
    };
    expect(payload.expiresAt).toBeGreaterThan(Date.now());
    expect(payload.expiresAt).toBeLessThanOrEqual(Date.now() + 60 * 60 * 1000);
    // Nothing about the session is left in sessionStorage: a per-tab entry is
    // what made every new tab re-authenticate.
    expect(window.sessionStorage.getItem(REFRESH_KEY)).toBeNull();
  });

  // 5. Boot with a stored refresh token calls the refresh grant and lands
  //    "authenticated".
  it("boots authenticated when a stored refresh token exchanges successfully", async () => {
    seedStoredSession("stored-rt");
    const transport = fakeTransport((path, fields) => {
      expect(path).toBe("/oauth/token");
      expect(fields.grant_type).toBe("refresh_token");
      expect(fields.refresh_token).toBe("stored-rt");
      return tokenResponse();
    });
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    expect(screen.getByTestId("token")).toHaveTextContent("ACCESS-SENTINEL");
  });

  // 5b. THE CAP. A persisted session past its idle deadline is not adopted:
  //     boot lands "unauthenticated" and makes NO network call, because
  //     sessionStore drops the entry before the provider ever sees it. This is
  //     the test that keeps "1 hour" honest — without it, a regression to an
  //     uncapped 30-day session would pass every other test in this file.
  it("boots unauthenticated, without a network call, when the stored session is past its idle cap", async () => {
    window.localStorage.setItem(
      REFRESH_KEY,
      JSON.stringify({ token: "expired-rt", expiresAt: Date.now() - 1 }),
    );
    const transport = fakeTransport();
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);

    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));
    // Not merely rejected — never sent. An expired session must not spend a
    // refresh round trip.
    expect(transport.postForm).not.toHaveBeenCalled();
    // And the dead entry is gone, so a later read cannot pick it up.
    expect(window.localStorage.getItem(REFRESH_KEY)).toBeNull();
  });

  // 5c. A session persisted in ANOTHER TAB restores here without a JumpCloud
  //     bounce. This is the user-visible bug being fixed: previously the
  //     refresh token was per-tab, so a second tab (or a reopened one) always
  //     re-authenticated even with a live session.
  it("restores a session persisted by another tab, with no re-authentication", async () => {
    seedStoredSession("rt-from-another-tab");
    const transport = fakeTransport((path, fields) => {
      expect(path).toBe("/oauth/token");
      expect(fields.grant_type).toBe("refresh_token");
      expect(fields.refresh_token).toBe("rt-from-another-tab");
      return tokenResponse();
    });
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);

    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    // The redirect to JumpCloud is what the user was complaining about.
    expect(assignSpy).not.toHaveBeenCalled();
  });

  // 5d. Signing out past the idle cap still revokes SERVER-SIDE. `loadSession`
  //     returns null once the cap has passed, so without the access-token
  //     fallback nothing would be revoked and the family would outlive the
  //     user's sign-out by up to its 30-day ceiling. /oauth/revoke accepts an
  //     access token for exactly this case.
  it("revokes with the access token when the stored session is past its idle cap", async () => {
    seedStoredSession("live-rt");
    const calls: Array<Record<string, string>> = [];
    const transport = fakeTransport((path, fields) => {
      calls.push({ path, ...fields });
      if (path === "/oauth/token") return tokenResponse();
      return {};
    });
    render(<AuthProvider config={CONFIG} transport={transport}><SignOutProbe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));

    // The cap lapses while the tab sits open; the in-memory access token lives on.
    window.localStorage.removeItem(REFRESH_KEY);
    await userEvent.click(screen.getByRole("button", { name: "out" }));

    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));
    const revoke = calls.find((c) => c.path === "/oauth/revoke");
    expect(revoke).toBeDefined();
    expect(revoke?.token).toBe("ACCESS-SENTINEL");
  });

  // 6. Boot with NO stored refresh token lands "unauthenticated" without
  //    calling the network.
  it("boots unauthenticated with no network call when no refresh token is stored", async () => {
    const transport = fakeTransport();
    render(<AuthProvider config={CONFIG} transport={transport}><Probe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));
    expect(transport.postForm).not.toHaveBeenCalled();
  });

  it("does not clobber an already-authenticated session when a stale boot refresh settles later", async () => {
    seedStoredSession("stale-rt");
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));

    let rejectBootRefresh!: (error: Error) => void;
    const bootRefresh = new Promise<never>((_resolve, reject) => {
      rejectBootRefresh = reject;
    });

    const transport = fakeTransport((_path, fields) => {
      if (fields.grant_type === "refresh_token") return bootRefresh;
      if (fields.grant_type === "authorization_code") return tokenResponse({ refresh_token: "fresh-rt" });
      throw new Error(`unexpected grant_type in test: ${fields.grant_type}`);
    });

    render(
      <AuthProvider config={CONFIG} transport={transport}><CallbackProbe search="?code=abc&state=s" /></AuthProvider>,
    );

    // Let the boot effect's refresh attempt start before the interactive
    // callback resolves, so ordering isn't left to chance.
    await waitFor(() => expect(transport.postForm).toHaveBeenCalledWith(
      "/oauth/token",
      expect.objectContaining({ grant_type: "refresh_token" }),
      undefined,
    ));

    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    expect(storedRefreshToken()).toBe("fresh-rt");

    await act(async () => {
      rejectBootRefresh(new Error("invalid_grant"));
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByTestId("status")).toHaveTextContent("authenticated");
    // The fresh token from the real sign-in must survive the stale rejection.
    expect(storedRefreshToken()).toBe("fresh-rt");
  });

  // 7b. The MIRROR direction of the race above: completeSignIn FAILS (spent or
  //     invalid code) and settles "error" while a stored-refresh-token boot
  //     restore is still in flight. When that boot refresh later rejects too,
  //     it must not clobber "error" with "unauthenticated" — that is
  //     failure-mode 1 from the pre-migration provider's boot-vs-callback
  //     comment, verbatim: a plain (non-functional) status write here would
  //     land last and strand the callback on "Completing sign-in…" forever,
  //     even though the error surface should be showing.
  it("does not clobber an already-errored callback when a stale boot refresh rejects too", async () => {
    seedStoredSession("stale-rt");
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "expected", returnTo: "/" }));
    window.sessionStorage.setItem(RETURN_TO_KEY, "/stale-pre-existing");

    let rejectBootRefresh!: (error: Error) => void;
    const bootRefresh = new Promise<never>((_resolve, reject) => {
      rejectBootRefresh = reject;
    });

    const transport = fakeTransport((_path, fields) => {
      if (fields.grant_type === "refresh_token") return bootRefresh;
      throw new Error(`unexpected grant_type in test: ${fields.grant_type}`);
    });

    render(
      // Mismatched state -> completeSignIn fails the anti-CSRF check WITHOUT
      // ever calling the transport, settling "error" independently of the
      // boot refresh's outcome.
      <AuthProvider config={CONFIG} transport={transport}>
        <CallbackProbe search="?code=abc&state=WRONG" />
      </AuthProvider>,
    );

    // Let the boot effect's refresh attempt start before the interactive
    // callback resolves, so ordering isn't left to chance.
    await waitFor(() => expect(transport.postForm).toHaveBeenCalledWith(
      "/oauth/token",
      expect.objectContaining({ grant_type: "refresh_token" }),
      undefined,
    ));

    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("error"));

    await act(async () => {
      rejectBootRefresh(new Error("invalid_grant"));
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByTestId("status")).toHaveTextContent("error");
    // The failed exchange must leave a pre-existing RETURN_TO_KEY untouched —
    // it never got far enough to write a new one, and neither should the
    // boot refresh's own rejection.
    expect(window.sessionStorage.getItem(RETURN_TO_KEY)).toBe("/stale-pre-existing");
  });

  // 8. completeSignIn with a MISMATCHED state returns {ok:false} and never
  //    calls the token endpoint. (Anti-CSRF invariant.)
  it("rejects a mismatched state and never calls the token endpoint", async () => {
    const transport = fakeTransport();
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "expected", returnTo: "/" }));
    render(
      <AuthProvider config={CONFIG} transport={transport}>
        <CallbackProbe search="?code=abc&state=WRONG" />
      </AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("error"));
    expect(transport.postForm).not.toHaveBeenCalled();
  });

  // 9. completeSignIn with no pending PKCE entry returns {ok:false}.
  it("fails when there is no pending PKCE entry", async () => {
    const transport = fakeTransport();
    render(
      <AuthProvider config={CONFIG} transport={transport}>
        <CallbackProbe search="?code=abc&state=s" />
      </AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("error"));
    expect(transport.postForm).not.toHaveBeenCalled();
  });

  // 10. completeSignIn validates returnTo through safeReturnTo — plant
  //     "//evil.com" as the pending returnTo and assert the result is "/".
  //     (Open-redirect guard invariant.)
  it("sanitises a hostile pending returnTo through safeReturnTo", async () => {
    const transport = fakeTransport(() => tokenResponse());
    window.sessionStorage.setItem(
      PKCE_KEY,
      JSON.stringify({ verifier: "v", state: "s", returnTo: "//evil.com" }),
    );
    render(
      <AuthProvider config={CONFIG} transport={transport}>
        <CallbackProbe search="?code=abc&state=s" />
      </AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    // Assert the RETURNED value, not merely the storage side effect — a
    // provider that sanitised the storage write but still returned the raw
    // "//evil.com" would pass a storage-only check (CallbackPage navigates on
    // the returned value, per returnTo.ts's docstring).
    await waitFor(() => expect(screen.getByTestId("returnTo")).toHaveTextContent("/"));
    // A same-origin ("/") result writes nothing extra to RETURN_TO_KEY.
    expect(window.sessionStorage.getItem(RETURN_TO_KEY)).toBeNull();
  });

  // 11. signOut posts to /oauth/revoke AND clears both sessionStorage keys.
  it("signOut posts to /oauth/revoke and clears both sessionStorage keys", async () => {
    const transport = fakeTransport(() => tokenResponse());
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));

    function Combo() {
      const { status, signOut, completeSignIn } = useAuth();
      return (
        <div>
          <span data-testid="status">{status}</span>
          <button onClick={() => void completeSignIn("?code=abc&state=s")}>complete</button>
          <button onClick={() => void signOut()}>signout</button>
        </div>
      );
    }
    render(<AuthProvider config={CONFIG} transport={transport}><Combo /></AuthProvider>);
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    expect(storedRefreshToken()).toBe("REFRESH-SENTINEL");
    // completeSignIn already consumed the PKCE entry, so re-seed ONE here —
    // otherwise the trailing PKCE_KEY assertion below would pass vacuously
    // (it would already be null before signOut ever ran) and clearSession's
    // removal of it would never actually be exercised.
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v2", state: "s2", returnTo: "/" }));

    await userEvent.click(screen.getByRole("button", { name: "signout" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));

    expect(transport.postForm).toHaveBeenCalledWith(
      "/oauth/revoke",
      expect.objectContaining({ token: "REFRESH-SENTINEL", client_id: "spa-console" }),
    );
    expect(storedRefreshToken()).toBeNull();
    expect(window.sessionStorage.getItem(PKCE_KEY)).toBeNull();
  });

  // 12. signOut clears local state even when revoke rejects. (Logout must always
  //     end the local session.)
  it("signOut clears local state even when the revoke call rejects", async () => {
    const transport: FormTransport = {
      postForm: vi.fn(async (path: string, fields: Record<string, string>) => {
        if (fields.grant_type === "authorization_code") return tokenResponse();
        if (path === "/oauth/revoke") throw new Error("network down");
        throw new Error(`unexpected call: ${path}`);
      }) as unknown as FormTransport["postForm"],
    };
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));

    function Combo() {
      const { status, accessToken, signOut, completeSignIn } = useAuth();
      return (
        <div>
          <span data-testid="status">{status}</span>
          <span data-testid="token">{accessToken ?? "none"}</span>
          <button onClick={() => void completeSignIn("?code=abc&state=s")}>complete</button>
          <button onClick={() => void signOut()}>signout</button>
        </div>
      );
    }
    render(<AuthProvider config={CONFIG} transport={transport}><Combo /></AuthProvider>);
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));

    await userEvent.click(screen.getByRole("button", { name: "signout" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));
    expect(screen.getByTestId("token")).toHaveTextContent("none");
    expect(storedRefreshToken()).toBeNull();
    expect(window.sessionStorage.getItem(PKCE_KEY)).toBeNull();
  });
});

describe("an open tab whose stored session is gone", () => {
  function RequestProbe() {
    const api = useApi();
    const { status } = useAuth();
    return (
      <div>
        <span data-testid="status">{status}</span>
        <button onClick={() => void api.getMe().catch(() => {})}>request</button>
      </div>
    );
  }

  /** Signs in from a stored session and records every Authorization header sent. */
  async function openTab() {
    const sent: Array<string | null> = [];
    vi.spyOn(window, "fetch").mockImplementation(async (_url, init) => {
      sent.push(new Headers(init?.headers).get("authorization"));
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    });
    const transport = fakeTransport(() => tokenResponse());
    function App() {
      const { status } = useAuth();
      // As RequireAuth does, but keeping the button mounted for a second click.
      return (
        <ApiProvider config={CONFIG}>
          <RequestProbe />
          <span>{status}</span>
        </ApiProvider>
      );
    }
    render(<AuthProvider config={CONFIG} transport={transport}><App /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    return sent;
  }

  const click = () => userEvent.click(screen.getByRole("button", { name: "request" }));

  it.each([
    ["the idle cap ran out", () => window.localStorage.setItem("cloud-access:rt-idle", String(Date.now() - 1))],
    ["another tab signed out", () => window.localStorage.removeItem(REFRESH_KEY)],
  ])("drops the token and asks for a new sign-in when %s", async (_name, lose) => {
    seedStoredSession("live-rt");
    const sent = await openTab();
    await click();
    expect(sent).toEqual(["Bearer ACCESS-SENTINEL"]);

    lose();
    await click();
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("unauthenticated"));
    await click();
    expect(sent.slice(1)).toEqual([null, null]);
  });

  it("keeps the token when another tab has rotated the stored session", async () => {
    seedStoredSession("live-rt");
    const sent = await openTab();
    seedStoredSession("rotated-elsewhere");
    await click();
    expect(sent).toEqual(["Bearer ACCESS-SENTINEL"]);
    expect(screen.getByTestId("status")).toHaveTextContent("authenticated");
  });

  it("keeps the in-memory session when storage never held it", async () => {
    Object.defineProperty(window, "localStorage", { configurable: true, writable: true, value: undefined });
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));
    const sent: Array<string | null> = [];
    vi.spyOn(window, "fetch").mockImplementation(async (_url, init) => {
      sent.push(new Headers(init?.headers).get("authorization"));
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    });
    function App() {
      return (
        <ApiProvider config={CONFIG}>
          <CallbackProbe search="?code=c&state=s" />
          <RequestOnly />
        </ApiProvider>
      );
    }
    function RequestOnly() {
      const api = useApi();
      return <button onClick={() => void api.getMe().catch(() => {})}>request</button>;
    }
    render(<AuthProvider config={CONFIG} transport={fakeTransport(() => tokenResponse())}><App /></AuthProvider>);
    await userEvent.click(screen.getByRole("button", { name: "complete" }));
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("authenticated"));
    await click();
    expect(sent).toEqual(["Bearer ACCESS-SENTINEL"]);
    expect(screen.getByTestId("status")).toHaveTextContent("authenticated");
  });
});
