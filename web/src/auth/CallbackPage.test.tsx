import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { StrictMode } from "react";
import { CallbackPage } from "./CallbackPage";
import { AuthProvider } from "./AuthProvider";
import { AuthContext } from "./useAuth";
import type { AuthContextValue } from "./useAuth";
import type { AppConfig } from "../config/runtime";
import { RETURN_TO_KEY } from "./returnTo";
import type { FormTransport } from "./oauthClient";

const navigate = vi.fn();
vi.mock("react-router", async () => {
  const actual = await vi.importActual<typeof import("react-router")>("react-router");
  return { ...actual, useNavigate: () => navigate };
});

function renderCallback(value: Partial<AuthContextValue>, strict = false) {
  const full: AuthContextValue = {
    status: "initializing", accessToken: null, error: null,
    signIn: vi.fn(), signOut: vi.fn(), endIfSessionGone: () => false, completeSignIn: vi.fn().mockResolvedValue({ ok: true, returnTo: "/" }),
    ...value,
  };
  const tree = (
    <AuthContext.Provider value={full}>
      <MemoryRouter>
        <CallbackPage />
      </MemoryRouter>
    </AuthContext.Provider>
  );
  render(strict ? <StrictMode>{tree}</StrictMode> : tree);
  return full;
}

beforeEach(() => {
  navigate.mockClear();
  window.sessionStorage.removeItem(RETURN_TO_KEY);
});

describe("CallbackPage", () => {
  it("exchanges the authorization code exactly once under StrictMode", async () => {
    // React 18 StrictMode double-invokes effects in development, and a second
    // exchange of a consumed code fails. The `started` ref is what prevents it.
    const completeSignIn = vi.fn().mockResolvedValue({ ok: true, returnTo: "/" });
    renderCallback({ completeSignIn, status: "authenticated" }, true);
    await waitFor(() => expect(navigate).toHaveBeenCalled());
    expect(completeSignIn).toHaveBeenCalledTimes(1);
  });

  it("navigates to a stored same-origin returnTo and clears the key", async () => {
    window.sessionStorage.setItem(RETURN_TO_KEY, "/requests?status=pending");
    renderCallback({ status: "authenticated" });
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/requests?status=pending", { replace: true }),
    );
    expect(window.sessionStorage.getItem(RETURN_TO_KEY)).toBeNull();
  });

  it.each([
    ["//evil.com/x"],
    ["/\\evil.com"],
    ["https://evil.com"],
    ["javascript:alert(1)"],
    ["\\\\/evil.com"],
  ])("refuses to navigate off-origin for %s", async (hostile) => {
    // Validation happens at CONSUME time, so a value planted in storage by any
    // future producer (e.g. a ?returnTo= query param) is still checked here.
    window.sessionStorage.setItem(RETURN_TO_KEY, hostile);
    renderCallback({ status: "authenticated" });
    await waitFor(() => expect(navigate).toHaveBeenCalled());
    expect(navigate).toHaveBeenCalledWith("/", { replace: true });
  });

  it("falls back to / when no returnTo was stored", async () => {
    renderCallback({ status: "authenticated" });
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/", { replace: true }));
  });

  it("shows the error surface when auth already errored", async () => {
    renderCallback({ status: "error", error: new Error("invalid_grant") });
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_grant");
    expect(screen.getByText("Sign-in failed")).toBeInTheDocument();
  });

  it("shows a busy message while the exchange is in flight", () => {
    renderCallback({ status: "initializing" });
    expect(screen.getByRole("status")).toHaveTextContent(/completing sign-in/i);
  });
});

/**
 * These drive the REAL AuthProvider, not a hand-built context value. Injecting
 * `status: "error"` at mount never exercises the ordering that actually breaks:
 * `setStatus("error")` happens outside a React event handler, so the re-render is
 * scheduled as a macrotask while CallbackPage's `.then()` runs as a microtask.
 * Any success/failure signal read from React state or a ref is therefore still
 * stale at the moment the navigate decision is made — the outcome has to travel
 * on the promise itself.
 *
 * `window.location.search` is what CallbackPage now hands to `completeSignIn`,
 * so each case seeds a real `?code=...&state=...` via `window.history.pushState`
 * BEFORE rendering. The seeded `state` must equal the PKCE entry's `state` —
 * otherwise `completeSignIn` fails the anti-CSRF check before ever reaching the
 * transport, and a "does NOT navigate on failure" case would pass for the wrong
 * reason.
 */
describe("CallbackPage + real AuthProvider (integration)", () => {
  const CONFIG: AppConfig = {
    apiBaseUrl: "https://api.test",
    oauth: { clientId: "cid" },
    environment: "test",
    allowTestTokenInjection: false,
  };
  const PKCE_KEY = "cloud-access:pkce";

  function seedCallbackUrl(state: string, extra: Record<string, string> = {}) {
    const params = new URLSearchParams({ code: "auth-code-1", state, ...extra });
    window.history.pushState({}, "", `/auth/callback?${params.toString()}`);
  }

  function seedPending(state: string, returnTo?: string) {
    window.sessionStorage.setItem(
      PKCE_KEY,
      JSON.stringify({ verifier: "verifier-1", state, returnTo }),
    );
  }

  function renderReal(transport: FormTransport) {
    render(
      <AuthProvider config={CONFIG} transport={transport}>
        <MemoryRouter>
          <CallbackPage />
        </MemoryRouter>
      </AuthProvider>,
    );
  }

  afterEach(() => {
    window.sessionStorage.removeItem(PKCE_KEY);
    window.history.pushState({}, "", "/");
  });

  it("does NOT navigate when the code exchange fails, and shows the error", async () => {
    seedPending("state-1");
    seedCallbackUrl("state-1");
    const transport: FormTransport = {
      postForm: vi.fn().mockRejectedValue(new Error("invalid_grant")) as unknown as FormTransport["postForm"],
    };
    renderReal(transport);
    expect(await screen.findByText("Sign-in failed")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("invalid_grant");
    expect(navigate).not.toHaveBeenCalled();
  });

  it("navigates to the validated returnTo when the exchange succeeds", async () => {
    seedPending("state-2", "/requests?status=pending");
    seedCallbackUrl("state-2");
    const transport: FormTransport = {
      postForm: vi.fn().mockResolvedValue({
        access_token: "at-1", refresh_token: "rt-1", token_type: "Bearer", expires_in: 3600,
      }) as unknown as FormTransport["postForm"],
    };
    renderReal(transport);
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/requests?status=pending", { replace: true }),
    );
  });

  it("sanitises a hostile returnTo that survived into the pending PKCE entry", async () => {
    seedPending("state-3", "/\t//evil.com");
    seedCallbackUrl("state-3");
    const transport: FormTransport = {
      postForm: vi.fn().mockResolvedValue({
        access_token: "at-1", refresh_token: "rt-1", token_type: "Bearer", expires_in: 3600,
      }) as unknown as FormTransport["postForm"],
    };
    renderReal(transport);
    await waitFor(() => expect(navigate).toHaveBeenCalled());
    expect(navigate).toHaveBeenCalledWith("/", { replace: true });
  });
});
