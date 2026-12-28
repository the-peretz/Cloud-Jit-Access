// web/src/__tests__/routes.test.tsx
//
// Guards the COMPOSED route tree by mounting the real <App>.
//
// App.tsx nests <Routes> two levels deep with absolute descendant paths under
// `path="/*"`, which is a well-known react-router footgun. Every other test in
// this suite renders page components directly, so a "tidy-up" that converted
// these to relative paths — breaking /auth/callback and with it sign-in
// entirely — would leave the whole suite green and only fail on deploy.
//
// These tests mount App itself and assert each route resolves to the right
// surface. The console spies are the load-bearing part: react-router reports a
// nested-Routes misconfiguration as a warning, not a thrown error, so a route
// can silently resolve to the wrong element while still rendering something.
import { render, screen, waitFor } from "@testing-library/react";
import App from "../App";
import type { AppConfig } from "../config/runtime";
import { server } from "../mocks/server";
import { setMockIdentity } from "../mocks/handlers";
import { ME_USER, ME_USER_SANDBOX, ME_ADMIN_SANDBOX } from "../mocks/data";

const CONFIG: AppConfig = {
  apiBaseUrl: "https://api.test",
  oauth: { clientId: "cid" },
  environment: "test",
  allowTestTokenInjection: false,
};

const REFRESH_KEY = "cloud-access:rt";

// --- our own AS's transport double ------------------------------------------
// AuthProvider talks to the AS exclusively through `postForm` (never a bare
// `fetch`), so mocking module-level `fetch` here would prove nothing about
// this route tree; the transport is swapped in directly via the `transport`
// prop App forwards to AuthProvider.
const postForm = vi.fn();

vi.mock("../auth/AuthProvider", async () => {
  const actual = await vi.importActual<typeof import("../auth/AuthProvider")>("../auth/AuthProvider");
  return {
    ...actual,
    AuthProvider: (props: React.ComponentProps<typeof actual.AuthProvider>) =>
      actual.AuthProvider({ ...props, transport: { postForm } }),
  };
});

/** BrowserRouter reads real history — App mounts no MemoryRouter of its own. */
function visit(path: string) {
  window.history.pushState({}, "", path);
  return render(<App config={CONFIG} />);
}

let warn: ReturnType<typeof vi.spyOn>;
let error: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.clearAllMocks();
  window.sessionStorage.clear();
  // The session is persisted in localStorage behind sessionStore's idle cap,
  // and jsdom leaves `window.localStorage` undefined — so install a double.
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
  postForm.mockRejectedValue(new Error("routes.test.tsx: no stub for this call"));
  warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  error = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  warn.mockRestore();
  error.mockRestore();
  window.sessionStorage.clear();
  window.history.pushState({}, "", "/");
});

/** Make the boot's refresh-token restore succeed, landing "authenticated". */
function signIn() {
  // Must match sessionStore's stamped shape: a bare token is rejected as
  // uncapped, which would leave every route test on the sign-in screen.
  window.localStorage.setItem(
    REFRESH_KEY,
    JSON.stringify({ token: "stored-rt", expiresAt: Date.now() + 60 * 60 * 1000 }),
  );
  postForm.mockImplementation(async (path: string, fields: Record<string, string>) => {
    if (path === "/oauth/token" && fields.grant_type === "refresh_token") {
      return { access_token: "tok-abc", refresh_token: "stored-rt", token_type: "Bearer", expires_in: 3600 };
    }
    throw new Error(`routes.test.tsx: unexpected postForm(${path})`);
  });
}

/**
 * A nested-<Routes> misconfiguration surfaces as a react-router console
 * warning, NOT an exception — so without this the route could resolve to the
 * wrong element and the assertion above it might still pass.
 */
function expectNoRouterComplaints() {
  expect(warn).not.toHaveBeenCalled();
  expect(error).not.toHaveBeenCalled();
}

describe("composed route tree", () => {
  it("routes /auth/callback to the code exchange, not the auth gate", async () => {
    // The single most breakage-prone route: it must run the exchange while
    // UNAUTHENTICATED. If RequireAuth ever swallows it, sign-in dead-ends.
    // No pending PKCE entry is seeded, so completeSignIn resolves {ok: false}
    // WITHOUT ever calling the transport — that failure-without-a-network-call
    // is itself proof the route resolved to CallbackPage (which always calls
    // completeSignIn on mount) rather than being swallowed by RequireAuth.
    visit("/auth/callback?code=c&state=s");
    await waitFor(() => expect(screen.getByText("Sign-in failed")).toBeInTheDocument());

    // And it ran WITHOUT the app shell — the callback is pre-authentication.
    expect(screen.queryByRole("navigation", { name: "Primary" })).not.toBeInTheDocument();
    expectNoRouterComplaints();
  });

  it("gates / behind auth when unauthenticated", async () => {
    visit("/");
    // Once the boot restore misses, RequireAuth settles on the sign-in surface.
    // The shell must never appear behind it.
    expect(await screen.findByRole("button", { name: /sign in/i })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { level: 1, name: "Your access" })).not.toBeInTheDocument();
    expectNoRouterComplaints();
  });

  it("renders an authenticated route inside the shell", async () => {
    signIn();
    visit("/requests");

    expect(await screen.findByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 1, name: "Requests" })).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content");
    expectNoRouterComplaints();
  });

  it("renders the deep request-detail route inside the shell", async () => {
    // A parameterised descendant path — the case most likely to break if the
    // nested <Routes> were flattened to relative paths.
    signIn();
    visit("/requests/req-123");

    // No MSW server is running here, so the detail fetch never resolves and the
    // page stays on its loading branch — whose <h1> is the generic "Request"
    // (the id only titles the page once the record actually loads). That the
    // heading renders at all is what proves the parameterised route mounted.
    expect(await screen.findByRole("heading", { level: 1, name: "Request" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /back to requests/i })).toBeInTheDocument();
    expectNoRouterComplaints();
  });

  it("renders the static MCP docs route inside the shell", async () => {
    // Worth its own case for a reason the other route tests cannot cover: this
    // is the only page that reads the app's CONFIG rather than its API, through
    // `useApiBaseUrl`. That hook throws outside a provider, so if the /mcp route
    // were ever mounted outside ApiProvider the page would crash rather than
    // merely render empty — and asserting the endpoint text proves the config
    // reached it, not just that the route resolved.
    signIn();
    visit("/mcp");

    expect(
      await screen.findByRole("heading", { level: 1, name: /use cloud access/i }),
    ).toBeInTheDocument();
    expect(screen.getAllByText(`${CONFIG.apiBaseUrl}/mcp`).length).toBeGreaterThan(0);
    expectNoRouterComplaints();
  });

  it("redirects an unknown authenticated path home", async () => {
    signIn();
    visit("/no-such-page");

    expect(await screen.findByRole("heading", { level: 1, name: "Your access" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/");
    expectNoRouterComplaints();
  });

  // The Sandbox routes sit behind `sandbox.visible` from /v1/me, so these need
  // a live identity. MSW is scoped to this block: the cases above deliberately
  // run with no server.
  describe("sandbox routes", () => {
    beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
    afterEach(() => {
      server.resetHandlers();
      setMockIdentity(ME_USER);
    });
    afterAll(() => server.close());

    const ROUTES = [
      ["/sandbox/request", "Request a sandbox", ME_USER_SANDBOX],
      ["/sandbox", "My sandbox", ME_USER_SANDBOX],
      ["/sandbox/admin", "All sandboxes", ME_ADMIN_SANDBOX],
    ] as const;

    it.each(ROUTES)("flag on: %s renders its page inside the shell", async (path, title, me) => {
      setMockIdentity(me);
      signIn();
      visit(path);

      expect(await screen.findByRole("heading", { level: 1, name: title })).toBeInTheDocument();
      expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
      expect(window.location.pathname).toBe(path);
      expectNoRouterComplaints();
    });

    it.each(ROUTES)("flag off: %s redirects home", async (path) => {
      setMockIdentity(ME_USER);
      signIn();
      visit(path);

      expect(await screen.findByRole("heading", { level: 1, name: "Your access" })).toBeInTheDocument();
      expect(window.location.pathname).toBe("/");
      expectNoRouterComplaints();
    });

    it("test_flag_off_sandbox_route_redirects_home", async () => {
      setMockIdentity(ME_USER);
      signIn();
      visit("/sandbox");

      expect(await screen.findByRole("heading", { level: 1, name: "Your access" })).toBeInTheDocument();
      expect(window.location.pathname).toBe("/");
      expect(screen.queryByRole("heading", { level: 1, name: "My sandbox" })).not.toBeInTheDocument();
      expectNoRouterComplaints();
    });
  });
});
