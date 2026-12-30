// web/src/test/render.tsx
//
// The shared render harness for component and page tests. It assembles the five
// providers a page needs — theme, router, auth, query cache, API client — so no
// test hand-rolls its own and drifts from how the app actually composes them.
import { render, type RenderResult } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthContext, type AuthContextValue } from "../auth/useAuth";
import { ApiTestProvider } from "../api/ApiProvider";
import { ApiClient } from "../api/client";
import { API_BASE } from "../mocks/handlers";
import { ThemeProvider } from "../theme/ThemeProvider";

/**
 * A signed-in auth context. `completeSignIn` resolves the discriminated
 * `CompleteSignInResult` the real provider returns — not void — so a component
 * branching on `result.ok` type-checks and behaves against this stub.
 */
export function makeAuth(overrides: Partial<AuthContextValue> = {}): AuthContextValue {
  return {
    status: "authenticated",
    accessToken: "test-token",
    error: null,
    signIn: async () => {},
    signOut: async () => {},
    completeSignIn: async () => ({ ok: true as const, returnTo: "/" }),
    endIfSessionGone: () => false,
    ...overrides,
  };
}

/** `renderApp`'s return value, widened with the `QueryClient` it built (or was handed). */
export interface RenderAppResult extends RenderResult {
  queryClient: QueryClient;
}

export function renderApp(
  ui: React.ReactNode,
  {
    route = "/",
    auth = makeAuth(),
    queryClient,
  }: { route?: string; auth?: AuthContextValue; queryClient?: QueryClient } = {},
): RenderAppResult {
  // retry:false keeps failure-path tests fast and deterministic — the app's own
  // retry policy lives in createQueryClient and is asserted separately.
  //
  // A caller MAY pass its own `queryClient` — needed by any test that wants to
  // inspect the cache (e.g. the MutationCache) AFTER the rendered tree
  // unmounts, since an unmount does not tear down a QueryClient built outside
  // React. Without this seam, every renderApp call gets a fresh, throwaway
  // client and nothing outside the component tree could ever observe what
  // that client's caches hold post-unmount.
  const client =
    queryClient ??
    new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: 0, refetchOnWindowFocus: false } },
    });
  const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => auth.accessToken });

  const result = render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[route]}>
        <AuthContext.Provider value={auth}>
          <QueryClientProvider client={client}>
            {/* Same origin the client was built with: a page that DISPLAYS the
                API origin (McpPage) and one that CALLS it must never disagree
                about what it is. */}
            <ApiTestProvider client={api} apiBaseUrl={API_BASE}>
              {ui}
            </ApiTestProvider>
          </QueryClientProvider>
        </AuthContext.Provider>
      </MemoryRouter>
    </ThemeProvider>,
  );

  return { ...result, queryClient: client };
}
