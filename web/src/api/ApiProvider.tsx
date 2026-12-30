import { createContext, useContext, useMemo, useRef } from "react";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  type UseQueryResult,
} from "@tanstack/react-query";
import { ApiClient } from "./client";
import { ApiError } from "./ApiError";
import type { Me } from "./types";
import type { AppConfig } from "../config/runtime";
import { useAuth } from "../auth/useAuth";
import { touchSession } from "../auth/sessionStore";

const ApiContext = createContext<ApiClient | null>(null);

export function useApi(): ApiClient {
  const client = useContext(ApiContext);
  if (!client) throw new Error("useApi must be used within ApiProvider");
  return client;
}

/**
 * The configured API origin, exposed for the ONE thing that needs to display
 * it rather than call it: McpPage, which documents the `/mcp` endpoint a user
 * pastes into their AI client.
 *
 * It is a second context rather than a member on `ApiClient` on purpose. The
 * client's `baseUrl` is deliberately `private`, and `__tests__/readonly-guard`
 * pins its prototype's own-property set exactly — a public member added there
 * would either trip that guard or (as an instance field) slip past it, and
 * "chosen because it evades the guard" is the worse of the two. The base URL is
 * app configuration, not an API method, so it travels as configuration.
 */
const ApiBaseUrlContext = createContext<string | null>(null);

export function useApiBaseUrl(): string {
  const baseUrl = useContext(ApiBaseUrlContext);
  // `=== null` and NOT a falsy check: the empty string is a REACHABLE config
  // value, not a missing provider. `config.json` with `apiBaseUrl: "/"` (a
  // same-origin deployment) passes `require_`'s non-empty check in
  // config/runtime.ts and is THEN collapsed to "" by its trailing-slash strip.
  // Every other page keeps working on "" (`"" + "/v1/..."` is a valid relative
  // URL); only this hook would see it. Treating it as falsy threw
  // "must be used within ApiProvider" — a false diagnosis of a correctly
  // wired provider, and with no error boundary in web/src it white-screened
  // the whole shell rather than degrading one page.
  if (baseUrl === null) throw new Error("useApiBaseUrl must be used within ApiProvider");
  return baseUrl;
}

/** The app-wide query retry policy; a hook adds statuses via `queryRetry`. */
export function queryRetry(extraNoRetryStatuses: readonly number[] = []) {
  return (count: number, error: Error): boolean => {
    if (error instanceof ApiError && [401, 403, 404, ...extraNoRetryStatuses].includes(error.status)) return false;
    return count < 2;
  };
}

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        refetchOnWindowFocus: false,
        // 401/403/404 are ANSWERS, not failures: retrying a deliberate refusal
        // or a missing record just triples the latency before the same result.
        retry: queryRetry(),
      },
    },
  });
}

export function ApiProvider({
  config,
  children,
  queryClient,
}: {
  config: AppConfig;
  children: React.ReactNode;
  queryClient?: QueryClient;
}) {
  const { accessToken, endIfSessionGone } = useAuth();

  // The client is built ONCE and reads the token through a ref on every
  // request. Rebuilding it when the token changes would give a new client
  // identity on every silent renew, tearing down the query cache mid-session.
  const tokenRef = useRef<string | null>(accessToken);
  tokenRef.current = accessToken;

  /**
   * Every authenticated request reads the token through here, which makes this
   * the app's one honest definition of "the user is active" — so it is where
   * the session's 1-hour idle cap is reset.
   *
   * It has to be an ACTIVITY signal rather than a timer: the scheduled silent
   * renew fires against a 12h access token, far less often than the 1h cap, so
   * without this the cap would behave as an ABSOLUTE hour and log someone out
   * mid-task. Resetting on real API traffic is what makes it an idle timeout.
   *
   * `touchSession` extends a live session only; it never revives an expired
   * one (see sessionStore.touchSession), so a request racing the deadline
   * cannot keep a dead session alive.
   *
   * It is also where an open tab notices that the session is gone: the token in
   * memory outlives the stored one, so it is dropped instead of being sent.
   */
  const client = useMemo(
    () =>
      new ApiClient({
        baseUrl: config.apiBaseUrl,
        getAccessToken: () => {
          if (endIfSessionGone()) return null;
          touchSession();
          return tokenRef.current;
        },
      }),
    [config.apiBaseUrl, endIfSessionGone],
  );
  const qc = useMemo(() => queryClient ?? createQueryClient(), [queryClient]);

  return (
    <QueryClientProvider client={qc}>
      <ApiBaseUrlContext.Provider value={config.apiBaseUrl}>
        <ApiContext.Provider value={client}>{children}</ApiContext.Provider>
      </ApiBaseUrlContext.Provider>
    </QueryClientProvider>
  );
}

/**
 * Test-only seam: inject a pre-built ApiClient without standing up an
 * AuthProvider or a UserManager. The QueryClientProvider is supplied by the
 * test harness in this path (see `src/test/render.tsx`).
 *
 * `apiBaseUrl` is optional and, when omitted, `useApiBaseUrl` throws exactly as
 * it would outside a provider. It is NOT defaulted to the mock origin here:
 * this file is production source, so `__tests__/readonly-guard`'s permanent
 * no-external-origin rule forbids the literal, and importing it from
 * `src/mocks/` would make the shipped bundle depend on the test harness. The
 * one caller that needs it — `src/test/render.tsx` — passes `API_BASE` itself.
 */
export function ApiTestProvider({
  client,
  apiBaseUrl,
  children,
}: {
  client: ApiClient;
  apiBaseUrl?: string;
  children: React.ReactNode;
}) {
  return (
    <ApiBaseUrlContext.Provider value={apiBaseUrl ?? null}>
      <ApiContext.Provider value={client}>{children}</ApiContext.Provider>
    </ApiBaseUrlContext.Provider>
  );
}

/**
 * Current identity and admin flag. The API enforces scope; the UI only adapts
 * what it offers (e.g. hiding links the caller's areas do not cover). A longer staleTime
 * than the default: identity does not change mid-session.
 */
export function useMe(): UseQueryResult<Me, unknown> {
  const api = useApi();
  return useQuery({ queryKey: ["me"], queryFn: () => api.getMe(), staleTime: 5 * 60_000 });
}
