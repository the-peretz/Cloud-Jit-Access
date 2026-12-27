// Execution smoke tests for the shared query hooks.
//
// useRequestsQuery is exercised thoroughly by RequestsPage.test.tsx. The grants
// and audit hooks are consumed by Tasks 10 and 11, which have not been written
// yet — without these they would ship compile-checked but never once executed,
// so a wrong client method or a mistyped getNextPageParam would surface as a
// "regression" in a task that did not cause it. These assert each hook reaches
// its endpoint and terminates on next_token.
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { server } from "../mocks/server";
import { API_BASE, setMockIdentity } from "../mocks/handlers";
import { ME_ADMIN, ME_USER } from "../mocks/data";
import { ApiClient } from "./client";
import { ApiTestProvider } from "./ApiProvider";
import { useAuditQuery, useGrantsQuery, useRequestsQuery, flattenPages } from "./queries";
import type { Page, RequestRecord } from "./types";

/** A minimal `grant_pending` row — non-terminal, so a poll test's first fetch
 * has something in `NON_TERMINAL_STATUSES` to key off. */
const NON_TERMINAL_ROW: RequestRecord = {
  request_id: "r-poll-1",
  requester: "alex.lee@example.org",
  provider: "aws",
  account_id: "123456789012",
  account_name: "demo-prod",
  role: "ReadOnlyAccess",
  status: "grant_pending",
  justification: "Polling test row",
  source: "web",
  created_at: "2026-08-08T06:30:00+00:00",
  approver: "admin@example.org",
  resolved_at: "2026-08-08T06:31:00+00:00",
  granted_at: null,
  expires_at: null,
  denial_reason: null,
};

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  // Module-level mutable state — reset so admin-ness never leaks across files.
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

function wrapper({ children }: { children: React.ReactNode }) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 0, refetchOnWindowFocus: false } },
  });
  const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => "test-token" });
  return (
    <QueryClientProvider client={queryClient}>
      <ApiTestProvider client={api}>{children}</ApiTestProvider>
    </QueryClientProvider>
  );
}

describe("useGrantsQuery", () => {
  it("fetches grants and terminates on a null next_token", async () => {
    const { result } = renderHook(() => useGrantsQuery({}), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data?.pages[0].items.length).toBeGreaterThan(0);
    // The mock returns next_token: null, so iteration is complete.
    expect(result.current.hasNextPage).toBe(false);
  });

  it("forwards its filters to the endpoint", async () => {
    let seen = "";
    server.use(
      http.get(`${API_BASE}/v1/grants`, ({ request }) => {
        seen = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_token: null });
      }),
    );
    const { result } = renderHook(() => useGrantsQuery({ provider: "aws" }), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(seen).toContain("provider=aws");
  });
});

describe("useAuditQuery", () => {
  it("fetches audit events for an admin, sending both required day strings", async () => {
    setMockIdentity(ME_ADMIN);
    const { result } = renderHook(
      () => useAuditQuery({ from_date: "2026-08-01", to_date: "2026-08-08" }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data?.pages[0].items.length).toBeGreaterThan(0);
    expect(result.current.hasNextPage).toBe(false);
  });

  it("surfaces the 403 a non-admin receives", async () => {
    setMockIdentity(ME_USER);
    const { result } = renderHook(
      () => useAuditQuery({ from_date: "2026-08-01", to_date: "2026-08-08" }),
      { wrapper },
    );
    await waitFor(() => expect(result.current.isError).toBe(true));
  });
});

describe("useRequestsQuery polling", () => {
  // `waitFor`'s own internal setTimeout only auto-detects *jest* fake timers,
  // so under a bare `vi.useFakeTimers()` it would hang waiting on a timer
  // vitest itself froze. `shouldAdvanceTime: true` lets real wall-clock time
  // continue advancing the fake clock, so waitFor/MSW resolve normally while
  // `vi.advanceTimersByTime` still lets the test jump the 10s poll interval.
  beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
  afterEach(() => vi.useRealTimers());

  it("does not poll unless the caller opts in", async () => {
    let calls = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        calls += 1;
        return HttpResponse.json({
          items: [{ ...NON_TERMINAL_ROW }],
          next_token: null,
        });
      }),
    );
    const { result } = renderHook(() => useRequestsQuery({}), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(calls).toBe(1);

    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls).toBe(1);
  });

  it("polls every 10s while a loaded row is non-terminal", async () => {
    let calls = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        calls += 1;
        return HttpResponse.json({
          items: [{ ...NON_TERMINAL_ROW }],
          next_token: null,
        });
      }),
    );
    const { result } = renderHook(() => useRequestsQuery({}, { poll: true }), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(calls).toBe(1);

    await vi.advanceTimersByTimeAsync(10_000);
    await waitFor(() => expect(calls).toBe(2));
  });

  it("stops polling once every loaded row is terminal", async () => {
    let calls = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        calls += 1;
        return HttpResponse.json({
          items: [{ ...NON_TERMINAL_ROW, status: calls === 1 ? "grant_pending" : "approved" }],
          next_token: null,
        });
      }),
    );
    const { result } = renderHook(() => useRequestsQuery({}, { poll: true }), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(calls).toBe(1);

    // First poll: server now reports `approved` (terminal) — one more fetch.
    await vi.advanceTimersByTimeAsync(10_000);
    await waitFor(() => expect(calls).toBe(2));

    // Now everything loaded is terminal — no further poll should fire.
    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls).toBe(2);
  });
});

describe("getNextPageParam", () => {
  // What this DOES pin: termination keys on the token alone, so an empty page
  // with a live token keeps paging and a null token stops.
  //
  // What it does NOT pin: `undefined` vs `null` as the terminal return. On the
  // pinned query-core 5.101.4 those are equivalent — `hasNextPage` is
  // `getNextPageParam(...) != null`, a loose inequality — so no test on this
  // version can distinguish them. queries.ts returns `undefined` for API
  // correctness and future-proofing, not because `null` breaks anything today.
  it("keeps paging while a token is live, even for an empty page", async () => {
    let call = 0;
    server.use(
      http.get(`${API_BASE}/v1/requests`, () => {
        call += 1;
        return HttpResponse.json({ items: [], next_token: call === 1 ? "t2" : null });
      }),
    );
    const { result } = renderHook(() => useRequestsQuery({}), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    // Empty page, live token → more pages.
    expect(result.current.hasNextPage).toBe(true);

    await result.current.fetchNextPage();
    await waitFor(() => expect(result.current.hasNextPage).toBe(false));
  });
});

describe("flattenPages", () => {
  it("concatenates every page's items in order", () => {
    const data: { pages: Page<number>[] } = {
      pages: [
        { items: [1, 2], next_token: "t" },
        { items: [3], next_token: null },
      ],
    };
    expect(flattenPages(data)).toEqual([1, 2, 3]);
  });

  it("returns an empty array for undefined data", () => {
    expect(flattenPages<number>(undefined)).toEqual([]);
  });

  // Emptiness here says NOTHING about whether iteration is complete.
  it("returns an empty array for pages that are all empty but still tokened", () => {
    const data: { pages: Page<number>[] } = { pages: [{ items: [], next_token: "t" }] };
    expect(flattenPages(data)).toEqual([]);
  });
});
