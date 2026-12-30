// The sandbox hooks. Polling and invalidation are the two behaviours a wrong
// implementation breaks silently: a lease that never leaves "getting ready"
// because the poll stopped, or a page that keeps showing a stale lease after a
// write.
import { renderHook, waitFor, act } from "@testing-library/react";
import { QueryClient, QueryClientProvider, type Query } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { server } from "../../mocks/server";
import { API_BASE, setMockIdentity } from "../../mocks/handlers";
import { ME_ADMIN, ME_ADMIN_SANDBOX, ME_USER, ME_USER_SANDBOX_PAUSED } from "../../mocks/data";
import {
  SANDBOX_LEASES,
  SANDBOX_LEASE_EXTENSION_PENDING,
  resetSandbox,
  setMockSandbox,
} from "../../mocks/sandbox";
import { ApiClient } from "../../api/client";
import { ApiTestProvider } from "../../api/ApiProvider";
import {
  mySandboxRefetchInterval,
  useAdminSandboxes,
  useExtendSandbox,
  useMySandbox,
  useRequestSandbox,
  useSandboxVisibility,
} from "./api";
import type { MySandbox } from "./types";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetSandbox();
});
afterAll(() => server.close());

function makeWrapper() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 0, refetchOnWindowFocus: false } },
  });
  const api = new ApiClient({ baseUrl: API_BASE, getAccessToken: () => "test-token" });
  function wrapper({ children }: { children: React.ReactNode }) {
    return (
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={api}>{children}</ApiTestProvider>
      </QueryClientProvider>
    );
  }
  return { queryClient, wrapper };
}

const TERMS = { lease_days: 7, extend_total_days: 30, notice_usd: 100, freeze_usd: 150 };
const mine = (lease: MySandbox["lease"]): MySandbox => ({
  lease,
  teams: ["Team-RnD"],
  terms: TERMS,
  accepting: true,
  default_role: null,
});

describe("useSandboxVisibility", () => {
  it("is false/false while /v1/me is loading", () => {
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSandboxVisibility(), { wrapper });
    expect(result.current).toEqual({ visible: false, accepting: false });
  });

  it("is false/false when /v1/me fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json({ code: "internal", message: "boom", request_id: "r" }, { status: 500 }),
      ),
    );
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSandboxVisibility(), { wrapper });
    // Give the failing query time to settle; the answer must not change.
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(result.current).toEqual({ visible: false, accepting: false });
  });

  it("is false/false when /v1/me carries no sandbox block (older server)", async () => {
    let asked = false;
    server.use(
      http.get(`${API_BASE}/v1/me`, () => {
        asked = true;
        return HttpResponse.json({ email: "a@example.org", actor_type: "user", is_admin: false });
      }),
    );
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSandboxVisibility(), { wrapper });
    await waitFor(() => expect(asked).toBe(true));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(result.current).toEqual({ visible: false, accepting: false });
  });

  it("reports what /v1/me says once loaded", async () => {
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSandboxVisibility(), { wrapper });
    await waitFor(() => expect(result.current.visible).toBe(true));
    expect(result.current).toEqual({ visible: true, accepting: false });
  });
});

describe("mySandboxRefetchInterval", () => {
  it.each(["requested", "provisioning", "activating"] as const)("polls every 10 s in %s", (status) => {
    expect(mySandboxRefetchInterval(mine(SANDBOX_LEASES[status]))).toBe(10_000);
  });

  it("polls while an extension is pending, even on an active lease", () => {
    expect(mySandboxRefetchInterval(mine(SANDBOX_LEASE_EXTENSION_PENDING))).toBe(10_000);
  });

  it.each(["active", "frozen", "ended", "failed"] as const)("does not poll in %s", (status) => {
    expect(mySandboxRefetchInterval(mine(SANDBOX_LEASES[status]))).toBe(false);
  });

  it("does not poll with no lease, with no data yet, or after a confirmed extension", () => {
    expect(mySandboxRefetchInterval(mine(null))).toBe(false);
    expect(mySandboxRefetchInterval(undefined)).toBe(false);
    expect(
      mySandboxRefetchInterval(
        mine({
          ...SANDBOX_LEASES.active,
          extension: { status: "confirmed", target_expires_at: "2026-11-03T09:03:00+00:00" },
        }),
      ),
    ).toBe(false);
  });
});

describe("useMySandbox", () => {
  /** The interval the live observer is configured with, resolved against the cache. */
  function currentInterval(queryClient: QueryClient): number | false | undefined {
    const query = queryClient.getQueryCache().find({ queryKey: ["sandbox", "mine"] });
    const option = query?.observers[0]?.options.refetchInterval;
    return typeof option === "function"
      ? option(query as unknown as Query<MySandbox, Error, MySandbox>)
      : option;
  }

  it("polls while provisioning and stops once active", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.provisioning });
    const { queryClient, wrapper } = makeWrapper();
    const { result } = renderHook(() => useMySandbox(), { wrapper });
    await waitFor(() => expect(result.current.data?.lease?.status).toBe("provisioning"));
    expect(currentInterval(queryClient)).toBe(10_000);

    setMockSandbox({ lease: SANDBOX_LEASES.active });
    await act(async () => {
      await result.current.refetch();
    });
    await waitFor(() => expect(result.current.data?.lease?.status).toBe("active"));
    expect(currentInterval(queryClient)).toBe(false);
  });

  it("does not fetch when disabled", async () => {
    let hits = 0;
    server.use(
      http.get(`${API_BASE}/v1/sandbox/leases/mine`, () => {
        hits += 1;
        return HttpResponse.json(mine(null));
      }),
    );
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useMySandbox({ enabled: false }), { wrapper });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(hits).toBe(0);
    expect(result.current.fetchStatus).toBe("idle");
  });
});

describe("useAdminSandboxes", () => {
  it("pages on next_token and terminates on null", async () => {
    setMockIdentity(ME_ADMIN_SANDBOX);
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useAdminSandboxes(), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.hasNextPage).toBe(true);
    expect(result.current.data?.pages[0].pool).toEqual({ total: 12, leased: 5, idle: 7 });
    await act(async () => {
      await result.current.fetchNextPage();
    });
    await act(async () => {
      await result.current.fetchNextPage();
    });
    await waitFor(() => expect(result.current.hasNextPage).toBe(false));
    expect(result.current.data?.pages.flatMap((page) => page.items)).toHaveLength(9);
  });

  it("does not fetch when disabled (a non-admin must never hit the 403)", async () => {
    let hits = 0;
    server.use(
      http.get(`${API_BASE}/v1/admin/sandbox/leases`, () => {
        hits += 1;
        return HttpResponse.json({ items: [], next_token: null, pool: {} });
      }),
    );
    const { wrapper } = makeWrapper();
    renderHook(() => useAdminSandboxes({ enabled: false }), { wrapper });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(hits).toBe(0);
  });
});

describe("sandbox mutations", () => {
  it("useRequestSandbox sends the body and key, and invalidates ['sandbox','mine']", async () => {
    let seenKey: string | null = null;
    let seenBody: unknown = null;
    server.use(
      http.post(`${API_BASE}/v1/sandbox/leases`, async ({ request }) => {
        seenKey = request.headers.get("Idempotency-Key");
        seenBody = await request.json();
        return HttpResponse.json(SANDBOX_LEASES.requested, { status: 202 });
      }),
    );
    const { queryClient, wrapper } = makeWrapper();
    const spy = vi.spyOn(queryClient, "invalidateQueries");
    const { result } = renderHook(() => useRequestSandbox(), { wrapper });
    await act(async () => {
      await result.current.mutateAsync({
        body: { justification: "debugging", jira_ref: "RND-1" },
        idempotencyKey: "key-1",
      });
    });
    expect(seenKey).toBe("key-1");
    expect(seenBody).toEqual({ justification: "debugging", jira_ref: "RND-1" });
    expect(spy).toHaveBeenCalledWith({ queryKey: ["sandbox", "mine"] });
  });

  it("useExtendSandbox invalidates both ['sandbox','mine'] and ['sandbox','admin']", async () => {
    setMockSandbox({ lease: SANDBOX_LEASES.active });
    const { queryClient, wrapper } = makeWrapper();
    const spy = vi.spyOn(queryClient, "invalidateQueries");
    const { result } = renderHook(() => useExtendSandbox(), { wrapper });
    await act(async () => {
      await result.current.mutateAsync({
        leaseId: SANDBOX_LEASES.active.lease_id,
        idempotencyKey: "key-2",
      });
    });
    expect(spy).toHaveBeenCalledWith({ queryKey: ["sandbox", "mine"] });
    expect(spy).toHaveBeenCalledWith({ queryKey: ["sandbox", "admin"] });
  });

  it("a rejected request does not claim success (no invalidation of a stale view needed)", async () => {
    setMockSandbox({ accepting: false });
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useRequestSandbox(), { wrapper });
    await act(async () => {
      await expect(
        result.current.mutateAsync({ body: { justification: "x" }, idempotencyKey: "k" }),
      ).rejects.toMatchObject({ code: "policy_violation", status: 422 });
    });
  });
});

it("ME_ADMIN carries a hidden sandbox block by default", () => {
  expect(ME_ADMIN.sandbox).toEqual({ visible: false, accepting: false });
});
