// web/src/hooks/__tests__/mutations.test.tsx
//
// Task 8 — SPA mutation hooks. Adapted from the plan's fixture against the
// SHIPPED architecture: there is no `apiFetch`/`../../lib/api` module (see
// step0-reconciliation.md). Mutations go through `ApiClient` methods exactly
// like every read already does — `useApi()` resolves the client from
// `ApiProvider`/`ApiTestProvider`, and these hooks call client methods, not a
// bare fetch wrapper.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider, createQueryClient } from "../../api/ApiProvider";
import { ApiClient } from "../../api/client";
import { newIdempotencyKey } from "../../lib/idempotency";
import { useApproveRequest } from "../useApproveRequest";
import { useCreateRequest } from "../useCreateRequest";
import { useDenyRequest } from "../useDenyRequest";
import { useRevokeGrant } from "../useRevokeGrant";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    createRequest: vi.fn().mockResolvedValue({ request_id: "r-1", status: "pending" }),
    approveRequest: vi.fn().mockResolvedValue({ request_id: "r-1", status: "approved" }),
    denyRequest: vi.fn().mockResolvedValue({ request_id: "r-1", status: "denied" }),
    revokeGrant: vi.fn().mockResolvedValue({ request_id: "r-1", status: "revoked" }),
    ...overrides,
  } as unknown as ApiClient;
}

function wrapper(client: QueryClient, api: ApiClient) {
  return ({ children }: { children: React.ReactNode }) =>
    React.createElement(
      QueryClientProvider,
      { client },
      React.createElement(ApiTestProvider, { client: api, children }),
    );
}

describe("mutation hooks", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("useCreateRequest calls createRequest with the body fields and the idempotency key", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({
      provider: "aws",
      accountId: "123456789012",
      role: "ReadOnly",
      justification: "debugging",
      idempotencyKey: "key-1",
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.createRequest).toHaveBeenCalledWith(
      {
        provider: "aws",
        account_id: "123456789012",
        role: "ReadOnly",
        justification: "debugging",
      },
      "key-1",
    );
  });

  it("useCreateRequest invalidates requests and grants on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({
      provider: "aws",
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "k",
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
  });

  it("useCreateRequest reuses the caller-supplied key across retries", async () => {
    const createRequest = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error("boom"), { code: "transient" }))
      .mockResolvedValueOnce({ request_id: "r-1", status: "pending" });
    const api = makeClient({ createRequest });
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    const args: Parameters<ReturnType<typeof useCreateRequest>["mutate"]>[0] = {
      provider: "aws",
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "stable",
    };
    result.current.mutate(args);
    await waitFor(() => expect(result.current.isError).toBe(true));
    // A retry of the SAME submit attempt re-mutates with the identical vars
    // object — the caller (Task 9's form) owns the key and passes it again.
    // TanStack v5 mutations do not auto-retry network failures on their own.
    result.current.mutate(args);
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = createRequest.mock.calls.map((c: unknown[]) => c[1]);
    expect(keys).toEqual(["stable", "stable"]);
  });

  it("useCreateRequest rethrows ApiError untouched", async () => {
    const apiError = Object.assign(new Error("requester has no Slack account"), {
      code: "policy_violation",
      requestId: "req-9",
    });
    const api = makeClient({ createRequest: vi.fn().mockRejectedValue(apiError) });
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({
      provider: "aws",
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "k",
    });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.error).toBe(apiError);
  });

  it("useCreateRequest sends no optimistic cache write", async () => {
    const setQueryData = vi.spyOn(client, "setQueryData");
    const api = makeClient();
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({
      provider: "aws",
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "k",
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(setQueryData).not.toHaveBeenCalled();
  });

  it("useApproveRequest calls approveRequest with the request id", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useApproveRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.approveRequest).toHaveBeenCalledWith("r-7");
  });

  it("useApproveRequest invalidates requests, grants, and audit on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useApproveRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
    expect(keys).toContain("audit");
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["request", "r-7"] });
  });

  it("useDenyRequest sends the reason", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useDenyRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7", reason: "not justified" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.denyRequest).toHaveBeenCalledWith("r-7", "not justified");
  });

  it("useDenyRequest invalidates requests, grants, and audit on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useDenyRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7", reason: "no" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
    expect(keys).toContain("audit");
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["request", "r-7"] });
  });

  it("useRevokeGrant targets the request id and omits an absent reason", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRevokeGrant(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.revokeGrant).toHaveBeenCalledWith("r-7", undefined);
  });

  it("useRevokeGrant passes a supplied reason through", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRevokeGrant(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7", reason: "compromised key" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.revokeGrant).toHaveBeenCalledWith("r-7", "compromised key");
  });

  it("useRevokeGrant invalidates requests, grants, and audit on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRevokeGrant(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("requests");
    expect(keys).toContain("grants");
    expect(keys).toContain("audit");
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["request", "r-7"] });
  });

  it("useRevokeGrant invalidates grants when the revoke is only queued", async () => {
    const api = makeClient({
      revokeGrant: vi.fn().mockResolvedValue({ request_id: "r-7", status: "revoke_queued" }),
    });
    const { result } = renderHook(() => useRevokeGrant(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data).toEqual({ request_id: "r-7", status: "revoke_queued" });
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("grants");
  });

  it("newIdempotencyKey returns distinct non-empty keys", () => {
    const a = newIdempotencyKey();
    const b = newIdempotencyKey();
    expect(a).toBeTruthy();
    expect(a).not.toBe(b);
  });

  /**
   * Task 4 — regression guard for "the return is load-bearing" (see
   * web/src/api/config.ts's docblock for the full mechanism). TanStack awaits
   * whatever `onSuccess` returns before flipping `isPending` to `false` /
   * `isSuccess` to `true`. A brace-body `onSuccess` that calls
   * `invalidateQueries` without `return`/`await` discards that promise, so the
   * mutation settles to `isSuccess` the instant the mutationFn resolves —
   * BEFORE the cache refetch completes. These four tests stub
   * `invalidateQueries` to return a promise this test controls (a "deferred")
   * and assert the mutation stays NOT-`isSuccess` until the deferred resolves.
   * Against the pre-fix discarded-promise shape, these fail RED: `isSuccess`
   * flips true immediately, before the test ever resolves the deferred.
   */
  function makeDeferred<T>() {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((res) => {
      resolve = res;
    });
    return { promise, resolve };
  }

  it("useCreateRequest does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({
      provider: "aws",
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "k",
    });
    await waitFor(() => expect(api.createRequest).toHaveBeenCalled());
    // mutationFn has resolved, but the invalidation promise is still pending.
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("useApproveRequest does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useApproveRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(api.approveRequest).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("useDenyRequest does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useDenyRequest(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7", reason: "no" });
    await waitFor(() => expect(api.denyRequest).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("useRevokeGrant does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useRevokeGrant(), { wrapper: wrapper(client, api) });
    result.current.mutate({ requestId: "r-7" });
    await waitFor(() => expect(api.revokeGrant).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });
});

// F6: a stalled mutation reaches the caller as request_timeout through the REAL
// ApiClient transport, with fake timers standing in for the 30 s deadline.
describe("mutation timeouts (F6)", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Each call takes the next scenario; the last one repeats. `never` honours its signal like the platform. */
  function scriptedFetch(...scenarios: Array<"never" | "complete">) {
    let call = 0;
    return vi.fn((_url: string, init: RequestInit) => {
      const scenario = scenarios[Math.min(call++, scenarios.length - 1)];
      return new Promise<Response>((resolve, reject) => {
        const signal = init.signal ?? undefined;
        if (scenario === "never") {
          signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), {
            once: true,
          });
          return;
        }
        resolve(
          new Response(JSON.stringify({ request_id: "r-1", status: "approved" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      });
    });
  }

  function realClient(fetchImpl: ReturnType<typeof scriptedFetch>): ApiClient {
    return new ApiClient({
      baseUrl: "https://api.test",
      getAccessToken: () => "tok-1",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
  }

  it("a timed-out approve settles as an error, makes exactly one fetch call, and is not replayed", async () => {
    const fetchImpl = scriptedFetch("never");
    const api = realClient(fetchImpl);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { result } = renderHook(() => useApproveRequest(), { wrapper: wrapper(qc, api) });

    await act(async () => {
      result.current.mutate({ requestId: "r-1" });
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(result.current.isPending).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    // The settled state reaches React through its real scheduler, after the act scope has closed.
    await vi.waitFor(() => expect(result.current.isPending).toBe(false));
    expect(result.current.isError).toBe(true);
    expect((result.current.error as { code?: string }).code).toBe("request_timeout");
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("a user retry after a timed-out create reuses the attempt's idempotency key", async () => {
    const fetchImpl = scriptedFetch("never", "complete");
    const api = realClient(fetchImpl);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { result } = renderHook(() => useCreateRequest(), { wrapper: wrapper(qc, api) });
    const args = {
      provider: "aws" as const,
      accountId: "1",
      role: "r",
      justification: "j",
      idempotencyKey: "stable-key",
    };

    await act(async () => {
      result.current.mutate(args);
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await vi.waitFor(() => expect(result.current.isError).toBe(true));
    expect((result.current.error as { code?: string }).code).toBe("request_timeout");

    await act(async () => {
      result.current.mutate(args);
      await vi.advanceTimersByTimeAsync(0);
    });
    await vi.waitFor(() => expect(result.current.isSuccess).toBe(true));

    const keys = fetchImpl.mock.calls.map(([, init]) =>
      new Headers((init as RequestInit).headers).get("idempotency-key"),
    );
    expect(keys).toEqual(["stable-key", "stable-key"]);
  });

  it("the app's query client adds no mutation retries to TanStack's default of none", () => {
    expect(createQueryClient().getDefaultOptions().mutations?.retry ?? 0).toBe(0);
  });
});
