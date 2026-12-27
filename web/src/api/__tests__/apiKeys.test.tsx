// web/src/api/__tests__/apiKeys.test.tsx
//
// Task 4 — hook-level coverage for useCreateApiKey/useRevokeApiKey, which had
// none. Mirrors hooks/__tests__/mutations.test.tsx's structure: a QueryClient
// with `invalidateQueries` spied on, and a deferred-promise stub to prove the
// mutation actually AWAITS the invalidation (not merely fires it) — see
// web/src/api/config.ts's docblock ("THE RETURN IS LOAD-BEARING") for why a
// brace-body onSuccess that discards the invalidateQueries promise reopens a
// stale-cache race.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../ApiProvider";
import { useCreateApiKey, useRevokeApiKey } from "../apiKeys";
import type { ApiClient } from "../client";

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    createApiKey: vi.fn().mockResolvedValue({
      key_id: "key-1",
      owner_email: "a@b.com",
      scopes: ["requests:write"],
      api_key: "secret-once",
      created_at: "2026-08-12T00:00:00Z",
    }),
    revokeApiKey: vi.fn().mockResolvedValue(undefined),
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

function makeDeferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

describe("apiKeys mutation hooks", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("useCreateApiKey calls createApiKey with owner email and scopes", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ ownerEmail: "a@b.com", scopes: ["requests:write"] });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.createApiKey).toHaveBeenCalledWith({
      owner_email: "a@b.com",
      scopes: ["requests:write"],
    });
  });

  it("useCreateApiKey invalidates the api-keys list on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ ownerEmail: "a@b.com", scopes: ["requests:write"] });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("api-keys");
  });

  it("useCreateApiKey does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useCreateApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ ownerEmail: "a@b.com", scopes: ["requests:write"] });
    await waitFor(() => expect(api.createApiKey).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("useRevokeApiKey calls revokeApiKey with the key id", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRevokeApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ keyId: "key-1" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.revokeApiKey).toHaveBeenCalledWith("key-1");
  });

  it("useRevokeApiKey invalidates the api-keys list on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRevokeApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ keyId: "key-1" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey[0]);
    expect(keys).toContain("api-keys");
  });

  it("useRevokeApiKey does not settle isSuccess until invalidateQueries resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useRevokeApiKey(), { wrapper: wrapper(client, api) });
    result.current.mutate({ keyId: "key-1" });
    await waitFor(() => expect(api.revokeApiKey).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });
});
