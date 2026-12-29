// web/src/api/__tests__/github.test.tsx
//
// The GitHub client methods hit the right routes, and the hooks wire them up.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../ApiProvider";
import { ApiClient } from "../client";
import { ApiError } from "../ApiError";
import { useCreateGitHubRequest, useGitHubIdentity, useGitHubTeams, useMyGitHubRequests } from "../github";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeClient(body: unknown, status = 200) {
  const fetchImpl = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse(body, status)));
  const client = new ApiClient({
    baseUrl: "https://api.example.test",
    getAccessToken: () => "token",
    fetchImpl: fetchImpl as unknown as typeof fetch,
  });
  return { client, fetchImpl };
}

function callOf(fetchImpl: ReturnType<typeof vi.fn>) {
  const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit];
  return { url, method: init.method, headers: new Headers(init.headers), body: init.body };
}

describe("ApiClient GitHub methods", () => {
  it("GETs /v1/github/identity", async () => {
    const { client, fetchImpl } = makeClient({ web_requests_enabled: true, organizations: [] });
    await client.getGitHubIdentity();
    const call = callOf(fetchImpl);
    expect(call.url).toBe("https://api.example.test/v1/github/identity");
    expect(call.method).toBe("GET");
  });

  it("GETs /v1/github/repositories", async () => {
    const { client, fetchImpl } = makeClient({ items: [] });
    await client.listGitHubRepositories();
    expect(callOf(fetchImpl).url).toBe("https://api.example.test/v1/github/repositories");
  });

  it("POSTs /v1/github/requests with the Idempotency-Key header and the body", async () => {
    const { client, fetchImpl } = makeClient({ request_id: "r1" }, 201);
    const body = {
      organization_id: "org-1",
      repository_id: "R_1",
      role: "write" as const,
      justification: "ship a fix",
      shown_github_user_id: "9001",
      shown_github_login: "alice-gh",
    };
    await client.createGitHubRequest(body, "key-0123456789abcdef");
    const call = callOf(fetchImpl);
    expect(call.url).toBe("https://api.example.test/v1/github/requests");
    expect(call.method).toBe("POST");
    expect(call.headers.get("idempotency-key")).toBe("key-0123456789abcdef");
    expect(JSON.parse(call.body as string)).toEqual(body);
  });

  it("GETs /v1/github/requests?limit=20 by default and returns requests/count/truncated", async () => {
    const page = { requests: [], count: 0, truncated: false };
    const { client, fetchImpl } = makeClient(page);
    await expect(client.listMyGitHubRequests()).resolves.toEqual(page);
    expect(callOf(fetchImpl).url).toBe("https://api.example.test/v1/github/requests?limit=20");
  });

  it("passes an explicit limit", async () => {
    const { client, fetchImpl } = makeClient({ requests: [], count: 0, truncated: false });
    await client.listMyGitHubRequests(5);
    expect(callOf(fetchImpl).url).toBe("https://api.example.test/v1/github/requests?limit=5");
  });
});

function wrapper(queryClient: QueryClient, api: ApiClient) {
  return ({ children }: { children: React.ReactNode }) =>
    React.createElement(
      QueryClientProvider,
      { client: queryClient },
      React.createElement(ApiTestProvider, { client: api, children }),
    );
}

describe("GitHub hooks", () => {
  it("useGitHubIdentity does not retry a failure", async () => {
    const getGitHubIdentity = vi.fn().mockRejectedValue(new Error("boom"));
    const api = { getGitHubIdentity } as unknown as ApiClient;
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 3, retryDelay: 1 } } });
    const { result } = renderHook(() => useGitHubIdentity(), { wrapper: wrapper(queryClient, api) });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(getGitHubIdentity).toHaveBeenCalledTimes(1);
  });

  it("useMyGitHubRequests fetches a 409 once and still retries other failures", async () => {
    const conflict = new ApiError({ code: "github_identity_unresolved", message: "x", requestId: null, status: 409 });
    const listMyGitHubRequests = vi.fn().mockRejectedValue(conflict);
    const api = { listMyGitHubRequests } as unknown as ApiClient;
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 3, retryDelay: 1 } } });
    const { result } = renderHook(() => useMyGitHubRequests(true), { wrapper: wrapper(queryClient, api) });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(listMyGitHubRequests).toHaveBeenCalledTimes(1);

    const flaky = vi.fn().mockRejectedValue(new ApiError({ code: "github_busy", message: "x", requestId: null, status: 503 }));
    const flakyClient = new QueryClient({ defaultOptions: { queries: { retry: 3, retryDelay: 1 } } });
    const second = renderHook(() => useMyGitHubRequests(true), {
      wrapper: wrapper(flakyClient, { listMyGitHubRequests: flaky } as unknown as ApiClient),
    });
    await waitFor(() => expect(second.result.current.isError).toBe(true));
    expect(flaky).toHaveBeenCalledTimes(3); // count < 2: the app default, not TanStack's 3 retries

    const forbidden = vi.fn().mockRejectedValue(new ApiError({ code: "forbidden", message: "x", requestId: null, status: 403 }));
    const third = renderHook(() => useMyGitHubRequests(true), {
      wrapper: wrapper(new QueryClient({ defaultOptions: { queries: { retryDelay: 1 } } }), {
        listMyGitHubRequests: forbidden,
      } as unknown as ApiClient),
    });
    await waitFor(() => expect(third.result.current.isError).toBe(true));
    expect(forbidden).toHaveBeenCalledTimes(1); // the app default (no retry on 403) is kept
  });

  it("useGitHubIdentity refetches on every mount, never serving a cached subject", async () => {
    const getGitHubIdentity = vi
      .fn()
      .mockResolvedValueOnce({ web_requests_enabled: true, organizations: [{ github_user_id: "old" }] })
      .mockResolvedValueOnce({ web_requests_enabled: true, organizations: [{ github_user_id: "new" }] });
    const api = { getGitHubIdentity } as unknown as ApiClient;
    // The app-wide default is a 30 s staleTime; the hook must override it.
    const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: 30_000 } } });
    const first = renderHook(() => useGitHubIdentity(), { wrapper: wrapper(queryClient, api) });
    await waitFor(() => expect(first.result.current.isSuccess).toBe(true));
    first.unmount();
    const second = renderHook(() => useGitHubIdentity(), { wrapper: wrapper(queryClient, api) });
    await waitFor(() => expect(getGitHubIdentity).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(
        (second.result.current.data?.organizations[0] as unknown as { github_user_id: string }).github_user_id,
      ).toBe("new"),
    );
  });

  it("useCreateGitHubRequest invalidates the github-requests list on success", async () => {
    const created = { request_id: "r1", status: "pending" };
    const createGitHubRequest = vi.fn().mockResolvedValue(created);
    const api = { createGitHubRequest } as unknown as ApiClient;
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries");
    const { result } = renderHook(() => useCreateGitHubRequest(), { wrapper: wrapper(queryClient, api) });
    const body = {
      organization_id: "o",
      repository_id: "r",
      role: "read" as const,
      justification: "j",
      shown_github_user_id: "1",
      shown_github_login: "l",
    };
    result.current.mutate({ body, idempotencyKey: "k".repeat(16) });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(createGitHubRequest).toHaveBeenCalledWith(body, "k".repeat(16));
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["github-requests"] });
  });
});

describe("GitHub team reads", () => {
  it("GETs /v1/github/teams", async () => {
    const { client, fetchImpl } = makeClient({ organization_id: "10000001", teams: [], published_at: "x" });
    await client.getGitHubTeams();
    const call = callOf(fetchImpl);
    expect(call.url).toBe("https://api.example.test/v1/github/teams");
    expect(call.method).toBe("GET");
  });

  it("does not call the teams route until it is enabled", async () => {
    const { client, fetchImpl } = makeClient({ organization_id: "10000001", teams: [], published_at: "x" });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>
        <ApiTestProvider client={client} apiBaseUrl="https://api.example.test">
          {children}
        </ApiTestProvider>
      </QueryClientProvider>
    );
    const { result, rerender } = renderHook(({ enabled }) => useGitHubTeams(enabled), {
      wrapper,
      initialProps: { enabled: false },
    });
    expect(fetchImpl).not.toHaveBeenCalled();
    rerender({ enabled: true });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});
