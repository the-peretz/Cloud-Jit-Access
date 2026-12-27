// web/src/hooks/__tests__/useRoles.test.tsx
//
// Bug fix: the "New request" role picker called `useRoles(provider)` without
// an account, so `evaluate_ruleset` (blank account_id) only ever matches
// wildcard (`accounts == ["*"]`) rules — account-scoped allow rules never
// show up, and account-scoped deny rules aren't caught until submit. This
// widens the hook to take an optional account and to key its cache on it, so
// switching accounts refetches instead of serving a stale, differently-
// filtered list.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";
import { useRoles } from "../useRoles";

function makeClient(): ApiClient {
  return {
    listRoles: vi.fn().mockResolvedValue({ items: [], next_token: null }),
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

describe("useRoles", () => {
  let client: QueryClient;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  });

  it("passes the account through to listRoles when one is given", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRoles("aws", "444444444444"), {
      wrapper: wrapper(client, api),
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.listRoles).toHaveBeenCalledWith("aws", "444444444444");
  });

  it("calls listRoles with no account when none is given (today's behavior, unchanged)", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRoles("aws"), {
      wrapper: wrapper(client, api),
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.listRoles).toHaveBeenCalledWith("aws", undefined);
  });

  it("changing the account changes the queryKey, so it refetches instead of reusing the cached list", async () => {
    const api = makeClient();
    const { result, rerender } = renderHook(({ account }) => useRoles("aws", account), {
      wrapper: wrapper(client, api),
      initialProps: { account: "111111111111" as string | undefined },
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.listRoles).toHaveBeenCalledTimes(1);

    rerender({ account: "222222222222" });
    await waitFor(() => expect(api.listRoles).toHaveBeenCalledTimes(2));
    expect(api.listRoles).toHaveBeenLastCalledWith("aws", "222222222222");
  });
});
