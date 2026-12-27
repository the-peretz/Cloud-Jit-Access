// web/src/api/__tests__/rules.test.ts
//
// Task 9 — hook-level coverage for the ordered access ruleset
// (GET/PUT /v1/rules, src/api/routers/rules.py), mirroring
// workflows.test.tsx's structure: a QueryClient with `invalidateQueries`
// spied on, and a deferred-promise stub to prove the mutation actually
// AWAITS the invalidation rather than merely firing it — see
// web/src/api/config.ts's docblock ("THE RETURN IS LOAD-BEARING") for why a
// brace-body onSettled that discards the invalidateQueries promise reopens a
// stale-cache race.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../ApiProvider";
import { ApiError } from "../ApiError";
import { RULES_QUERY_KEY, useRuleset, useSaveRuleset } from "../rules";
import type { ApiClient } from "../client";
import type { Ruleset, RulesetWrite } from "../types";

const RULESET: Ruleset = {
  version: 3,
  default_action: "deny",
  rules: [
    {
      rule_id: "rule-1",
      description: "Allow read-only for SRE",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["ReadOnly"],
      principal: {
        everyone: false,
        groups: [{ scim_id: "g-1", display_name: "sre", exists: true }],
        users: [],
      },
      action: "allow",
      enabled: true,
      created_at: "2026-08-20T00:00:00Z",
      updated_at: "2026-08-21T00:00:00Z",
      updated_by: "admin@example.org",
    },
  ],
  updated_at: "2026-08-21T00:00:00Z",
  updated_by: "admin@example.org",
};

const WRITE_BODY: RulesetWrite = {
  version: 3,
  default_action: "deny",
  rules: [
    {
      rule_id: "rule-1",
      description: "Allow read-only for SRE",
      providers: ["aws"],
      accounts: ["*"],
      permissions: ["ReadOnly"],
      principal: { everyone: false, groups: ["g-1"], users: [] },
      action: "allow",
      enabled: true,
    },
  ],
};

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getRuleset: vi.fn().mockResolvedValue(RULESET),
    updateRuleset: vi.fn().mockResolvedValue(RULESET),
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

describe("useRuleset", () => {
  let client: QueryClient;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  });

  it("queries ['rules'] and returns the ruleset envelope untouched", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useRuleset(), { wrapper: wrapper(client, api) });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data).toEqual(RULESET);
    expect(api.getRuleset).toHaveBeenCalled();
    expect(client.getQueryState(RULES_QUERY_KEY)).toBeDefined();
  });
});

describe("useSaveRuleset", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("PUTs the ruleset body and invalidates ['rules'] and nothing else", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useSaveRuleset(), { wrapper: wrapper(client, api) });
    result.current.mutate(WRITE_BODY);
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.updateRuleset).toHaveBeenCalledWith(WRITE_BODY);
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey);
    expect(keys).toEqual([[...RULES_QUERY_KEY]]);
  });

  it("does not settle until the invalidation resolves (onSettled must await)", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useSaveRuleset(), { wrapper: wrapper(client, api) });
    result.current.mutate(WRITE_BODY);
    await waitFor(() => expect(api.updateRuleset).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("surfaces a 409 ApiError with code 'conflict' rather than swallowing it", async () => {
    const conflict = new ApiError({
      code: "conflict",
      message: "The ruleset changed since you loaded it; reload and re-apply your edits",
      requestId: "req-123",
      status: 409,
    });
    const api = makeClient({ updateRuleset: vi.fn().mockRejectedValue(conflict) });
    const { result } = renderHook(() => useSaveRuleset(), { wrapper: wrapper(client, api) });
    result.current.mutate(WRITE_BODY);
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.error).toBe(conflict);
    expect((result.current.error as ApiError).code).toBe("conflict");
  });
});
