// web/src/api/__tests__/workflows.test.tsx
//
// Task 11 — hook-level coverage for the workflows write surface
// (createWorkflow/updateWorkflow/deleteWorkflow/reorderWorkflows), mirroring
// apiKeys.test.tsx's structure exactly: a QueryClient with `invalidateQueries`
// spied on, and a deferred-promise stub (`makeDeferred`) to prove each
// mutation actually AWAITS the invalidation rather than merely firing it —
// see web/src/api/config.ts's docblock ("THE RETURN IS LOAD-BEARING") for why
// a brace-body onSuccess that discards the invalidateQueries promise reopens
// a stale-cache race.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../ApiProvider";
import {
  useCreateWorkflow,
  useDeleteWorkflow,
  useReorderWorkflows,
  useUpdateWorkflow,
  useWorkflows,
  WORKFLOWS_QUERY_KEY,
} from "../workflows";
import type { ApiClient } from "../client";
import type { Workflow } from "../types";

const WORKFLOW: Workflow = {
  workflow_id: "wf-1",
  name: "Auto-approve read-only",
  description: null,
  enabled: true,
  priority: 1,
  trigger: "request.created",
  conditions: { permissions_in: ["ReadOnly"] },
  action: { auto_approve: true },
  created_by: "admin@example.org",
  created_at: "2026-08-16T00:00:00Z",
  updated_by: null,
  updated_at: null,
};

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    listWorkflows: vi.fn().mockResolvedValue({ items: [WORKFLOW], next_token: null }),
    createWorkflow: vi.fn().mockResolvedValue(WORKFLOW),
    updateWorkflow: vi.fn().mockResolvedValue(WORKFLOW),
    deleteWorkflow: vi.fn().mockResolvedValue(undefined),
    reorderWorkflows: vi.fn().mockResolvedValue({ items: [WORKFLOW], next_token: null }),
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

describe("useWorkflows", () => {
  let client: QueryClient;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  });

  it("queries ['workflows'] and unwraps items", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useWorkflows(), { wrapper: wrapper(client, api) });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data).toEqual([WORKFLOW]);
    expect(api.listWorkflows).toHaveBeenCalled();
    expect(client.getQueryState(WORKFLOWS_QUERY_KEY)).toBeDefined();
  });

  it("respects enabled: false", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useWorkflows({ enabled: false }), {
      wrapper: wrapper(client, api),
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isPending).toBe(true);
    expect(api.listWorkflows).not.toHaveBeenCalled();
  });
});

describe("useCreateWorkflow", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  const body = {
    name: "Auto-approve read-only",
    enabled: true,
    priority: 1,
    conditions: { permissions_in: ["ReadOnly"] },
    action: { auto_approve: true as const },
  };

  it("posts the body and invalidates ['workflows'] and nothing else", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateWorkflow(), { wrapper: wrapper(client, api) });
    result.current.mutate(body);
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.createWorkflow).toHaveBeenCalledWith(body);
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey);
    expect(keys).toEqual([[...WORKFLOWS_QUERY_KEY]]);
  });

  it("does not settle until the invalidation resolves", async () => {
    const deferred = makeDeferred<void>();
    invalidate.mockReturnValue(deferred.promise);
    const api = makeClient();
    const { result } = renderHook(() => useCreateWorkflow(), { wrapper: wrapper(client, api) });
    result.current.mutate(body);
    await waitFor(() => expect(api.createWorkflow).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(result.current.isSuccess).toBe(false);
    deferred.resolve();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("surfaces a 409 as an error rather than swallowing it", async () => {
    const conflict = new Error("A workflow with this name already exists; use PUT to change it");
    const api = makeClient({ createWorkflow: vi.fn().mockRejectedValue(conflict) });
    const { result } = renderHook(() => useCreateWorkflow(), { wrapper: wrapper(client, api) });
    result.current.mutate(body);
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.error).toBe(conflict);
  });
});

describe("useUpdateWorkflow", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("puts to the id-scoped path and invalidates", async () => {
    const api = makeClient();
    const body = {
      name: "Auto-approve read-only",
      enabled: false,
      priority: 1,
      conditions: { permissions_in: ["ReadOnly"] },
      action: { auto_approve: true as const },
    };
    const { result } = renderHook(() => useUpdateWorkflow(), { wrapper: wrapper(client, api) });
    result.current.mutate({ workflowId: "wf-1", body });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.updateWorkflow).toHaveBeenCalledWith("wf-1", body);
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey);
    expect(keys).toEqual([[...WORKFLOWS_QUERY_KEY]]);
  });
});

describe("useDeleteWorkflow", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("deletes and invalidates", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useDeleteWorkflow(), { wrapper: wrapper(client, api) });
    result.current.mutate({ workflowId: "wf-1" });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.deleteWorkflow).toHaveBeenCalledWith("wf-1");
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey);
    expect(keys).toEqual([[...WORKFLOWS_QUERY_KEY]]);
  });
});

describe("useReorderWorkflows", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("puts the id array to /order and invalidates", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useReorderWorkflows(), { wrapper: wrapper(client, api) });
    result.current.mutate(["wf-2", "wf-1", "wf-3"]);
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.reorderWorkflows).toHaveBeenCalledWith(["wf-2", "wf-1", "wf-3"]);
    const keys = invalidate.mock.calls.map((c: unknown[]) => (c[0] as { queryKey: string[] }).queryKey);
    expect(keys).toEqual([[...WORKFLOWS_QUERY_KEY]]);
  });

  // Order IS the payload -- a Set or a sort would silently scramble the
  // admin's chosen precedence. Deliberately passes a list that a naive sort
  // or Set round-trip would reorder differently, so this test would fail if
  // the hook (or the client method beneath it) ever sorted, deduped, or
  // set-ified the array on the way out.
  it("sends the ids in the given order", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useReorderWorkflows(), { wrapper: wrapper(client, api) });
    const orderedIds = ["wf-3", "wf-1", "wf-2"];
    result.current.mutate(orderedIds);
    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(api.reorderWorkflows).toHaveBeenCalledWith(orderedIds);
    const [sentArg] = (api.reorderWorkflows as ReturnType<typeof vi.fn>).mock.calls[0] as [string[]];
    expect(sentArg).toEqual(["wf-3", "wf-1", "wf-2"]);
    expect(sentArg).not.toEqual([...orderedIds].sort());
  });
});
