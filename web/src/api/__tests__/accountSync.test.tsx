// web/src/api/__tests__/accountSync.test.tsx
//
// Manual account sync. Pure helpers (`syncInProgress`, `latestIso`) are tested
// directly; the mutation hook is tested with a fake client, mirroring
// apiKeys.test.tsx, so the invalidation contract is asserted on the real
// QueryClient rather than on a mock of it.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiTestProvider } from "../ApiProvider";
import {
  ACCOUNT_SYNC_POLL_MAX_MS,
  latestIso,
  syncInProgress,
  useCreateAccountSync,
} from "../accountSync";
import type { ApiClient } from "../client";
import type { AccountSyncStatus } from "../types";

const NOW = Date.parse("2026-10-19T10:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();

function status(overrides: Partial<AccountSyncStatus> = {}): AccountSyncStatus {
  return {
    last_requested: null,
    cooldown_until: null,
    providers: [],
    ...overrides,
  };
}

function makeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    createAccountSync: vi.fn().mockResolvedValue({
      status: "queued",
      requested_at: iso(NOW),
      cooldown_until: iso(NOW + 300_000),
    }),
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

describe("syncInProgress", () => {
  it("is false with no request", () => {
    expect(syncInProgress(status(), null, NOW)).toBe(false);
  });

  it("is true while any provider predates the request", () => {
    const requested = iso(NOW - 60_000);
    const s = status({
      last_requested: { at: requested, by: "admin@example.org" },
      providers: [
        {
          provider: "aws",
          display_name: "AWS",
          status: "completed",
          at: iso(NOW - 120_000),
          details: {},
        },
        {
          provider: "tencent",
          display_name: "Tencent",
          status: "completed",
          at: iso(NOW - 30_000),
          details: {},
        },
      ],
    });
    expect(syncInProgress(s, null, NOW)).toBe(true);
  });

  it("is false once every provider reported after the request", () => {
    const requested = iso(NOW - 60_000);
    const s = status({
      last_requested: { at: requested, by: "admin@example.org" },
      providers: [
        {
          provider: "aws",
          display_name: "AWS",
          status: "completed",
          at: iso(NOW - 30_000),
          details: {},
        },
        {
          provider: "tencent",
          display_name: "Tencent",
          status: "failed",
          at: iso(NOW - 20_000),
          details: {},
        },
      ],
    });
    expect(syncInProgress(s, null, NOW)).toBe(false);
  });

  it("uses the POST floor when the GET has not caught up", () => {
    const s = status({
      last_requested: null,
      providers: [
        {
          provider: "aws",
          display_name: "AWS",
          status: "completed",
          at: iso(NOW - 120_000),
          details: {},
        },
      ],
    });
    expect(syncInProgress(s, iso(NOW - 10_000), NOW)).toBe(true);
  });

  it("stops 5 minutes after the request", () => {
    const requested = NOW - ACCOUNT_SYNC_POLL_MAX_MS;
    const s = status({
      last_requested: { at: iso(requested), by: "admin@example.org" },
      providers: [
        {
          provider: "aws",
          display_name: "AWS",
          status: "completed",
          at: iso(requested - 60_000),
          details: {},
        },
      ],
    });
    expect(syncInProgress(s, null, NOW)).toBe(false);
  });
});

describe("latestIso", () => {
  it("returns the later of two timestamps and the one that is present", () => {
    expect(latestIso(iso(NOW - 1000), iso(NOW))).toBe(iso(NOW));
    expect(latestIso(null, iso(NOW))).toBe(iso(NOW));
    expect(latestIso(iso(NOW), undefined)).toBe(iso(NOW));
    expect(latestIso(null, null)).toBeNull();
  });
});

describe("useCreateAccountSync", () => {
  let client: QueryClient;
  let invalidate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    invalidate = vi.spyOn(client, "invalidateQueries");
  });

  it("invalidates the account-sync status query on success", async () => {
    const api = makeClient();
    const { result } = renderHook(() => useCreateAccountSync(), {
      wrapper: wrapper(client, api),
    });
    result.current.mutate();
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["account-sync"] });
  });

  it("invalidates the account-sync status query on failure too, so a 409 refreshes cooldown_until", async () => {
    const api = makeClient({
      createAccountSync: vi.fn().mockRejectedValue(new Error("sync_cooldown")),
    });
    const { result } = renderHook(() => useCreateAccountSync(), {
      wrapper: wrapper(client, api),
    });
    result.current.mutate();
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["account-sync"] });
  });
});
