// web/src/api/accountSync.ts
//
// Manual account sync: the admin "Sync now" bindings over
// `GET/POST /v1/admin/account-sync`. Both routes are admin-only, so the query
// takes the same `enabled` gate the other admin reads use.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { AccountSyncQueued, AccountSyncStatus } from "./types";

export const ACCOUNT_SYNC_QUERY_KEY = ["account-sync"] as const;

/** How often the status is re-read while a sync is in flight. */
export const ACCOUNT_SYNC_POLL_INTERVAL_MS = 5_000;

/**
 * Polling stops this long after the request, even if a provider never reports.
 * Matches the server-side cooldown window, so a stuck provider cannot keep the
 * console polling forever.
 */
export const ACCOUNT_SYNC_POLL_MAX_MS = 300_000;

/** The later of two ISO timestamps, or whichever one is present. */
export function latestIso(a?: string | null, b?: string | null): string | null {
  if (!a) return b ?? null;
  if (!b) return a;
  return Date.parse(a) >= Date.parse(b) ? a : b;
}

/**
 * True while a requested sync has not yet been reported by every provider.
 *
 * `requestedFloor` is the time of this session's own POST. It covers the gap
 * before the GET reflects that request, so the console keeps polling from the
 * moment of the click rather than waiting for the server to echo it back.
 */
export function syncInProgress(
  status: AccountSyncStatus | undefined,
  requestedFloor: string | null,
  now: number,
): boolean {
  const requested = latestIso(status?.last_requested?.at, requestedFloor);
  if (requested === null) return false;
  const requestedMs = Date.parse(requested);
  if (now - requestedMs >= ACCOUNT_SYNC_POLL_MAX_MS) return false;
  if (!status || status.providers.length === 0) return true;
  return status.providers.some((p) => Date.parse(p.at) < requestedMs);
}

export interface AccountSyncStatusOptions {
  enabled?: boolean;
  requestedFloor?: string | null;
}

export function useAccountSyncStatus(options: AccountSyncStatusOptions = {}) {
  const api = useApi();
  const requestedFloor = options.requestedFloor ?? null;
  return useQuery<AccountSyncStatus>({
    queryKey: ACCOUNT_SYNC_QUERY_KEY,
    queryFn: () => api.getAccountSyncStatus(),
    enabled: options.enabled ?? true,
    refetchInterval: (query) =>
      syncInProgress(query.state.data, requestedFloor, Date.now())
        ? ACCOUNT_SYNC_POLL_INTERVAL_MS
        : false,
  });
}

/**
 * `POST /v1/admin/account-sync`. Invalidates on SETTLE, not success: a 409
 * `sync_cooldown` also carries a fresh `cooldown_until` the status query must
 * pick up. The arrow form returns the invalidation promise, so the mutation
 * does not report settled before the refetch has finished.
 */
export function useCreateAccountSync() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<AccountSyncQueued, Error, void>({
    mutationFn: () => api.createAccountSync(),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ACCOUNT_SYNC_QUERY_KEY }),
  });
}
