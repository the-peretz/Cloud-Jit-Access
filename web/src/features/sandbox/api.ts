// web/src/features/sandbox/api.ts
//
// TanStack bindings over the four sandbox client methods. Query keys are
// `["sandbox", "mine"]` and `["sandbox", "admin"]`; a mutation invalidates and
// refetches, it never writes a guessed lease into the cache.
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi, useMe } from "../../api/ApiProvider";
import type { CreateSandboxLeaseBody, MySandbox, SandboxLease } from "./types";

const MINE_KEY = ["sandbox", "mine"] as const;
const ADMIN_KEY = ["sandbox", "admin"] as const;

/** How often My sandbox re-reads while the lease is moving. */
export const SANDBOX_POLL_INTERVAL_MS = 10_000;

/**
 * Whether the Sandbox section may show. Both false while `/v1/me` is loading
 * or has failed, and on a server that sends no `sandbox` block, so nothing
 * flashes in and then disappears.
 */
export function useSandboxVisibility(): { visible: boolean; accepting: boolean } {
  const sandbox = useMe().data?.sandbox;
  return { visible: sandbox?.visible === true, accepting: sandbox?.accepting === true };
}

/**
 * Poll while the lease is being prepared (`requested`, `provisioning`,
 * `activating`) or an extension is pending; stop in every other state, so a
 * settled lease costs no traffic.
 */
export function mySandboxRefetchInterval(data: MySandbox | undefined): number | false {
  const lease = data?.lease;
  if (!lease) return false;
  const preparing =
    lease.status === "requested" ||
    lease.status === "provisioning" ||
    lease.status === "activating";
  return preparing || lease.extension?.status === "pending" ? SANDBOX_POLL_INTERVAL_MS : false;
}

export function useMySandbox(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<MySandbox>({
    queryKey: MINE_KEY,
    queryFn: () => api.getMySandbox(),
    refetchInterval: (query) => mySandboxRefetchInterval(query.state.data),
    enabled: options.enabled ?? true,
  });
}

export interface RequestSandboxVars {
  body: CreateSandboxLeaseBody;
  /** Minted once per submit attempt by the caller and reused across retries. */
  idempotencyKey: string;
}

/** `POST /v1/sandbox/leases`. */
export function useRequestSandbox() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<SandboxLease, Error, RequestSandboxVars>({
    mutationFn: ({ body, idempotencyKey }) => api.createSandboxLease(body, idempotencyKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: MINE_KEY }),
  });
}

export interface ExtendSandboxVars {
  leaseId: string;
  /** Minted once per click by the caller and reused across retries. */
  idempotencyKey: string;
}

/** `POST /v1/sandbox/leases/{id}/extend`. The admin list shows the new end date too. */
export function useExtendSandbox() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<SandboxLease, Error, ExtendSandboxVars>({
    mutationFn: ({ leaseId, idempotencyKey }) =>
      api.createSandboxExtension(leaseId, idempotencyKey),
    onSuccess: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: MINE_KEY }),
        queryClient.invalidateQueries({ queryKey: ADMIN_KEY }),
      ]),
  });
}

/**
 * For admins and console `sandboxes` viewers; callers pass `enabled: false` for
 * everyone else rather than
 * provoking a 403. `next_token` is forwarded exactly as returned; `null` ends
 * the list (`undefined` is what TanStack wants for "no next page").
 */
export function useAdminSandboxes(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useInfiniteQuery({
    queryKey: ADMIN_KEY,
    queryFn: ({ pageParam }) => api.listSandboxLeases(pageParam ?? undefined),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_token ?? undefined,
    enabled: options.enabled ?? true,
  });
}
