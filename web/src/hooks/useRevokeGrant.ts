// web/src/hooks/useRevokeGrant.ts
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { useApi } from "../api/ApiProvider";
import type { MutationResult, RevokeQueuedResult } from "../api/client";

export interface RevokeGrantVars {
  /** The request id — grants have no separate id of their own. */
  requestId: string;
  reason?: string;
}

/**
 * `POST /v1/grants/{request_id}/revoke`. No optimistic update. A pool-account
 * grant answers 202 `revoke_queued` (see `isRevokeQueued`): the row is still
 * live until the queue runs, but the lists are invalidated all the same. On success,
 * invalidate `["request", id]`, `["requests"]`, `["grants"]`, and `["audit"]` — same set as
 * approve/deny, since a revoke changes a request's terminal status too.
 */
export function useRevokeGrant() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<MutationResult | RevokeQueuedResult, Error, RevokeGrantVars>({
    mutationFn: (vars) => api.revokeGrant(vars.requestId, vars.reason),
    onSuccess: (_data, vars) =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ["request", vars.requestId] }),
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["grants"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]),
  });
}
