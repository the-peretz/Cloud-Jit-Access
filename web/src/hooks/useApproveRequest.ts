// web/src/hooks/useApproveRequest.ts
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { useApi } from "../api/ApiProvider";
import type { MutationResult } from "../api/client";

export interface ApproveRequestVars {
  requestId: string;
}

/**
 * `POST /v1/requests/{id}/approve`. No optimistic update — a concurrent
 * approve/deny elsewhere can make this a 409, and the cache must not show a
 * state the server never confirmed. On success, invalidate `["request", id]`,
 * `["requests"]`, `["grants"]` (approval can create a grant), and `["audit"]`.
 */
export function useApproveRequest() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<MutationResult, Error, ApproveRequestVars>({
    mutationFn: (vars) => api.approveRequest(vars.requestId),
    onSuccess: (_data, vars) =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ["request", vars.requestId] }),
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["grants"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]),
  });
}
