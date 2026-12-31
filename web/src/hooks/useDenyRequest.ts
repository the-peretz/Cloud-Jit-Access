// web/src/hooks/useDenyRequest.ts
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { useApi } from "../api/ApiProvider";
import type { MutationResult } from "../api/client";

export interface DenyRequestVars {
  requestId: string;
  reason: string;
}

/**
 * `POST /v1/requests/{id}/deny`. No optimistic update. On success, invalidate
 * `["request", id]`, `["requests"]`, `["grants"]`, and `["audit"]` — same set as approve, since
 * a deny is the other resolution of the same pending request.
 */
export function useDenyRequest() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<MutationResult, Error, DenyRequestVars>({
    mutationFn: (vars) => api.denyRequest(vars.requestId, vars.reason),
    onSuccess: (_data, vars) =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ["request", vars.requestId] }),
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["grants"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]),
  });
}
