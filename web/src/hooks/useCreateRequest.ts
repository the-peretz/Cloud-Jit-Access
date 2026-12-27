// web/src/hooks/useCreateRequest.ts
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { useApi } from "../api/ApiProvider";
import type { MutationResult } from "../api/client";
import type { Provider } from "../api/types";

export interface CreateRequestVars {
  provider: Provider;
  accountId: string;
  role: string;
  justification: string;
  /** Admin-only server-side; the API 403s a non-admin naming anyone else. */
  requesterEmail?: string;
  /**
   * Task 12: the override the requester chose in NewRequestDialog's duration
   * select, or omitted for "Role default". Server-side
   * (`routers/write_requests.py::CreateRequestBody.duration_hours`) is
   * `int | None` with a shape-only >=1 validator; the ROLE-relative ceiling is
   * re-checked by `core.requests.create_request` against the account's own
   * catalog, since that is a DynamoDB read the client cannot authoritatively
   * pre-empt. Omitted entirely when unset (never `null`/`0`/a string) — see
   * NewRequestDialog for why (Ruling 30, this phase's ledger).
   */
  durationHours?: number;
  /** Generated once per submit attempt by the caller and reused across retries. */
  idempotencyKey: string;
}

/**
 * `POST /v1/requests`. Zero business logic here: this hook translates
 * hook-shaped vars into the wire body and calls the client — it does not
 * decide what a valid request looks like.
 *
 * No optimistic update. On success, invalidate `["requests"]` and
 * `["grants"]` so both lists refetch and pick up the new row; a concurrent
 * admin action elsewhere means the cache cannot be trusted to predict the
 * server's state.
 */
export function useCreateRequest() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<MutationResult, Error, CreateRequestVars>({
    mutationFn: (vars) =>
      api.createRequest(
        {
          provider: vars.provider,
          account_id: vars.accountId,
          role: vars.role,
          justification: vars.justification,
          ...(vars.requesterEmail !== undefined ? { requester_email: vars.requesterEmail } : {}),
          ...(vars.durationHours !== undefined ? { duration_hours: vars.durationHours } : {}),
        },
        vars.idempotencyKey,
      ),
    onSuccess: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["grants"] }),
      ]),
  });
}
