// web/src/api/consoleRoles.ts
//
// Named console roles for the Settings page, wrapping `GET/PUT /v1/console-roles`.
// Follows rules.ts. A 404 `feature_disabled` is an answer, not a failure: it is
// how the console learns the feature is off. No `retry` option here on purpose:
// the global policy in `createQueryClient` already skips 401/403/404, and a
// per-query `retry` would replace it.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { ApiError } from "./ApiError";
import type { ConsoleRole, ConsoleRolesDocument } from "./types";

export const CONSOLE_ROLES_QUERY_KEY = ["console-roles"] as const;

export function useConsoleRoles({ enabled }: { enabled: boolean }) {
  const api = useApi();
  return useQuery<ConsoleRolesDocument, ApiError>({
    queryKey: CONSOLE_ROLES_QUERY_KEY,
    queryFn: () => api.getConsoleRoles(),
    enabled,
  });
}

/** `409 conflict` (stale version): the caller must reload and re-apply. */
export function useSaveConsoleRoles() {
  const api = useApi();
  const queryClient = useQueryClient();
  return useMutation<ConsoleRolesDocument, ApiError, { roles: ConsoleRole[]; version: number }>({
    mutationFn: (body) => api.updateConsoleRoles(body),
    // `onSettled`, not `onSuccess`: a 409 (or a write that landed before the
    // response failed) must refresh the cache too. The returned promise is
    // awaited before `isPending` flips, as in rules.ts.
    onSettled: () => queryClient.invalidateQueries({ queryKey: CONSOLE_ROLES_QUERY_KEY }),
  });
}

export type { ConsoleRole, ConsoleRolesDocument };
