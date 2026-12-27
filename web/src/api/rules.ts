// web/src/api/rules.ts
//
// Task 9 — the ordered access ruleset bindings for the admin Settings page,
// wrapping `GET/PUT /v1/rules` (src/api/routers/rules.py). Deliberately
// list-level, not per-rule CRUD, mirroring the router: ordering is the whole
// point, and only a whole-document conditional write can commit
// add/edit/delete/reorder/posture atomically.
//
// `useSaveRuleset` follows `useSetAutoApprove`'s (and the deleted per-
// permission posture toggle's) `onSettled`-invalidates shape (see config.ts's
// long docblock for why): a
// PUT that commits server-side but fails in transit must still trigger a
// refetch, so invalidation happens on BOTH success and failure, and the
// EXPRESSION BODY return is load-bearing — TanStack awaits whatever
// `onSettled` returns before flipping `isPending` back to `false`.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { ApiError } from "./ApiError";
import type { Ruleset, RulesetWrite } from "./types";

/** The query key both the read and the write's invalidation share. */
export const RULES_QUERY_KEY = ["rules"] as const;

export function useRuleset() {
  const api = useApi();
  return useQuery<Ruleset>({
    queryKey: RULES_QUERY_KEY,
    queryFn: () => api.getRuleset(),
  });
}

/**
 * `PUT /v1/rules`. `409 conflict` (typed here as `ApiError` so callers can
 * key off `error.code === "conflict"` directly, without a cast) means the
 * stored document changed since the caller's last `useRuleset()` read — the
 * caller must reload and re-apply, not retry the same `version` blindly.
 *
 * `onSettled`, NOT `onSuccess` — see config.ts's docblock for the full case:
 * a PUT that reaches the server and commits but then fails in transit (e.g. a
 * 504 after the write already landed) is exactly what `onSuccess` cannot see,
 * so invalidation must run on both branches. The expression-body return is
 * load-bearing for the same reason documented there: TanStack awaits it
 * before flipping `isPending` back to `false`.
 */
export function useSaveRuleset() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<Ruleset, ApiError, RulesetWrite>({
    mutationFn: (body) => api.updateRuleset(body),
    onSettled: () => queryClient.invalidateQueries({ queryKey: RULES_QUERY_KEY }),
  });
}

export type { Ruleset, RulesetWrite };
