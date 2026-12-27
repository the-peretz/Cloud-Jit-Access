// web/src/api/config.ts
//
// Task 14 — the global auto-approve toggle bindings for the admin Settings
// page. `GET /v1/config/auto-approve` (routers/config.py `read_auto_approve`)
// accepts ANY authenticated principal — unlike `useApiKeys`, this hook needs
// no `enabled` gate: it is never a guaranteed 403, and the toggle only ever
// renders under Settings' own admin gate anyway (see AutoApproveToggle.tsx).
//
// `PUT /v1/config/auto-approve` (`update_auto_approve`) is admin-only —
// `_require_admin_actor` 403s a non-admin human or a key lacking
// `approvals:write` — and always returns the SAME envelope shape as the GET,
// `{auto_approve: bool}`, echoing back the value it just wrote.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";

/** The query key both the read and the write's invalidation share. */
export const AUTO_APPROVE_QUERY_KEY = ["config", "auto-approve"] as const;

export function useAutoApprove() {
  const api = useApi();
  return useQuery({
    queryKey: AUTO_APPROVE_QUERY_KEY,
    queryFn: () => api.getAutoApprove(),
  });
}

export interface SetAutoApproveVars {
  enabled: boolean;
}

/**
 * `PUT /v1/config/auto-approve`. No optimistic cache write here (the
 * component that calls this owns its own component-local optimistic display
 * value and rolls it back once the mutation settles) — this hook invalidates
 * in `onSettled`, DELIBERATELY not `onSuccess`.
 *
 * WHY `onSettled`, NOT `onSuccess` (a real bug this fixes, found in review).
 * A PUT that reaches `set_auto_approve_enabled` and writes the new value, but
 * then fails at the TRANSPORT layer on the way back (e.g. a 504 after the
 * write already committed), is exactly the case `onSuccess` cannot see: the
 * mutation rejects, `onSuccess` never runs, nothing is invalidated, and the
 * component (which clears its optimistic override on error) falls back to
 * the STALE cached value — confidently wrong, with no refetch ever queued to
 * correct it. `onSettled` runs on both branches, so a refetch is guaranteed
 * regardless of whether the mutation's own promise resolved or rejected.
 *
 * THE RETURN IS LOAD-BEARING (a second real bug, found in a later review
 * round of THIS fix). TanStack's mutation machinery `await`s whatever
 * `onSettled` returns before flipping `isPending` back to `false` — an
 * expression body here, not a brace body that discards the promise, is what
 * makes `invalidateQueries`'s returned promise (which itself awaits the
 * actual refetch, not merely marking the query stale) something the
 * mutation genuinely waits on. A brace body — `onSettled: () => {
 * queryClient.invalidateQueries(...); }` — starts the refetch but returns
 * `undefined`, so `isPending` goes `false` and the component's
 * settle-triggered effect drops `pendingValue` to `null` IMMEDIATELY, before
 * the network round-trip completes: `displayedValue` then falls back to the
 * STALE pre-mutation `query.data` for the whole refetch window, on a switch
 * that `disabled={mutation.isPending || query.isPending}` (not the
 * background-refetch-blind `query.isFetching`) leaves fully clickable. The
 * pre-fix `onSuccess`-only code never had this window — the regression was
 * introduced by this very `onSettled` fix and only shows up because
 * `isPending` is now the signal the component keys its clearing effect off
 * of. `invalidateQueries` itself cannot hang the mutation open forever: its
 * internal `refetchQueries` swallows a failing GET rather than rejecting the
 * outer promise, so `onSettled` still resolves promptly even if the refetch
 * itself errors.
 */
export function useSetAutoApprove() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<{ auto_approve: boolean }, Error, SetAutoApproveVars>({
    mutationFn: (vars) => api.updateAutoApprove(vars.enabled),
    onSettled: () => queryClient.invalidateQueries({ queryKey: AUTO_APPROVE_QUERY_KEY }),
  });
}

// The Phase 7 deny-by-default posture toggle's read/write hooks and query
// key lived here and were deleted in Task 10, which replaced the whole
// per-permission access-control model (and its posture) with the ordered
// ruleset's `default_action` — see RulesSection.tsx and web/src/api/rules.ts.
