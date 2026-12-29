// web/src/api/directory.ts
//
// Task 16b — the two ADMIN READS the policy editor needs, which Task 16
// reported as API gaps and worked around locally.
//
// WHY THESE ARE NOT THE HOOKS THAT ALREADY EXIST:
//
//  * `useScimGroups` is NOT the deleted per-permission policy list hook.
//    Task 16 derived its group options from the groups some policy already
//    referenced, so a group nobody had
//    policied yet was unofferable — meaning an admin could never author the
//    FIRST policy for a group, which is the phase's primary workflow.
//  * `useAdminPermissions` is NOT `useRoles`. `useRoles` reads
//    `GET /v1/roles`, which is ELIGIBILITY-FILTERED (Task 11) because it feeds
//    a REQUEST picker. Sourcing a policy editor from it would make a
//    permission un-policyable the moment the admin themselves became
//    ineligible for it — a policy editor that cannot express the rule it
//    exists to edit. The two must stay distinct hooks against distinct routes;
//    "reuse useRoles" is the exact mistake this file exists to prevent.
//
// Both routes are READ-ONLY, for admins and console `rules` or `workflows`
// readers. There is no mutation here, so
// nothing in this file invalidates a query key and `readonly-guard.test.ts`'s
// write-method counts must NOT move because of it.
import { useQuery } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { AdminPermission, ScimGroup } from "./types";

export const SCIM_GROUPS_QUERY_KEY = ["scim-groups"] as const;
export const ADMIN_PERMISSIONS_QUERY_KEY = ["admin-permissions"] as const;

/**
 * `GET /v1/scim/groups` — every LIVE directory group.
 *
 * Live only: a dangling id a policy still references is deliberately absent,
 * and RuleDialog re-adds it for that one rule from the rule's own
 * `principal.groups`. That split is what stops a stale id being attached to a
 * DIFFERENT rule by accident.
 *
 * Follows the deleted per-permission policy list hook's `enabled` idiom —
 * for a non-admin the request is a guaranteed 403 and the caller already
 * knows that from `useMe()`.
 */
export function useScimGroups(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<ScimGroup[]>({
    queryKey: SCIM_GROUPS_QUERY_KEY,
    queryFn: async () => (await api.listScimGroups()).items,
    enabled: options.enabled ?? true,
  });
}

/**
 * `GET /v1/admin/permissions` — the UNFILTERED authoring catalog, every
 * provider in one call.
 *
 * One call rather than one per provider: the route makes `provider` optional
 * precisely so the dialog can build its whole `Record<provider, string[]>`
 * vocabulary up front, without a refetch every time the provider select
 * changes.
 */
export function useAdminPermissions(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<AdminPermission[]>({
    queryKey: ADMIN_PERMISSIONS_QUERY_KEY,
    queryFn: async () => (await api.listAdminPermissions()).items,
    enabled: options.enabled ?? true,
  });
}

export type { AdminPermission, ScimGroup };
