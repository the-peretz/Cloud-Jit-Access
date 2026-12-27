// web/src/api/workflows.ts
//
// Task 11 — approval-workflow bindings for the admin /workflows page,
// wrapping `GET/POST /v1/workflows`, `PUT/DELETE /v1/workflows/{workflow_id}`
// and `PUT /v1/workflows/order` (src/api/routers/workflows.py). Follows
// policies.ts line for line.
//
// Every route here is admin-only, so `useWorkflows` follows the deleted
// per-permission policy hooks' `enabled` pattern rather than firing
// unconditionally: for a non-admin the request is a guaranteed 403, and the
// caller already knows that from `useMe()` before this hook's queryFn would
// run.
//
// All four mutations invalidate `["workflows"]` and nothing else — no
// optimistic cache write, per the repo-wide invalidate-and-refetch rule that
// `readonly-guard.test.ts` enforces textually.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { Workflow, WorkflowWrite } from "./types";

/** The single query key every mutation below invalidates on success. */
export const WORKFLOWS_QUERY_KEY = ["workflows"] as const;

export function useWorkflows(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<Workflow[]>({
    queryKey: WORKFLOWS_QUERY_KEY,
    queryFn: async () => (await api.listWorkflows()).items,
    enabled: options.enabled ?? true,
  });
}

/**
 * `POST /v1/workflows`. `409 conflict` when a workflow with this exact
 * (case-insensitive, trimmed) name already exists — the UI surfaces the
 * server's own message, which tells the admin to edit the existing rule
 * instead.
 */
export function useCreateWorkflow() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<Workflow, Error, WorkflowWrite>({
    mutationFn: (body) => api.createWorkflow(body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: WORKFLOWS_QUERY_KEY }),
  });
}

export interface UpdateWorkflowVars {
  workflowId: string;
  body: WorkflowWrite;
}

/**
 * `PUT /v1/workflows/{workflow_id}` — a full REPLACE, never a patch. The
 * caller must always send the COMPLETE rule (see WorkflowsList's enabled
 * toggle): `core.workflows` rejects an empty `conditions` map, so a partial
 * body is a 400 at best and an unintentionally widened rule at worst.
 */
export function useUpdateWorkflow() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<Workflow, Error, UpdateWorkflowVars>({
    mutationFn: (vars) => api.updateWorkflow(vars.workflowId, vars.body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: WORKFLOWS_QUERY_KEY }),
  });
}

export interface DeleteWorkflowVars {
  workflowId: string;
}

/** `DELETE /v1/workflows/{workflow_id}` — 204, or `404 not_found` if unknown. */
export function useDeleteWorkflow() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<void, Error, DeleteWorkflowVars>({
    mutationFn: (vars) => api.deleteWorkflow(vars.workflowId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: WORKFLOWS_QUERY_KEY }),
  });
}

/**
 * `PUT /v1/workflows/order`. The caller MUST pass every stored workflow's id,
 * in the desired precedence order — `reorder_workflows` 400s a list that
 * omits any stored row (Ruling 26 of this phase's ledger), because the UI is
 * the only caller and `useWorkflows` always holds the full, unpaginated set.
 *
 * The array ORDER is the payload: it IS the new precedence. This hook (and
 * `ApiClient.reorderWorkflows` beneath it) must never sort, dedupe, or
 * set-ify the id list on the way out — doing so would silently scramble
 * which rule wins.
 */
export function useReorderWorkflows() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<Workflow[], Error, string[]>({
    mutationFn: async (workflowIds) => (await api.reorderWorkflows(workflowIds)).items,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: WORKFLOWS_QUERY_KEY }),
  });
}

export type { Workflow, WorkflowWrite };
