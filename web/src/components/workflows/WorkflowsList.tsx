// web/src/components/workflows/WorkflowsList.tsx
//
// Task 11 — the ordered-rule table for the admin /workflows page. Mirrors
// the deleted per-permission policy table's shape: the shared `Table`/`TableHeader`/
// `TableRow`/`TableHead`/`TableBody`/`TableCell` primitives, `ConfirmDialog`
// for delete, and the same LOCAL-optimistic-value idiom (`useState` +
// `useEffect` clearing on `!isPending`) for the enabled toggle — never a
// query-cache write (readonly-guard.test.ts bans that outright). The reorder
// controls need no local optimistic value of their own: they are disabled
// outright while `useReorderWorkflows` is pending (`reorderPending` below),
// and the list re-renders from the invalidated refetch once it settles.
//
// REORDER SENDS THE FULL LIST, ALWAYS (Ruling 26, this phase's ledger).
// `reorder_workflows` 400s a `workflow_ids` list that omits any stored row,
// server-side — so the up/down controls below always derive the NEW order
// from the CURRENT full list (`workflows`, already priority-ordered) rather
// than sending only the moved pair. The array order IS the payload; it is
// never sorted, deduped, or set-ified on the way to the wire.
//
// THE ENABLED TOGGLE SENDS THE FULL RULE, NOT A PATCH. PUT is a replace, and
// `core.workflows` rejects an empty `conditions` map, so a partial body is a
// 400 at best and an unintentionally widened rule at worst — the toggle
// always echoes back every field of the row it is flipping, changing only
// `enabled`.
import { useEffect, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { EmptyState } from "../EmptyState";
import { ErrorState } from "../ErrorState";
import { Skeleton } from "../ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../ui/table";
import { ConfirmDialog } from "../settings/ConfirmDialog";
import { WorkflowDialog, type WorkflowAccountOption } from "./WorkflowDialog";
import {
  useCreateWorkflow,
  useDeleteWorkflow,
  useReorderWorkflows,
  useUpdateWorkflow,
  useWorkflows,
} from "../../api/workflows";
import { useAdminPermissions, useScimGroups } from "../../api/directory";
import { useAccounts } from "../../hooks/useAccounts";
import { useMe } from "../../api/ApiProvider";
import { canEdit, canView } from "../../lib/consolePermissions";
import { useProviders } from "../../hooks/useProviders";
import type { Workflow, WorkflowConditions, WorkflowWrite } from "../../api/types";
import { LEGACY_PROVIDER_IDS, orderProviderIds } from "../../lib/searchParams";

/** The providers `SUPPORTED_CLOUD_PROVIDERS` accepts (services/revocation.py) — same list the ordered access-rules console uses. */

/**
 * One human-readable chip per populated condition key, in a stable order.
 * `requester_group_ids` renders the raw scim_id list -- Task 11 has no
 * directory-join endpoint wired into this view, unlike the ordered
 * access-rules console, which the plan does not ask this task to add.
 */
function conditionChips(conditions: WorkflowConditions): string[] {
  const chips: string[] = [];
  if (conditions.providers_in?.length) chips.push(`providers: ${conditions.providers_in.join(", ")}`);
  if (conditions.providers_not_in?.length) {
    chips.push(`not providers: ${conditions.providers_not_in.join(", ")}`);
  }
  if (conditions.permissions_in?.length) {
    chips.push(`permissions: ${conditions.permissions_in.join(", ")}`);
  }
  if (conditions.account_ids_in?.length) {
    chips.push(`accounts: ${conditions.account_ids_in.join(", ")}`);
  }
  if (conditions.account_ids_not_in?.length) {
    chips.push(`not accounts: ${conditions.account_ids_not_in.join(", ")}`);
  }
  if (conditions.requester_group_ids?.length) {
    chips.push(`groups: ${conditions.requester_group_ids.join(", ")}`);
  }
  if (conditions.requested_duration_gte != null) {
    chips.push(`duration ≥ ${conditions.requested_duration_gte}h`);
  }
  if (conditions.requested_duration_lte != null) {
    chips.push(`duration ≤ ${conditions.requested_duration_lte}h`);
  }
  return chips;
}

/** "Approve · 4h" when the action overrides duration, "Approve · original duration" otherwise. */
function actionSummary(workflow: Workflow): string {
  return workflow.action.duration_hours != null
    ? `Approve · ${workflow.action.duration_hours}h`
    : "Approve · original duration";
}

export function WorkflowsList() {
  const createWorkflow = useCreateWorkflow();
  const updateWorkflow = useUpdateWorkflow();
  const deleteWorkflow = useDeleteWorkflow();
  const reorderWorkflows = useReorderWorkflows();
  // Seeing the rules and changing them are separate: a console `workflows`
  // viewer gets the list with no control that writes.
  const me = useMe();
  const mayEdit = canEdit(me.data, "workflows");
  const canRead = canView(me.data, "workflows");
  const query = useWorkflows({ enabled: canRead });
  // The builder dialog's own option lists — same reads the ordered access-rules
  // console already uses for the identical reason: an admin must be able to
  // author the FIRST rule naming a group nobody has referenced yet, and a
  // permission the admin catalog carries even when the admin themselves is
  // ineligible for it. The server refuses them to anyone without the area, so
  // they are not asked for.
  const groups = useScimGroups({ enabled: canRead });
  const permissions = useAdminPermissions({ enabled: canRead });
  const accounts = useAccounts();
  const providers = useProviders(canRead ? "all" : undefined);
  const workflowProviders = orderProviderIds([...(providers.data?.items.map((item) => item.id) ?? LEGACY_PROVIDER_IDS), "github"]);

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<Workflow | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Workflow | null>(null);
  // Same LOCAL-optimistic-value idiom as AutoApproveToggle: set on the click
  // that fires the mutation, cleared unconditionally once the mutation
  // SETTLES, at which point the invalidated refetch is already the sole
  // source of truth again.
  //
  // A SINGLE nullable value, NOT a map keyed by workflow_id. `useUpdateWorkflow`
  // is one shared `useMutation` instance for the whole list (same as
  // `AutoApproveToggle`'s single mutation) — it can only ever track ONE
  // in-flight call, so `updateWorkflow.isPending` reflects only the LATEST
  // row toggled, never "is any row's toggle in flight". A per-row map keyed
  // off that single pending flag does not buy per-row independence: the
  // moment `isPending` goes false (whichever row's request settled last), the
  // clearing effect would wipe every row's optimistic echo at once, snapping
  // an UNRELATED row still-in-flight back to its stale server value
  // mid-mutation. Tracking exactly one `{workflowId, enabled}` pair makes
  // that constraint explicit instead of implying an independence the shared
  // mutation cannot provide.
  const [pendingEnabled, setPendingEnabled] = useState<{ workflowId: string; enabled: boolean } | null>(
    null,
  );

  useEffect(() => {
    if (!updateWorkflow.isPending) setPendingEnabled(null);
  }, [updateWorkflow.isPending]);

  // Already priority-ordered by the server (`list_workflows()`'s own sort);
  // rendered in that order verbatim rather than re-sorted client-side.
  const workflows = query.data ?? [];

  function toggleEnabled(workflow: Workflow) {
    const nextEnabled = !(
      (pendingEnabled?.workflowId === workflow.workflow_id ? pendingEnabled.enabled : undefined) ??
      workflow.enabled
    );
    setPendingEnabled({ workflowId: workflow.workflow_id, enabled: nextEnabled });
    updateWorkflow.mutate({
      workflowId: workflow.workflow_id,
      // The FULL rule, changing only `enabled` -- PUT is a replace.
      body: {
        name: workflow.name,
        description: workflow.description ?? undefined,
        enabled: nextEnabled,
        priority: workflow.priority,
        conditions: workflow.conditions,
        action: workflow.action,
      },
    });
  }

  /**
   * Move the row at `index` one rank up or down within the CURRENT full
   * list, then send the WHOLE reordered id list -- never only the moved
   * pair. `reorder_workflows` 400s a partial list (Ruling 26), and this is
   * the only caller that can ever supply the full set (`useWorkflows` is an
   * unpaginated scan), so there is no "send less" option that is also correct.
   */
  function move(index: number, direction: -1 | 1) {
    const targetIndex = index + direction;
    if (targetIndex < 0 || targetIndex >= workflows.length) return;
    const ids = workflows.map((w) => w.workflow_id);
    const [moved] = ids.splice(index, 1);
    ids.splice(targetIndex, 0, moved!);
    reorderWorkflows.mutate(ids);
  }

  function closeDialog() {
    setDialogOpen(false);
    setEditTarget(null);
  }

  async function handleDialogSubmit(values: WorkflowWrite) {
    if (editTarget) {
      // Editing keeps the row's OWN priority — the dialog does not offer a
      // reorder control, and reordering already has its own dedicated up/down
      // affordance in this list, which sends its own explicit priorities.
      await updateWorkflow.mutateAsync({
        workflowId: editTarget.workflow_id,
        body: { ...values, priority: editTarget.priority },
      });
    } else {
      // A brand-new rule defaults to LOWEST precedence (server's `_sort_key`
      // sorts ascending, so a smaller number wins FIRST): the dialog has no
      // way to know the current list, and `WorkflowDialog` itself has no
      // sensible default to send. Placing a new rule at the highest
      // precedence by accident (e.g. `priority: 0`) would make it win before
      // every existing rule the admin has already ordered — the opposite of
      // "review and promote once it looks right". Matches the reorder
      // convention (`core.reorder_workflows`: `(index + 1) * 10`), so a new
      // rule slots in cleanly below the last reordered row without colliding.
      await createWorkflow.mutateAsync({ ...values, priority: (workflows.length + 1) * 10 });
    }
    closeDialog();
  }

  // The UNFILTERED admin permission catalog, flattened -- the dialog's
  // condition editor offers every provider's permissions together (a rule can
  // name `permissions_in` without a `providers_in` alongside it), unlike
  // the deleted per-permission policy dialog's per-provider split, which
  // existed there because that dialog locked provider+permission together
  // as policy IDENTITY. A workflow condition has no such identity constraint.
  const permissionNames = (permissions.data ?? []).map((p) => p.name);
  const accountOptions: WorkflowAccountOption[] = (accounts.data ?? []).map((a) => ({
    account_id: a.account_id,
    label: a.label,
  }));

  // After every hook. A failed `/v1/me`
  // is not a refusal, and a failed REFETCH keeps the last answer so an open
  // form survives it. While it is pending the disabled list query stays
  // `isPending`, so the skeleton below shows.
  if (me.isError && !me.data) {
    return <ErrorState error={me.error} onRetry={() => void me.refetch()} />;
  }
  if (me.data && !canRead) {
    return (
      <div data-testid="workflows-refused">
        <EmptyState
          title="Workflow view access is required"
          description="You need the Workflows view to see these rules; an administrator can grant it."
        />
      </div>
    );
  }

  return (
    <section aria-labelledby="workflows-heading">
      {mayEdit && (
        <div className="mb-4 flex justify-end">
          <Button
            variant="outline"
            onClick={() => {
              setEditTarget(null);
              setDialogOpen(true);
            }}
            disabled={
              permissions.isPending ||
              permissions.isError ||
              accounts.isPending ||
              accounts.isError
            }
          >
            New workflow
          </Button>
          {accounts.isError && (
            <p role="status" className="mt-2 text-xs text-danger">
              The account list could not be loaded, so a rule cannot be scoped to
              accounts right now. Retry in a moment.
            </p>
          )}
        </div>
      )}
      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : workflows.length === 0 ? (
        <EmptyState
          title="No approval workflows"
          description={
            mayEdit
              ? "Every request currently goes through manual approval. Add a workflow to auto-approve requests matching specific conditions."
              : "Every request currently goes through manual approval."
          }
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">Workflows</caption>
            <TableHeader>
              <TableRow>
                {mayEdit && (
                  <TableHead>
                    <span className="sr-only">Reorder</span>
                  </TableHead>
                )}
                <TableHead>Name</TableHead>
                <TableHead>Conditions</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Enabled</TableHead>
                {mayEdit && (
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {workflows.map((workflow, index) => (
                <WorkflowRow
                  key={workflow.workflow_id}
                  workflow={workflow}
                  canEdit={mayEdit}
                  enabled={
                    pendingEnabled?.workflowId === workflow.workflow_id
                      ? pendingEnabled.enabled
                      : workflow.enabled
                  }
                  isFirst={index === 0}
                  isLast={index === workflows.length - 1}
                  reorderPending={reorderWorkflows.isPending}
                  togglePending={updateWorkflow.isPending}
                  onMoveUp={() => move(index, -1)}
                  onMoveDown={() => move(index, 1)}
                  onToggle={() => toggleEnabled(workflow)}
                  onEdit={() => {
                    setEditTarget(workflow);
                    setDialogOpen(true);
                  }}
                  onDelete={() => setDeleteTarget(workflow)}
                />
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {reorderWorkflows.isError && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {reorderWorkflows.error instanceof Error
            ? reorderWorkflows.error.message
            : "Something went wrong."}
        </div>
      )}

      {updateWorkflow.isError && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {updateWorkflow.error instanceof Error
            ? updateWorkflow.error.message
            : "Something went wrong."}
        </div>
      )}

      {deleteTarget && (
        <ConfirmDialog
          open
          title="Delete workflow"
          confirmLabel="Confirm delete"
          isPending={deleteWorkflow.isPending}
          error={deleteWorkflow.isError ? deleteWorkflow.error : null}
          onCancel={() => setDeleteTarget(null)}
          onConfirm={() => {
            deleteWorkflow.mutate(
              { workflowId: deleteTarget.workflow_id },
              { onSuccess: () => setDeleteTarget(null) },
            );
          }}
        >
          <p className="text-sm text-ink">
            This removes <span className="font-medium">{deleteTarget.name}</span>. Requests that
            would have matched this rule fall through to manual approval (or the next rule in
            priority order).
          </p>
        </ConfirmDialog>
      )}

      {/* Mount/unmount conditionally, never rendered-but-closed -- matching
          the deleted per-permission policy dialog's mounting idiom. */}
      {dialogOpen && (
        <WorkflowDialog
          open
          workflow={editTarget ?? undefined}
          groups={groups.data ?? []}
          providers={workflowProviders}
          permissions={permissionNames}
          accounts={accountOptions}
          onSubmit={handleDialogSubmit}
          onClose={closeDialog}
        />
      )}

      {/* Referenced by workflows-heading above via a page-level <h1> that
          the plan's own note says must be selectable by role -- WorkflowsPage
          renders it, this section only needs the aria-labelledby target to
          resolve, which the page's own id already provides. */}
    </section>
  );
}

function WorkflowRow({
  workflow,
  canEdit,
  enabled,
  isFirst,
  isLast,
  reorderPending,
  togglePending,
  onMoveUp,
  onMoveDown,
  onToggle,
  onEdit,
  onDelete,
}: {
  workflow: Workflow;
  canEdit: boolean;
  enabled: boolean;
  isFirst: boolean;
  isLast: boolean;
  reorderPending: boolean;
  togglePending: boolean;
  onMoveUp: () => void;
  onMoveDown: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const chips = conditionChips(workflow.conditions);

  return (
    <TableRow className={enabled ? undefined : "opacity-50"}>
      {canEdit && (
        <TableCell>
          <div className="flex flex-col gap-1">
            <button
              type="button"
              aria-label="Move up"
              onClick={onMoveUp}
              disabled={isFirst || reorderPending}
              className="rounded border border-border-subtle px-1.5 py-0.5 text-xs text-ink-muted disabled:opacity-40"
            >
              ↑
            </button>
            <button
              type="button"
              aria-label="Move down"
              onClick={onMoveDown}
              disabled={isLast || reorderPending}
              className="rounded border border-border-subtle px-1.5 py-0.5 text-xs text-ink-muted disabled:opacity-40"
            >
              ↓
            </button>
          </div>
        </TableCell>
      )}
      <TableCell>
        <div className="font-medium text-ink">{workflow.name}</div>
        {workflow.description && (
          <div className="text-xs text-ink-muted">{workflow.description}</div>
        )}
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1">
          {chips.length === 0 ? (
            <span className="text-xs text-ink-muted">—</span>
          ) : (
            chips.map((chip) => (
              <Badge key={chip} tone="neutral">
                {chip}
              </Badge>
            ))
          )}
        </div>
      </TableCell>
      <TableCell>{actionSummary(workflow)}</TableCell>
      <TableCell>
        {canEdit ? (
          <button
            id={`workflow-enabled-${workflow.workflow_id}`}
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label="Enabled"
            onClick={onToggle}
            disabled={togglePending}
            aria-busy={togglePending}
            className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:pointer-events-none disabled:opacity-50 ${
              enabled ? "bg-accent" : "bg-border-subtle"
            }`}
          >
            <span
              className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                enabled ? "translate-x-4.5" : "translate-x-1"
              }`}
            />
          </button>
        ) : (
          <span className="text-ink-muted">{enabled ? "On" : "Off"}</span>
        )}
      </TableCell>
      {canEdit && (
        <TableCell>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={onEdit}>
              Edit
            </Button>
            <Button variant="outline" size="sm" onClick={onDelete}>
              Delete
            </Button>
          </div>
        </TableCell>
      )}
    </TableRow>
  );
}
