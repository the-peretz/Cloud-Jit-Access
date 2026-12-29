// web/src/components/settings/RolesSection.tsx
//
// Named console roles, backed by `useConsoleRoles`/`useSaveConsoleRoles`
// (`GET/PUT /v1/console-roles`). Mounted by SettingsPage for full admins ONLY.
//
// Same draft discipline as RulesSection: every add/edit/delete mutates a local
// draft of the WHOLE role list, and Save sends it with the loaded `version`.
// The draft is seeded only while null and cleared only after a successful save
// or an explicit Reload, so the refetch a 409 triggers never clobbers edits.
//
// `feature_disabled` (404) is how the console learns the flag is off: the
// section then renders nothing at all. While loading it shows a skeleton so the
// off state is never flashed; any other error shows ErrorState.
import { useState } from "react";
import { Button } from "../ui/button";
import { EmptyState } from "../EmptyState";
import { ErrorState } from "../ErrorState";
import { Skeleton } from "../ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../ui/table";
import { ConfirmDialog } from "./ConfirmDialog";
import { AREA_LABELS, RoleDialog } from "./RoleDialog";
import { useConsoleRoles, useSaveConsoleRoles } from "../../api/consoleRoles";
import { ApiError } from "../../api/ApiError";
import type { ConsoleRole } from "../../api/types";

const ROLES_MAX = 50;

interface Draft {
  roles: ConsoleRole[];
  /** The roles as fetched; `dirty` is a comparison against this. */
  base: ConsoleRole[];
  /** The fetched version these roles are based on; sent with Save. */
  version: number;
}

function people(n: number): string {
  return `${n} ${n === 1 ? "person" : "people"}`;
}

export function RolesSection() {
  const query = useConsoleRoles({ enabled: true });
  const save = useSaveConsoleRoles();

  // The draft carries the document it was seeded from (`version`, `base`), so
  // Save always sends the version its roles were based on and `dirty` compares
  // against its own base, never against whatever the cache holds now.
  const [draft, setDraft] = useState<Draft | null>(null);
  // True from a Reload click until the refetch has landed: the draft must be
  // seeded from the REFETCHED document, never from the stale cache entry.
  const [reloading, setReloading] = useState(false);
  // A discriminated state: a role id is a slug and could equal any marker string.
  const [dialog, setDialog] = useState<
    { mode: "create" } | { mode: "edit"; id: string } | null
  >(null);
  const [deleteTarget, setDeleteTarget] = useState<ConsoleRole | null>(null);

  const loaded = query.data;
  if (loaded && draft === null && !reloading && !query.isFetching) {
    setDraft({ roles: loaded.roles, base: loaded.roles, version: loaded.version });
  }

  if (query.error instanceof ApiError && query.error.code === "feature_disabled") {
    return null;
  }

  const isConflict =
    save.isError && save.error instanceof ApiError && save.error.code === "conflict";
  const dirty = draft !== null && JSON.stringify(draft.roles) !== JSON.stringify(draft.base);
  const roles = draft?.roles ?? [];
  const editing = dialog?.mode === "edit" ? roles.find((r) => r.id === dialog.id) : undefined;

  function handleSave() {
    if (!draft || isConflict) return;
    save.mutate(
      { roles: draft.roles, version: draft.version },
      {
        // Guarded on `!error`: a 409 also settles, and clearing then would
        // discard the edits the conflict alert says are kept until Reload.
        onSettled: (_data, error) => {
          if (!error) setDraft(null);
        },
      },
    );
  }

  function handleReload() {
    save.reset();
    setDraft(null);
    setReloading(true);
    void query.refetch().finally(() => setReloading(false));
  }

  function handleSubmit(role: ConsoleRole) {
    setDraft((prev) => {
      if (!prev) return prev;
      const list = prev.roles;
      return {
        ...prev,
        roles: list.some((r) => r.id === role.id)
          ? list.map((r) => (r.id === role.id ? role : r))
          : [...list, role],
      };
    });
    setDialog(null);
  }

  return (
    <section className="mt-8" aria-labelledby="console-roles-heading">
      <header className="mb-4 flex items-start justify-between gap-4">
        <div>
          <h2 id="console-roles-heading" className="text-[15px] font-bold text-ink">
            Roles
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            Let people use parts of Settings or admin pages without making them full admins.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {dirty && (
            <span role="status" className="text-xs font-bold text-status-wait">
              Unsaved changes
            </span>
          )}
          <Button
            variant="outline"
            onClick={() => setDialog({ mode: "create" })}
            disabled={loaded === undefined || draft === null || roles.length >= ROLES_MAX}
          >
            + New role
          </Button>
          <Button onClick={handleSave} disabled={!dirty || save.isPending || isConflict}>
            {save.isPending ? "Saving…" : "Save"}
          </Button>
        </div>
      </header>

      {isConflict && (
        <div
          role="alert"
          className="mb-4 flex items-center justify-between gap-4 rounded-md border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-ink"
        >
          <span>
            Someone else saved a newer version. Reload to get it — your unsaved edits will be
            lost.
          </span>
          <Button variant="outline" size="sm" onClick={handleReload}>
            Reload
          </Button>
        </div>
      )}

      {!isConflict && save.isError && (
        <div
          role="alert"
          className="mb-4 rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {save.error instanceof Error ? save.error.message : "Something went wrong."}
        </div>
      )}

      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.isPending || draft === null || loaded === undefined ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : (
        <>
          {roles.length === 0 ? (
            <EmptyState
              title="No roles yet"
              description="Create a role to give specific people access to parts of Settings or admin pages."
            />
          ) : (
            <div className="overflow-hidden rounded-lg border border-border-subtle bg-surface">
              <Table>
                <caption className="sr-only">Console roles</caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>People</TableHead>
                    <TableHead>Access</TableHead>
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {roles.map((role) => {
                    const levels = loaded.areas
                      .filter((a) => role.permissions[a.key] !== undefined)
                      .map(
                        (a) =>
                          `${AREA_LABELS[a.key]}: ${role.permissions[a.key] === "edit" ? "Edit" : "Read"}`,
                      );
                    return (
                      <TableRow key={role.id}>
                        <TableCell>
                          <div className="font-medium text-ink">{role.name}</div>
                          {role.description && (
                            <div className="text-xs text-ink-muted">{role.description}</div>
                          )}
                        </TableCell>
                        <TableCell>{people(role.members.length)}</TableCell>
                        <TableCell>
                          {levels.length > 0 ? (
                            levels.join(", ")
                          ) : (
                            <span className="text-ink-muted">No access</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={`Edit ${role.name}`}
                              onClick={() => setDialog({ mode: "edit", id: role.id })}
                            >
                              Edit
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={`Delete ${role.name}`}
                              onClick={() => setDeleteTarget(role)}
                            >
                              Delete
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
          <p className="mt-3 text-xs text-ink-muted">
            Full admins (managed outside the console): {people(loaded.full_admins.length)}
          </p>
        </>
      )}

      {loaded && dialog !== null && (dialog.mode === "create" || editing) && (
        <RoleDialog
          // Remount per target so form state never carries between roles.
          key={dialog.mode === "edit" ? `edit:${dialog.id}` : "create"}
          role={editing}
          areas={loaded.areas}
          otherRoles={roles.filter((r) => r.id !== editing?.id)}
          onSubmit={handleSubmit}
          onClose={() => setDialog(null)}
        />
      )}

      {deleteTarget && (
        <ConfirmDialog
          open
          title="Delete role"
          confirmLabel="Confirm delete"
          onCancel={() => setDeleteTarget(null)}
          onConfirm={() => {
            setDraft((prev) =>
              prev ? { ...prev, roles: prev.roles.filter((r) => r.id !== deleteTarget.id) } : prev,
            );
            setDeleteTarget(null);
          }}
        >
          <p className="text-sm text-ink">
            This removes <span className="font-medium">{deleteTarget.name}</span> from the draft;
            its people lose the access it gave. The change is not saved until you click Save.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}
