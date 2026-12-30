// web/src/components/settings/RulesSection.tsx
//
// Task 10 — the ordered access-rules console on the admin Settings page,
// replacing the deleted per-permission policy table (removed in this same
// commit). Backed by Task 9's `useRuleset`/`useSaveRuleset`
// (`web/src/api/rules.ts`), wrapping `GET/PUT /v1/rules`.
//
// EVERYTHING IS A LOCAL DRAFT UNTIL SAVE. Reorder (Up/Down or drag), the
// enabled toggle, add/edit/delete, and the header's `default_action` select
// all mutate a single `useState<RulesetDraft>` — nothing calls the API until
// the admin clicks Save. This is a DELIBERATE departure from
// WorkflowsList.tsx's per-action-mutates-the-server model: a ruleset's
// precedence is a single atomic document (`routers/rules.py`'s own module
// docstring — "only a whole-document conditional write can commit
// add/edit/delete/reorder/posture atomically"), and firing a PUT per row
// action would both spam the write endpoint AND fight the optimistic-
// concurrency version token on every subsequent action.
//
// A DRAFT WITH UNSAVED CHANGES IS NEVER RE-SEEDED FROM A BACKGROUND
// REFETCH. `useSaveRuleset`'s `onSettled` invalidates on BOTH success and
// failure (see rules.ts's docblock), so a 409 conflict ALSO triggers a
// refetch of the real document. If the draft were reseeded whenever
// `query.data` changed, that refetch would silently clobber the very edits
// the conflict alert promises are "still there until you Reload" — the
// clobbering shape this comment exists to rule out. A draft with no changes
// has nothing to lose, so it follows a newer `version` (unless a rule dialog
// is open on it). Otherwise the draft is cleared back to `null` (letting the
// NEXT render reseed from the fresh `query.data`) after a SUCCESSFUL save,
// and when the admin clicks Reload on the conflict alert. The draft keeps the
// `version` it was seeded from, so Save never pairs old rules with a newer
// version number.
//
// VERSION CONFLICT (409). `useSaveRuleset`'s mutation surfaces the server's
// `ApiError` with `code: "conflict"` — checked via `instanceof ApiError`
// rather than trusting an unknown error shape to carry `.code` (Task 9's own
// handoff note: "do NOT assume `.code` exists at runtime on every error
// object").
//
// REORDER: ONE PURE FUNCTION, TWO ENTRY POINTS. `moveRule` is exported and
// unit-tested directly; the Up/Down buttons AND the native HTML5 drag
// handlers both funnel through it, so there is exactly one place that decides
// what "move to index N" means.
//
// GATING IDIOMS PORTED VERBATIM FROM the deleted per-permission policy
// table (removed in this same commit): the New/Edit affordances stay disabled while `useAccounts`/
// `useAdminPermissions` are pending or errored — an empty or in-flight
// result is not evidence of an empty catalog, and opening the dialog in that
// window would show a placeholder-only vocabulary indistinguishable from
// "there is genuinely nothing to offer". `catalogGateActive` computes this
// ONCE and gates New rule and every row's Edit button identically — an
// admin can otherwise open Edit on an existing row during that same window
// and re-save it with a truncated provider/permission vocabulary it never
// actually had.
import { useState } from "react";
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
import { RuleDialog, type RuleAccountOption, type RuleGroupOption } from "./RuleDialog";
import { ConfirmDialog } from "./ConfirmDialog";
import { teamIdLabel, toDraftRule, type DraftRule } from "./ruleDraft";
import { useRuleset, useSaveRuleset } from "../../api/rules";
import { useAdminPermissions, useScimGroups } from "../../api/directory";
import { useAccounts } from "../../hooks/useAccounts";
import { useProviders } from "../../hooks/useProviders";
import { ApiError } from "../../api/ApiError";
import type { GitHubCatalogTeam, Rule, RuleWrite, Ruleset } from "../../api/types";
import {
  GITHUB_TEAM_PROVIDER_ID,
  LEGACY_PROVIDER_IDS,
  SANDBOX_PROVIDER_ID,
  orderProviderIds,
  ruleProviderLabel,
} from "../../lib/searchParams";
import { useGitHubTeamCatalog } from "../../api/github";

export type { DraftRule };

/** The providers the ordered ruleset accepts, mirroring SUPPORTED_CLOUD_PROVIDERS
 *  (src/services/revocation.py). GitHub rules scope to a repository id in the
 *  account dimension and a repository role in the permission dimension --
 *  src/github_jit/policy.py makes a GitHub request an ordinary rule match. */

/** The editable in-memory document: the ordered rules plus the posture, kept together so one Save commits both atomically. */
interface RulesetDraft {
  defaultAction: "allow" | "deny";
  rules: DraftRule[];
  /** The fetched document this draft was seeded from: Save sends its `version`, `dirty` compares against it. */
  base: Ruleset;
}

function draftFrom(loaded: Ruleset): RulesetDraft {
  return { defaultAction: loaded.default_action, rules: loaded.rules.map(toDraftRule), base: loaded };
}

/**
 * Move the element at `from` to index `to`, returning a NEW array — never
 * mutating the input. Shared by the Up/Down buttons and the native drag
 * handlers (behavior 8), and unit-tested directly.
 */
export function moveRule<T>(rules: T[], from: number, to: number): T[] {
  const next = [...rules];
  const [moved] = next.splice(from, 1);
  next.splice(to, 0, moved as T);
  return next;
}

/**
 * Lower one draft `DraftRule` to the wire `RuleWrite` shape — groups to bare
 * scim_id strings, `draftKey` dropped (it is a local-only identity, never
 * sent), a brand-new row's `rule_id: null` sent through unchanged.
 *
 * `agent_initiated` mirrors the SERVER's own tri-state rule
 * (`routers/rules.py`'s PUT handler): included in the object ONLY when the
 * draft actually carries a non-null/non-undefined value, never defaulted to
 * `null`/`false`. This is not cosmetic — `evaluate_ruleset` treats absent as
 * "matches both human- and agent-initiated requests" and `false` as
 * "matches only human-initiated requests"; those are different rules. A
 * stray `agent_initiated: null` key sent for a rule that never had the
 * field would be indistinguishable from absent to the server today, but
 * omitting it entirely is the same discipline the server-side fix uses and
 * keeps the wire payload from claiming a value this UI has no way to set.
 */
function ruleToWrite(rule: DraftRule): RuleWrite {
  const write: RuleWrite = {
    rule_id: rule.rule_id,
    description: rule.description,
    providers: rule.providers,
    accounts: rule.accounts,
    permissions: rule.permissions,
    principal: {
      everyone: rule.principal.everyone,
      groups: rule.principal.groups.map((g) => g.scim_id),
      users: rule.principal.users,
    },
    action: rule.action,
    enabled: rule.enabled,
  };
  if (rule.agent_initiated !== null && rule.agent_initiated !== undefined) {
    write.agent_initiated = rule.agent_initiated;
  }
  if (rule.azure_max_hours != null) write.azure_max_hours = rule.azure_max_hours;
  return write;
}

function draftToWrite(draft: RulesetDraft) {
  return {
    version: draft.base.version,
    default_action: draft.defaultAction,
    rules: draft.rules.map(ruleToWrite),
  };
}

function actionBadge(action: Rule["action"]) {
  if (action === "allow") return <Badge tone="active">Allow</Badge>;
  if (action === "deny") return <Badge tone="failed">Deny</Badge>;
  return <Badge tone="neutral">Require approval</Badge>;
}

export function RulesSection({ readOnly = false }: { readOnly?: boolean } = {}) {
  const query = useRuleset();
  const saveRuleset = useSaveRuleset();
  const accounts = useAccounts();
  const groups = useScimGroups({ enabled: !readOnly });
  const permissions = useAdminPermissions({ enabled: !readOnly });
  const providers = useProviders("all");
  const ruleProviders = orderProviderIds([...(providers.data?.items.map((item) => item.id) ?? LEGACY_PROVIDER_IDS), "github", GITHUB_TEAM_PROVIDER_ID, SANDBOX_PROVIDER_ID]);
  // Not part of `catalogGateActive`: a slow or failed team list must not hold up other rules.
  const teamCatalog = useGitHubTeamCatalog(!readOnly);

  // `null` = not yet seeded (or explicitly cleared for a reseed). See the
  // file header for exactly when this is allowed to move.
  const [draft, setDraft] = useState<RulesetDraft | null>(null);
  // True from a Reload click until the refetch has landed: the draft must be
  // seeded from the REFETCHED document, never from the stale cache entry.
  const [reloading, setReloading] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<DraftRule | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DraftRule | null>(null);
  const [draggedIndex, setDraggedIndex] = useState<number | null>(null);

  const loaded = query.data;

  const isConflict = saveRuleset.isError && saveRuleset.error instanceof ApiError
    && saveRuleset.error.code === "conflict";

  const dirty = draft !== null
    && JSON.stringify(draft) !== JSON.stringify(draftFrom(draft.base));

  // Seed the draft the first time the document loads and after it has been
  // cleared (post-save, or Reload). A draft with no changes also follows a
  // newer version; one with changes, or with a dialog open on it, never does.
  //
  // A RENDER-PHASE update (React's documented "adjusting state when a prop
  // changes" pattern), NOT a `useEffect` keyed on `loaded`. A `useEffect`
  // here would depend on `loaded`'s OBJECT REFERENCE changing to re-fire —
  // but after Reload clears the draft to `null` and refetches, TanStack can
  // resolve to a referentially-stable `query.data` (e.g. no server-side
  // change happened, or the same object survives a cache hit), in which case
  // the effect's dependency never changes and the draft is never reseeded —
  // the page is stuck on the loading skeleton (`draft === null`) forever.
  // Reading `draft === null` directly during render sidesteps that: it fires
  // exactly when the condition that matters is true, regardless of whether
  // `loaded` happens to be a new reference.
  const outdated = draft !== null && !dirty && !dialogOpen && !deleteTarget
    && loaded !== undefined && loaded.version !== draft.base.version;
  if (loaded && (draft === null || outdated) && !reloading && !query.isFetching) {
    setDraft(draftFrom(loaded));
  }

  function updateDraft(fn: (prev: RulesetDraft) => RulesetDraft) {
    setDraft((prev) => (prev ? fn(prev) : prev));
  }

  function move(index: number, targetIndex: number) {
    if (targetIndex < 0) return;
    updateDraft((prev) => {
      if (targetIndex >= prev.rules.length) return prev;
      return { ...prev, rules: moveRule(prev.rules, index, targetIndex) };
    });
  }

  function toggleEnabled(index: number) {
    updateDraft((prev) => ({
      ...prev,
      rules: prev.rules.map((r, i) => (i === index ? { ...r, enabled: !r.enabled } : r)),
    }));
  }

  function removeRule(index: number) {
    updateDraft((prev) => ({ ...prev, rules: prev.rules.filter((_, i) => i !== index) }));
  }

  /**
   * Insert a brand-new row or replace an existing one, keyed on `draftKey`
   * — NEVER on `rule_id`. Every freshly-added, not-yet-saved row shares the
   * same `rule_id: null`, so keying this on `rule_id` would make editing the
   * first new row's just-added entry find (and correctly replace) that row,
   * but a SECOND new row would ALSO match `rule_id === null` first —
   * appending a duplicate instead of replacing whichever one the dialog was
   * actually editing. `draftKey` is stable and unique per row for exactly
   * this reason.
   */
  function upsertRule(rule: DraftRule) {
    updateDraft((prev) => {
      const existingIndex = prev.rules.findIndex((r) => r.draftKey === rule.draftKey);
      if (existingIndex >= 0) {
        const rules = [...prev.rules];
        rules[existingIndex] = rule;
        return { ...prev, rules };
      }
      return { ...prev, rules: [...prev.rules, rule] };
    });
  }

  function setDefaultAction(next: "allow" | "deny") {
    updateDraft((prev) => ({ ...prev, defaultAction: next }));
  }

  function closeDialog() {
    setDialogOpen(false);
    setEditTarget(null);
  }

  async function handleDialogSubmit(rule: DraftRule) {
    upsertRule(rule);
    closeDialog();
  }

  function handleSave() {
    if (!draft || isConflict) return;
    saveRuleset.mutate(draftToWrite(draft), {
      // `onSettled`, guarded on `!error` — NOT `onSuccess`, and NOT an
      // unconditional clear either.
      //
      // WHY NOT `onSuccess` ALONE (a bug caught before this shipped): the
      // mutation's `onSuccess` fires as soon as the PUT response resolves,
      // but `useSaveRuleset` never writes the query cache directly
      // (readonly-guard.test.ts bans that) — `query.data` only reflects the
      // save once the mutation's OWN `onSettled` invalidation triggers a
      // refetch and THAT resolves. If this clears the draft to `null`
      // immediately in `onSuccess`, the render-phase reseed above fires
      // against the STALE pre-save `loaded` (the refetch has not landed
      // yet). By the time the real refetch DOES land, `draft` is no longer
      // `null`, so it never reseeds again — the draft is permanently stuck
      // holding pre-save content (client-fabricated ids for new rows,
      // stale `updated_at`/`updated_by`) forever, and `dirty` compares that
      // stale draft against the NOW-DIFFERENT fresh `loaded` and never goes
      // false: "Unsaved changes" stays lit and Save stays enabled right
      // after a successful save.
      //
      // WHY `onSettled` DOES resolve this: `useSaveRuleset`'s own
      // `onSettled` returns `invalidateQueries(...)`'s promise, which
      // TanStack awaits before flipping `isPending` back to `false` (see
      // rules.ts's docblock, "THE RETURN IS LOAD-BEARING") — and this
      // mutate-level `onSettled` is called only AFTER that per-hook
      // `onSettled` resolves. So by the time this runs, the refetch has
      // already landed and `loaded` (read on the NEXT render, once this
      // clears `draft`) is the fresh post-save document.
      //
      // GUARDED ON `!error`, not unconditional: a 409 conflict also
      // reaches `onSettled` (it invalidates on both branches), and clearing
      // the draft there would silently discard the edits the conflict
      // alert promises are "still there until you Reload".
      onSettled: (_data, error) => {
        if (!error) setDraft(null);
      },
    });
  }

  function handleReload() {
    // Clear the mutation's own error state too — otherwise `isConflict`
    // (derived from `saveRuleset.isError`) stays true forever and the
    // conflict alert never goes away even after a fresh document loads.
    saveRuleset.reset();
    setDraft(null);
    setReloading(true);
    void query.refetch().finally(() => setReloading(false));
  }

  // Gates New rule AND every row's Edit button identically — see the file
  // header. A truthy check here means "the vocabulary the dialog would show
  // right now cannot be trusted," which is exactly as true for editing an
  // existing row as it is for adding a new one.
  const catalogGateActive =
    permissions.isPending || permissions.isError || accounts.isPending || accounts.isError;

  const permissionsByProvider: Record<string, string[]> = {};
  for (const provider of ruleProviders) permissionsByProvider[provider] = [];
  for (const permission of permissions.data ?? []) {
    (permissionsByProvider[permission.provider] ??= []).push(permission.name);
  }

  const groupOptions: RuleGroupOption[] = (groups.data ?? []).map((g) => ({
    scim_id: g.scim_id,
    display_name: g.display_name,
  }));
  const accountOptions: RuleAccountOption[] = (accounts.data ?? []).map((a) => ({
    account_id: a.account_id,
    label: a.label,
    provider: a.provider,
  }));

  const rules = draft?.rules ?? [];
  const defaultAction = draft?.defaultAction ?? loaded?.default_action ?? "deny";

  function onDragStart(index: number) {
    setDraggedIndex(index);
  }

  function onDragOver(e: React.DragEvent<HTMLTableRowElement>) {
    e.preventDefault();
  }

  function onDrop(e: React.DragEvent<HTMLTableRowElement>, targetIndex: number) {
    e.preventDefault();
    if (draggedIndex === null || draggedIndex === targetIndex) {
      setDraggedIndex(null);
      return;
    }
    move(draggedIndex, targetIndex);
    setDraggedIndex(null);
  }

  return (
    <section className="mt-8" aria-labelledby="access-rules-heading">
      <header className="mb-4 flex items-start justify-between gap-4">
        <div>
          <h2 id="access-rules-heading" className="text-[15px] font-bold text-ink">
            Access rules
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            Rules are evaluated in order, first match wins. Anything that matches no rule falls
            through to the default action below.
          </p>
          <div className="mt-3 flex items-center gap-2">
            <label htmlFor="rules-default-action" className="text-xs font-medium text-ink-muted">
              Default action
            </label>
            {readOnly ? (
              <span className="text-sm text-ink">
                {defaultAction === "allow" ? "Allow" : "Deny"}
              </span>
            ) : (
            <select
              id="rules-default-action"
              aria-label="Default action for everything else"
              className="rounded-md border border-border-subtle bg-canvas px-2 py-1 text-sm text-ink"
              value={defaultAction}
              onChange={(e) => setDefaultAction(e.target.value as "allow" | "deny")}
            >
              <option value="allow">Allow — everything else is granted</option>
              <option value="deny">Deny — everything else is refused</option>
            </select>
            )}
          </div>
        </div>
        {!readOnly && (
        <div className="flex items-center gap-3">
          {dirty && (
            <span role="status" className="text-xs font-bold text-status-wait">
              Unsaved changes
            </span>
          )}
          <Button
            variant="outline"
            onClick={() => {
              setEditTarget(null);
              setDialogOpen(true);
            }}
            disabled={catalogGateActive}
          >
            New rule
          </Button>
          <Button onClick={handleSave} disabled={!dirty || saveRuleset.isPending || isConflict}>
            {saveRuleset.isPending ? "Saving…" : "Save"}
          </Button>
        </div>
        )}
      </header>

      {!readOnly && accounts.isError && (
        <p role="status" className="mb-2 text-xs text-danger">
          The account list could not be loaded, so a rule cannot be scoped to an account right
          now. Retry in a moment.
        </p>
      )}

      {!readOnly && isConflict && (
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

      {!readOnly && !isConflict && saveRuleset.isError && (
        <div
          role="alert"
          className="mb-4 rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {saveRuleset.error instanceof Error ? saveRuleset.error.message : "Something went wrong."}
        </div>
      )}

      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.isPending || draft === null ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : rules.length === 0 ? (
        <EmptyState
          title="No access rules"
          description="Everything falls through to the default action below. Add a rule to allow, deny, or require approval for specific requests."
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-border-subtle bg-surface">
          <Table>
            <caption className="sr-only">Access rules</caption>
            <TableHeader>
              <TableRow>
                <TableHead>
                  <span className="sr-only">Position</span>
                </TableHead>
                <TableHead>Description</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Provider(s)</TableHead>
                <TableHead>Account(s)</TableHead>
                <TableHead>Permission(s)</TableHead>
                <TableHead>Principal</TableHead>
                <TableHead>Enabled</TableHead>
                {!readOnly && (
                  <>
                    <TableHead>
                      <span className="sr-only">Reorder</span>
                    </TableHead>
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  </>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rules.map((rule, index) => (
                <RuleRow
                  // `draftKey`, not `rule_id` — see the `DraftRule` docblock:
                  // every new, unsaved row shares `rule_id: null`, which
                  // would collide as a React key (and as the identity a
                  // reorder must track) the moment a second new row exists.
                  key={rule.draftKey}
                  rule={rule}
                  position={index + 1}
                  isFirst={index === 0}
                  isLast={index === rules.length - 1}
                  onMoveUp={() => move(index, index - 1)}
                  onMoveDown={() => move(index, index + 1)}
                  onToggle={() => toggleEnabled(index)}
                  onEdit={() => {
                    setEditTarget(rule);
                    setDialogOpen(true);
                  }}
                  onDelete={() => setDeleteTarget(rule)}
                  onDragStart={() => onDragStart(index)}
                  onDragOver={onDragOver}
                  onDrop={(e) => onDrop(e, index)}
                  teams={teamCatalog.data?.teams}
                  editDisabled={catalogGateActive}
                  readOnly={readOnly}
                />
              ))}
              {/* The pinned, non-interactive final row: the default_action
                  posture, driven by the header <select> above. Never part of
                  `rules`, never draggable, no reorder/edit/delete controls —
                  it is not a rule, it is what happens when no rule matches. */}
              <TableRow className="bg-surface-raised">
                <TableCell />
                <TableCell colSpan={readOnly ? 7 : 9} className="text-sm font-medium text-ink-muted">
                  Everything else → {defaultAction === "allow" ? "Allow" : "Deny"}
                </TableCell>
              </TableRow>
            </TableBody>
          </Table>
        </div>
      )}

      {!readOnly && dialogOpen && (
        <RuleDialog
          open
          rule={editTarget ?? undefined}
          providers={ruleProviders}
          permissionsByProvider={permissionsByProvider}
          accounts={accountOptions}
          groups={groupOptions}
          teams={teamCatalog.data?.teams}
          teamsError={teamCatalog.isError}
          onSubmit={handleDialogSubmit}
          onClose={closeDialog}
        />
      )}

      {!readOnly && deleteTarget && (
        <ConfirmDialog
          open
          title="Delete access rule"
          confirmLabel="Confirm delete"
          onCancel={() => setDeleteTarget(null)}
          onConfirm={() => {
            const index = rules.findIndex((r) => r.draftKey === deleteTarget.draftKey);
            if (index >= 0) removeRule(index);
            setDeleteTarget(null);
          }}
        >
          <p className="text-sm text-ink">
            This removes{" "}
            <span className="font-medium">{deleteTarget.description ?? deleteTarget.rule_id}</span>{" "}
            from the draft. The change is not saved until you click Save.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}

function RuleRow({
  rule,
  position,
  isFirst,
  isLast,
  onMoveUp,
  onMoveDown,
  onToggle,
  onEdit,
  onDelete,
  onDragStart,
  onDragOver,
  onDrop,
  teams,
  editDisabled,
  readOnly,
}: {
  rule: DraftRule;
  position: number;
  isFirst: boolean;
  isLast: boolean;
  onMoveUp: () => void;
  onMoveDown: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onDragStart: () => void;
  onDragOver: (e: React.DragEvent<HTMLTableRowElement>) => void;
  onDrop: (e: React.DragEvent<HTMLTableRowElement>) => void;
  /** For the names on a team rule; without them the row shows ids. */
  teams?: GitHubCatalogTeam[];
  /** Same catalog-pending/errored gate as New rule — see `RulesSection`'s `catalogGateActive`. */
  editDisabled: boolean;
  /** No drag handle, enable switch, reorder or edit/delete controls. */
  readOnly: boolean;
}) {
  const providersLabel = rule.providers.length === 1 && rule.providers[0] === "*"
    ? "All providers"
    : rule.providers.map(ruleProviderLabel).join(", ");
  const teamRule = rule.providers.includes(GITHUB_TEAM_PROVIDER_ID);
  const allAccounts = rule.accounts.length === 1 && rule.accounts[0] === "*";
  const accountsLabel = teamRule
    ? allAccounts
      ? "All teams that can be requested"
      : rule.accounts.map((id) => teamIdLabel(id, teams)).join(", ")
    : allAccounts
      ? "All accounts"
      : rule.accounts.join(", ");
  const permissionsLabel = rule.permissions.length === 1 && rule.permissions[0] === "*"
    ? "All permissions"
    : rule.permissions.join(", ");

  return (
    <TableRow
      draggable={!readOnly}
      onDragStart={onDragStart}
      onDragOver={onDragOver}
      onDrop={onDrop}
      className={rule.enabled ? undefined : "opacity-60"}
    >
      <TableCell>{position}</TableCell>
      <TableCell>{rule.description ?? <span className="text-ink-muted">—</span>}</TableCell>
      <TableCell>{actionBadge(rule.action)}</TableCell>
      <TableCell>{providersLabel}</TableCell>
      <TableCell>{accountsLabel}</TableCell>
      <TableCell>
        {permissionsLabel}
        {rule.azure_max_hours != null && <div className="text-xs text-ink-muted">Azure max {rule.azure_max_hours}h</div>}
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1">
          {rule.principal.everyone && <Badge tone="active">Everyone</Badge>}
          {rule.principal.groups.map((group) =>
            group.exists ? (
              <Badge key={group.scim_id} tone="neutral">
                {group.display_name}
              </Badge>
            ) : (
              <Badge key={group.scim_id} tone="failed">
                Unknown group — no longer exists
              </Badge>
            ),
          )}
          {rule.principal.users.map((user) => (
            <Badge key={user} tone="neutral">
              {user}
            </Badge>
          ))}
        </div>
      </TableCell>
      <TableCell>
        {readOnly ? (
          <span className="text-sm text-ink-muted">{rule.enabled ? "Enabled" : "Disabled"}</span>
        ) : (
          <button
            type="button"
            role="switch"
            aria-checked={rule.enabled}
            aria-label="Enabled"
            onClick={onToggle}
            className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
              rule.enabled ? "bg-accent" : "bg-border-subtle"
            }`}
          >
            <span
              className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                rule.enabled ? "translate-x-4.5" : "translate-x-1"
              }`}
            />
          </button>
        )}
      </TableCell>
      {!readOnly && (
        <>
          <TableCell>
            <div className="flex flex-col gap-1">
              <button
                type="button"
                aria-label="Move up"
                onClick={onMoveUp}
                disabled={isFirst}
                className="rounded border border-border-subtle px-1.5 py-0.5 text-xs text-ink-muted disabled:opacity-40"
              >
                ↑
              </button>
              <button
                type="button"
                aria-label="Move down"
                onClick={onMoveDown}
                disabled={isLast}
                className="rounded border border-border-subtle px-1.5 py-0.5 text-xs text-ink-muted disabled:opacity-40"
              >
                ↓
              </button>
            </div>
          </TableCell>
          <TableCell>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={onEdit} disabled={editDisabled}>
                Edit
              </Button>
              <Button variant="outline" size="sm" onClick={onDelete}>
                Delete
              </Button>
            </div>
          </TableCell>
        </>
      )}
    </TableRow>
  );
}
