// web/src/components/workflows/WorkflowDialog.tsx
//
// Task 12 — author or edit one approval-workflow rule.
//
// FOUR VISUAL SECTIONS IN ONE DIALOG (Details, Trigger, Conditions, Action),
// NOT A WIZARD. All four fit on one screen; adding navigation state for them
// would buy nothing. The Trigger section is fixed, rendered as READ-ONLY TEXT
// rather than a disabled control -- "request_created" is the only value v1
// has, and a disabled <select> implies other values exist.
//
// THE DIALOG REFUSES TO SUBMIT WITH ZERO CONDITIONS AND SAYS WHY. This
// mirrors the router's own >=1-condition guard client-side: letting an admin
// save an empty rule and reporting the server's 400 afterwards means they
// already believed they authored something.
//
// GROUPS ARE OFFERED BY NAME, SUBMITTED AS SCIM_ID (same constraint the
// access-rules console's own RuleDialog pins, same reason: useScimGroups
// exists specifically to make this split possible). displayNames change;
// scim_ids do not.
//
// RULING 30 (this phase's ledger) -- the action duration input produces an
// INTEGER OR NOTHING, never a bool, float, or string. Task 9's review found
// the MCP door's identical bool guard is dead code: Pydantic lax coercion
// turns `true` into `1` before the function body runs, so a model asking for
// `duration_hours: true` silently gets a 1-hour grant. This is a NEW door and
// must not repeat that assumption -- the input is validated client-side
// against core's own 1-720 range (`_validate_action`,
// `MAX_ACTION_DURATION_HOURS`) before it can ever reach `onSubmit`.
//
// RULING 29 (this phase's ledger) -- the non-narrowing confirm affordance. A
// rule is non-narrowing when its conditions contain only `_not_in` keys
// and/or duration bounds, OR when `providers_in` names every supported
// provider. Submitting such a rule shows a CONFIRM ("This rule will match
// most requests — continue?"), rendered inline in this same dialog rather
// than as a second nested modal — it is a pause, never a block, and a rule
// like "auto-approve everywhere except prod" can be entirely legitimate.
import { useEffect, useRef, useState } from "react";
import { Button } from "../ui/button";
import { visibleAccountOptions } from "../../lib/accountSearch";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../lib/modalFocus";
import type { ScimGroup, Workflow, WorkflowAction, WorkflowConditions, WorkflowWrite } from "../../api/types";

const TITLE_ID = "workflow-dialog-title";

/** The account option shape the plan's interface names — a label the admin recognizes, an id the payload carries. */
export interface WorkflowAccountOption {
  account_id: string;
  label: string;
}

/** The router's own action-duration bounds (`core/workflows.py::MAX_ACTION_DURATION_HOURS`). Mirrored here so the client refuses before ever asking the server. */
const MIN_ACTION_DURATION_HOURS = 1;
const MAX_ACTION_DURATION_HOURS = 720;

type ConditionType =
  | "requester_group_ids"
  | "providers_in"
  | "providers_not_in"
  | "account_ids_in"
  | "account_ids_not_in"
  | "permissions_in"
  | "requested_duration_gte"
  | "requested_duration_lte";

const CONDITION_TYPE_LABELS: Record<ConditionType, string> = {
  requester_group_ids: "Requester group",
  providers_in: "Provider is one of",
  providers_not_in: "Provider is not one of",
  account_ids_in: "Account is one of",
  account_ids_not_in: "Account is not one of",
  permissions_in: "Permission is one of",
  requested_duration_gte: "Requested duration is at least",
  requested_duration_lte: "Requested duration is at most",
};

const CONDITION_TYPES = Object.keys(CONDITION_TYPE_LABELS) as ConditionType[];

/** One authored condition row's local editable shape — a multi-select's value is always a string array; a duration bound's is a single string (kept as text so a blank input is representable, unlike a number that defaults to 0). */
interface ConditionRow {
  key: string;
  type: ConditionType;
  values: string[];
  boundValue: string;
}

let rowIdSeq = 0;
function nextRowId(): string {
  rowIdSeq += 1;
  return `row-${rowIdSeq}`;
}

const MEMBERSHIP_TYPES = new Set<ConditionType>([
  "requester_group_ids",
  "providers_in",
  "providers_not_in",
  "account_ids_in",
  "account_ids_not_in",
  "permissions_in",
]);

/** Build the initial condition rows from an edit target's stored conditions map, one row per populated key, in a stable order. */
function rowsFromConditions(conditions: WorkflowConditions | undefined): ConditionRow[] {
  if (!conditions) return [];
  const rows: ConditionRow[] = [];
  for (const type of CONDITION_TYPES) {
    if (MEMBERSHIP_TYPES.has(type)) {
      const values = (conditions as Record<string, string[] | undefined>)[type];
      if (values && values.length > 0) {
        rows.push({ key: nextRowId(), type, values, boundValue: "" });
      }
    } else {
      const bound = (conditions as Record<string, number | undefined>)[type];
      if (bound != null) {
        rows.push({ key: nextRowId(), type, values: [], boundValue: String(bound) });
      }
    }
  }
  return rows;
}

/** Why the rows cannot be saved exactly as shown, naming the first offending row, or `null`. */
function conditionRowsError(rows: ConditionRow[]): string | null {
  const seen = new Set<ConditionType>();
  for (const [index, row] of rows.entries()) {
    const where = `Condition ${index + 1} (${CONDITION_TYPE_LABELS[row.type]})`;
    if (seen.has(row.type)) {
      return `${where}: this condition type is already used. Combine the two rows or remove one.`;
    }
    seen.add(row.type);
    if (MEMBERSHIP_TYPES.has(row.type)) {
      if (row.values.length === 0) return `${where}: choose at least one value, or remove the row.`;
    } else if (row.boundValue.trim() === "") {
      return `${where}: enter a number of hours, or remove the row.`;
    } else if (!Number.isInteger(Number(row.boundValue)) || Number(row.boundValue) < 1) {
      return `${where}: enter a whole number of hours, at least 1.`;
    }
  }
  return null;
}

/** Fold rows that passed `conditionRowsError` into a WorkflowConditions map. */
function conditionsFromRows(rows: ConditionRow[]): WorkflowConditions {
  const conditions: WorkflowConditions = {};
  for (const row of rows) {
    if (MEMBERSHIP_TYPES.has(row.type)) {
      (conditions as Record<string, string[]>)[row.type] = row.values;
    } else {
      (conditions as Record<string, number>)[row.type] = Number(row.boundValue);
    }
  }
  return conditions;
}

/**
 * The offered options plus any selected value that is no longer among them.
 * A `<select multiple>` drops a selected value it has no option for on the
 * next change, so an unlisted account or group has to stay rendered.
 */
function withUnlisted(options: { value: string; label: string }[], selected: string[]) {
  const listed = new Set(options.map((o) => o.value));
  return [
    ...options,
    ...selected.filter((v) => !listed.has(v)).map((v) => ({ value: v, label: `${v} (not currently listed)` })),
  ];
}

/**
 * Ruling 29's predicate, defined here rather than invented ad hoc: a rule is
 * non-narrowing when its conditions contain only `_not_in` keys and/or
 * duration bounds, OR when `providers_in` names every supported provider
 * (the `providers` argument passed to this component, which is the FULL
 * offered vocabulary).
 */
function isNonNarrowing(conditions: WorkflowConditions, providers: string[]): boolean {
  const keys = Object.keys(conditions) as (keyof WorkflowConditions)[];
  if (keys.length === 0) return false;

  // A genuinely narrowing key ALWAYS wins, checked FIRST -- a rule scoped by
  // `requester_group_ids`, `account_ids_in`, or `permissions_in` is narrow no
  // matter what `providers_in` says alongside it. `providers_in` itself is
  // excluded from this list: naming every supported provider is exactly the
  // case Ruling 29 calls out as non-narrowing, so it must not short-circuit
  // this check the way the other three genuinely do. Ordering this ahead of
  // the providers_in-names-everyone check is load-bearing: a rule like
  // `{providers_in: [all three], requester_group_ids: ["scim-x"]}` is scoped
  // to one group and must NOT trip the confirm just because its provider
  // list happens to be exhaustive.
  const alwaysNarrowingKeys: (keyof WorkflowConditions)[] = [
    "requester_group_ids",
    "account_ids_in",
    "permissions_in",
  ];
  if (keys.some((key) => alwaysNarrowingKeys.includes(key))) return false;

  const providersInNamesEveryProvider =
    conditions.providers_in != null &&
    providers.length > 0 &&
    providers.every((p) => conditions.providers_in!.includes(p));
  if (providersInNamesEveryProvider) return true;

  // Every remaining key present is either `providers_in` naming a genuine
  // subset (narrowing) or a `_not_in`/duration-bound key (non-narrowing by
  // Ruling 29's own definition) -- `providers_in` is the only key that can
  // still be present and narrowing at this point, since the always-narrowing
  // set was already ruled out above.
  const hasNarrowingProvidersIn = conditions.providers_in != null;
  return !hasNarrowingProvidersIn;
}

export function WorkflowDialog({
  open,
  workflow,
  groups,
  providers,
  permissions,
  accounts,
  onSubmit,
  onClose,
}: {
  open: boolean;
  /** Present = edit mode: prefills every field. */
  workflow?: Workflow;
  groups: ScimGroup[];
  providers: string[];
  permissions: string[];
  accounts: WorkflowAccountOption[];
  onSubmit: (values: WorkflowWrite) => Promise<unknown>;
  onClose: () => void;
}) {
  const isEdit = workflow !== undefined;

  const [name, setName] = useState(workflow?.name ?? "");
  const [description, setDescription] = useState(workflow?.description ?? "");
  const [enabled, setEnabled] = useState(workflow?.enabled ?? true);
  const [rows, setRows] = useState<ConditionRow[]>(() => rowsFromConditions(workflow?.conditions));
  const [durationMode, setDurationMode] = useState<"original" | "change">(
    workflow?.action.duration_hours != null ? "change" : "original",
  );
  const [durationValue, setDurationValue] = useState(
    workflow?.action.duration_hours != null ? String(workflow.action.duration_hours) : "",
  );

  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  // Ruling 29: true while the admin is asked to confirm a non-narrowing rule.
  // Any edit of the conditions or action withdraws the question, and Continue
  // reads the form again, so what is saved is always what is on screen.
  const [confirming, setConfirming] = useState(false);

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  /** Every change to the conditions goes through here. */
  function editRows(change: (prev: ConditionRow[]) => ConditionRow[]) {
    setConfirming(false);
    setRows(change);
  }

  function editDurationMode(mode: "original" | "change") {
    setConfirming(false);
    setDurationMode(mode);
  }

  function editDurationValue(value: string) {
    setConfirming(false);
    setDurationValue(value);
  }

  function addRow() {
    editRows((prev) => [...prev, { key: nextRowId(), type: "providers_in", values: [], boundValue: "" }]);
  }

  function removeRow(key: string) {
    editRows((prev) => prev.filter((row) => row.key !== key));
  }

  function updateRowType(key: string, type: ConditionType) {
    editRows((prev) => prev.map((row) => (row.key === key ? { ...row, type, values: [], boundValue: "" } : row)));
  }

  function updateRowValues(key: string, values: string[]) {
    editRows((prev) => prev.map((row) => (row.key === key ? { ...row, values } : row)));
  }

  function updateRowBound(key: string, boundValue: string) {
    editRows((prev) => prev.map((row) => (row.key === key ? { ...row, boundValue } : row)));
  }

  /** `null` when valid, or a whole-number `duration_hours` -- Ruling 30, the only path into the payload. */
  function buildAction(): WorkflowAction | { error: string } {
    if (durationMode === "original") return { auto_approve: true };
    const raw = durationValue.trim();
    if (raw === "") {
      return { error: `Duration must be a whole number between ${MIN_ACTION_DURATION_HOURS} and ${MAX_ACTION_DURATION_HOURS}.` };
    }
    // Number(...) accepts "" (0) and whitespace already excluded above;
    // Number.isInteger rejects "4.5" (parses to 4.5, not an integer) and any
    // non-numeric text (parses to NaN). This is what keeps the value an
    // INTEGER OR NOTHING -- never a float, never a string -- reaching
    // onSubmit (Ruling 30).
    const parsed = Number(raw);
    if (
      !Number.isInteger(parsed) ||
      parsed < MIN_ACTION_DURATION_HOURS ||
      parsed > MAX_ACTION_DURATION_HOURS
    ) {
      return { error: `Duration must be a whole number between ${MIN_ACTION_DURATION_HOURS} and ${MAX_ACTION_DURATION_HOURS}.` };
    }
    return { auto_approve: true, duration_hours: parsed };
  }

  async function performSubmit(conditions: WorkflowConditions, action: WorkflowAction) {
    setIsSubmitting(true);
    try {
      const values: WorkflowWrite = {
        name: name.trim(),
        enabled,
        // In edit mode this is the row's real priority, echoed back
        // unchanged (a full PUT replace). In CREATE mode this dialog has no
        // way to know the current list's ordering, so `0` here is only a
        // placeholder: the caller (WorkflowsList) always overrides it with a
        // deliberate lowest-precedence default before this reaches the wire
        // — never trust this value for a new rule.
        priority: workflow?.priority ?? 0,
        conditions,
        action,
      };
      if (description.trim() !== "") values.description = description.trim();
      await onSubmit(values);
    } catch (error) {
      setSubmitError(error instanceof Error ? error.message : "Something went wrong.");
    } finally {
      setIsSubmitting(false);
    }
  }

  /** The payload parts for the form as it is now, or why it cannot be saved. */
  function readForm(): { conditions: WorkflowConditions; action: WorkflowAction } | { error: string } {
    if (!name.trim()) return { error: "Name this rule." };
    if (rows.length === 0) {
      return { error: "Add at least one condition. A rule with no conditions matches nothing to distinguish it." };
    }
    const action = buildAction();
    if ("error" in action) return action;
    const rowError = conditionRowsError(rows);
    if (rowError) return { error: rowError };
    return { conditions: conditionsFromRows(rows), action };
  }

  async function submit(confirmed: boolean) {
    if (isSubmitting) return;
    setValidationError(null);
    setSubmitError(null);
    setConfirming(false);

    const form = readForm();
    if ("error" in form) {
      setValidationError(form.error);
      return;
    }

    if (!confirmed && isNonNarrowing(form.conditions, providers)) {
      setConfirming(true);
      return;
    }

    await performSubmit(form.conditions, form.action);
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, onClose)}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
    >
      <div className="max-h-full w-full max-w-lg overflow-y-auto rounded-lg border border-border-subtle bg-surface p-6 shadow-lg">
        <div className="mb-4 flex items-start justify-between">
          <h2 id={TITLE_ID} className="font-display text-[19px] font-medium text-ink">
            {isEdit ? "Edit workflow" : "New workflow"}
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close" onClick={onClose}>
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-5">
          <section>
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wide text-ink-muted">Details</h3>
            <div className="space-y-3">
              <div>
                <label htmlFor="workflow-name" className="mb-1 block text-xs font-medium text-ink-muted">
                  Name
                </label>
                <input
                  id="workflow-name"
                  className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  disabled={isSubmitting}
                />
              </div>
              <div>
                <label htmlFor="workflow-description" className="mb-1 block text-xs font-medium text-ink-muted">
                  Description
                </label>
                <input
                  id="workflow-description"
                  className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  disabled={isSubmitting}
                />
              </div>
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  disabled={isSubmitting}
                />
                <span>Enabled</span>
              </label>
            </div>
          </section>

          <section>
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wide text-ink-muted">Trigger</h3>
            {/* Fixed, read-only text -- NOT a disabled <select>. A disabled
                control implies other values exist; "request_created" is the
                only trigger v1 has. */}
            <p className="text-sm text-ink">When a request is created</p>
          </section>

          <section>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-xs font-bold uppercase tracking-wide text-ink-muted">Conditions</h3>
              <Button type="button" variant="outline" size="sm" onClick={addRow} disabled={isSubmitting}>
                Add condition
              </Button>
            </div>
            <div className="space-y-3">
              {rows.map((row) => (
                <ConditionRowEditor
                  key={row.key}
                  row={row}
                  providers={providers}
                  permissions={permissions}
                  accounts={accounts}
                  groups={groups}
                  disabled={isSubmitting}
                  onTypeChange={(type) => updateRowType(row.key, type)}
                  onValuesChange={(values) => updateRowValues(row.key, values)}
                  onBoundChange={(value) => updateRowBound(row.key, value)}
                  onRemove={() => removeRow(row.key)}
                />
              ))}
              {rows.length === 0 && (
                <p className="text-xs text-ink-muted">No conditions yet. Add at least one.</p>
              )}
            </div>
          </section>

          <section>
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wide text-ink-muted">Action</h3>
            <p className="mb-2 text-sm text-ink">Approve</p>
            <fieldset className="space-y-2">
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="workflow-duration-mode"
                  checked={durationMode === "original"}
                  onChange={() => editDurationMode("original")}
                  disabled={isSubmitting}
                />
                <span>Original duration</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="workflow-duration-mode"
                  checked={durationMode === "change"}
                  onChange={() => editDurationMode("change")}
                  disabled={isSubmitting}
                />
                <span>Change duration</span>
              </label>
              {durationMode === "change" && (
                <div className="pl-6">
                  <label htmlFor="workflow-duration-hours" className="mb-1 block text-xs font-medium text-ink-muted">
                    Duration (hours)
                  </label>
                  <input
                    id="workflow-duration-hours"
                    type="number"
                    className="w-32 rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                    value={durationValue}
                    onChange={(e) => editDurationValue(e.target.value)}
                    disabled={isSubmitting}
                  />
                </div>
              )}
            </fieldset>
          </section>

          {validationError && (
            <div
              role="alert"
              className="rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {validationError}
            </div>
          )}

          {submitError && (
            <div
              role="alert"
              className="rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {submitError}
            </div>
          )}

          {/* Ruling 29: a CONFIRM, never a block. Rendered inline in this same
              dialog (not a second nested modal) so the admin's authored form
              stays visible and intact while they decide. */}
          {confirming && (
            <div
              role="alert"
              className="rounded-md border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-ink"
            >
              <p>This rule will match most requests — continue?</p>
              <div className="mt-2 flex justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setConfirming(false)}
                  disabled={isSubmitting}
                >
                  Go back and edit
                </Button>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void submit(true)}
                  disabled={isSubmitting}
                  aria-busy={isSubmitting}
                >
                  Continue
                </Button>
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" onClick={onClose} disabled={isSubmitting}>
              Cancel
            </Button>
            <Button
              onClick={() => void submit(false)}
              disabled={isSubmitting || confirming}
              aria-busy={isSubmitting}
            >
              {isSubmitting ? "Saving…" : "Save workflow"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

function ConditionRowEditor({
  row,
  providers,
  permissions,
  accounts,
  groups,
  disabled,
  onTypeChange,
  onValuesChange,
  onBoundChange,
  onRemove,
}: {
  row: ConditionRow;
  providers: string[];
  permissions: string[];
  accounts: WorkflowAccountOption[];
  groups: ScimGroup[];
  disabled: boolean;
  onTypeChange: (type: ConditionType) => void;
  onValuesChange: (values: string[]) => void;
  onBoundChange: (value: string) => void;
  onRemove: () => void;
}) {
  const typeSelectId = `condition-type-${row.key}`;
  const valueId = `condition-value-${row.key}`;
  const accountSearchId = `condition-account-search-${row.key}`;
  // Per-row, so two account conditions in one dialog filter independently.
  const [accountSearch, setAccountSearch] = useState("");
  // Already-picked accounts stay rendered even when the search excludes them:
  // this is a controlled <select multiple>, and an unrendered option would be
  // dropped from `values` by the next change event. See lib/accountSearch.ts.
  const accountChoices = withUnlisted(
    accounts.map((a) => ({ value: a.account_id, label: a.label })),
    row.values,
  ).map((o) => ({ account_id: o.value, label: o.label }));
  const visibleAccounts = visibleAccountOptions(accountChoices, accountSearch, row.values);

  function multiSelectOnChange(e: React.ChangeEvent<HTMLSelectElement>) {
    onValuesChange(Array.from(e.target.selectedOptions).map((o) => o.value));
  }

  return (
    <div className="rounded-md border border-border-subtle p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex-1">
          <label htmlFor={typeSelectId} className="mb-1 block text-xs font-medium text-ink-muted">
            Condition type
          </label>
          <select
            id={typeSelectId}
            className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
            value={row.type}
            onChange={(e) => onTypeChange(e.target.value as ConditionType)}
            disabled={disabled}
          >
            {CONDITION_TYPES.map((type) => (
              <option key={type} value={type}>
                {CONDITION_TYPE_LABELS[type]}
              </option>
            ))}
          </select>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={onRemove} disabled={disabled}>
          Remove condition
        </Button>
      </div>

      {row.type === "providers_in" && (
        <MultiSelectField
          id={valueId}
          label="Providers"
          values={row.values}
          options={withUnlisted(providers.map((p) => ({ value: p, label: p })), row.values)}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {row.type === "providers_not_in" && (
        <MultiSelectField
          id={valueId}
          label="Not providers"
          values={row.values}
          options={withUnlisted(providers.map((p) => ({ value: p, label: p })), row.values)}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {row.type === "permissions_in" && (
        <MultiSelectField
          id={valueId}
          label="Permissions"
          values={row.values}
          options={withUnlisted(permissions.map((p) => ({ value: p, label: p })), row.values)}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {(row.type === "account_ids_in" || row.type === "account_ids_not_in") && (
        <div className="mb-2">
          <label htmlFor={accountSearchId} className="mb-1 block text-xs font-medium text-ink-muted">
            Search accounts
          </label>
          <input
            id={accountSearchId}
            type="text"
            placeholder="Name or account ID"
            className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink disabled:opacity-60"
            value={accountSearch}
            onChange={(e) => setAccountSearch(e.target.value)}
            disabled={disabled}
          />
        </div>
      )}
      {row.type === "account_ids_in" && (
        <MultiSelectField
          id={valueId}
          label="Accounts"
          values={row.values}
          options={visibleAccounts.map((a) => ({ value: a.account_id, label: a.label }))}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {row.type === "account_ids_not_in" && (
        <MultiSelectField
          id={valueId}
          label="Not accounts"
          values={row.values}
          options={visibleAccounts.map((a) => ({ value: a.account_id, label: a.label }))}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {row.type === "requester_group_ids" && (
        <MultiSelectField
          id={valueId}
          label="Groups"
          values={row.values}
          // Offered by NAME, valued by scim_id -- the split useScimGroups
          // exists to make possible. A group with no display_name falls back
          // to its id, the only handle an admin has for it.
          options={withUnlisted(
            groups.map((g) => ({ value: g.scim_id, label: g.display_name ?? g.scim_id })),
            row.values,
          )}
          disabled={disabled}
          onChange={multiSelectOnChange}
        />
      )}
      {row.type === "requested_duration_gte" && (
        <BoundField
          id={valueId}
          label="Minimum requested duration (hours)"
          value={row.boundValue}
          disabled={disabled}
          onChange={onBoundChange}
        />
      )}
      {row.type === "requested_duration_lte" && (
        <BoundField
          id={valueId}
          label="Maximum requested duration (hours)"
          value={row.boundValue}
          disabled={disabled}
          onChange={onBoundChange}
        />
      )}
    </div>
  );
}

function MultiSelectField({
  id,
  label,
  values,
  options,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  values: string[];
  options: { value: string; label: string }[];
  disabled: boolean;
  onChange: (e: React.ChangeEvent<HTMLSelectElement>) => void;
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-ink-muted">
        {label}
      </label>
      <select
        id={id}
        multiple
        className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
        value={values}
        onChange={onChange}
        disabled={disabled}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}

function BoundField({
  id,
  label,
  value,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  disabled: boolean;
  onChange: (value: string) => void;
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-ink-muted">
        {label}
      </label>
      <input
        id={id}
        type="number"
        className="w-32 rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
      />
    </div>
  );
}
