// web/src/components/settings/AutoApproveToggle.tsx
//
// Task 14 — the global auto-approve toggle, mounted on the admin Settings
// page above the API-key table. Backed by `useAutoApprove`/`useSetAutoApprove`
// (web/src/api/config.ts), which wrap `GET`/`PUT /v1/config/auto-approve`.
//
// ENABLING WEAKENS A CONTROL — every new access request bypasses human
// review while this is on — so flipping it ON requires an explicit
// confirmation step; flipping it OFF restores the safer state and does not.
//
// OPTIMISTIC UPDATE, WITHOUT TOUCHING THE QUERY CACHE. readonly-guard.test.ts
// bans the query-client cache-write APIs (the "set query/queries data"
// family, and the mutation lifecycle hook that stages one before the server
// answers) anywhere in `src/` — the invariant it enforces is "no code path
// writes fabricated data into the QUERY CACHE before the server confirms
// it", not "no component may ever show an optimistic value". This component
// holds its own optimistic value in local `useState` (`pendingValue`)
// instead of the cache:
//
//   - On flip: set `pendingValue` to the new value, then `mutate`.
//   - On settle (success OR error — see below): clear `pendingValue` back to
//     `null` and let `useSetAutoApprove`'s `onSettled` invalidation (which
//     runs on BOTH branches) refetch the real server value. The display then
//     falls back to `query.data`, always freshly refetched, never a locally
//     remembered snapshot.
//
// CLEARING ON `isPending` GOING FALSE, NOT ON VALUE EQUALITY (a real bug this
// fixes, found in review). An earlier version cleared `pendingValue` only
// once `query.data.auto_approve === pendingValue` — which silently pins the
// switch to a WRONG value forever in two real scenarios: (1) a concurrent
// admin changes the value between this admin's PUT and its refetch landing,
// so the refetched value never equals what THIS tab wrote, and the
// equality guard never fires; (2) a PUT that commits server-side but fails
// in transit (e.g. a 504 after the write) hits `onError`, clearing
// `pendingValue` back to the STALE pre-mutation cache value with no refetch
// ever queued under the old `onSuccess`-only invalidation. Clearing
// unconditionally on settle, combined with `onSettled` (not `onSuccess`)
// always invalidating, means the switch always ends up showing whatever the
// server ACTUALLY has after every attempt — right, wrong, concurrent, or
// transport-failed — rather than a value this component merely hoped for.
import { useEffect, useRef, useState } from "react";
import { useAutoApprove, useSetAutoApprove } from "../../api/config";
import { Button } from "../ui/button";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../lib/modalFocus";

const CONFIRM_TITLE_ID = "auto-approve-confirm-title";

export function AutoApproveToggle({ readOnly = false }: { readOnly?: boolean } = {}) {
  const query = useAutoApprove();
  const mutation = useSetAutoApprove();

  const [pendingValue, setPendingValue] = useState<boolean | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const serverValue = query.data?.auto_approve ?? false;
  const displayedValue = pendingValue ?? serverValue;

  // Drop the local optimistic override the moment the mutation SETTLES
  // (success or error), not when its value happens to match the refetch.
  // `useSetAutoApprove`'s `onSettled` always invalidates on both branches, so
  // by the time `isPending` goes false a fresh refetch is already in flight
  // (or has landed) — `query.data` is the one and only source of truth from
  // here, whatever it turns out to hold.
  useEffect(() => {
    if (!mutation.isPending && pendingValue !== null) {
      setPendingValue(null);
    }
  }, [mutation.isPending, pendingValue]);

  function commit(next: boolean) {
    setPendingValue(next);
    mutation.mutate({ enabled: next });
  }

  function handleToggle() {
    if (mutation.isPending || confirmOpen) return;
    const next = !displayedValue;
    if (next) {
      // Enabling weakens a control — confirm before committing.
      setConfirmOpen(true);
      return;
    }
    commit(false);
  }

  function handleConfirmEnable() {
    setConfirmOpen(false);
    commit(true);
  }

  return (
    // The panel border itself goes amber while auto-approve is ON, so the
    // weakened posture is visible from across the page rather than only on the
    // switch. Matches the mock's `autoBd` treatment.
    <div
      className={`mb-5 rounded-xl border bg-surface px-4.5 py-4 ${
        displayedValue ? "border-status-wait-bd" : "border-border-subtle"
      }`}
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          {readOnly ? (
            <span className="text-sm font-bold text-ink">Auto-approve access requests</span>
          ) : (
            <label htmlFor="auto-approve-switch" className="text-sm font-bold text-ink">
              Auto-approve access requests
            </label>
          )}
          <p className="mt-1 text-xs text-ink-muted">
            When enabled, new requests are approved automatically without human review.
          </p>
        </div>
        {readOnly ? (
          <span id="auto-approve-switch" className="text-sm font-bold text-ink">
            {displayedValue ? "On" : "Off"}
          </span>
        ) : (
        <button
          id="auto-approve-switch"
          type="button"
          role="switch"
          aria-checked={displayedValue}
          onClick={handleToggle}
          disabled={mutation.isPending || query.isPending || confirmOpen}
          aria-busy={mutation.isPending}
          className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:pointer-events-none disabled:opacity-50 ${
            displayedValue ? "bg-accent" : "bg-border-subtle"
          }`}
        >
          <span
            className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
              displayedValue ? "translate-x-6" : "translate-x-1"
            }`}
          />
        </button>
        )}
      </div>

      {/*
        A standing reminder while the control is weakened. `role="status"`, not
        `alert`: this is an ambient condition the admin just chose, not an
        interruption — alert would re-interrupt a screen-reader user on every
        re-render of a state they already confirmed through a dialog.
      */}
      {displayedValue && (
        <div
          role="status"
          className="mt-3 rounded-lg border border-status-wait-bd bg-status-wait-bg px-3 py-2 text-xs font-bold text-status-wait"
        >
          Auto-approve is ON — every new request bypasses human review.
        </div>
      )}

      {query.isError && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          Could not load the current auto-approve setting:{" "}
          {query.error instanceof Error ? query.error.message : "Something went wrong."}
        </div>
      )}

      {mutation.isError && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {mutation.error instanceof Error ? mutation.error.message : "Something went wrong."}
        </div>
      )}

      {!readOnly && (
        <EnableConfirmDialog
          open={confirmOpen}
          onCancel={() => setConfirmOpen(false)}
          onConfirm={handleConfirmEnable}
        />
      )}
    </div>
  );
}

function EnableConfirmDialog({
  open,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={CONFIRM_TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, onCancel)}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        {/* Amber, not red: enabling auto-approve weakens a control but destroys
            nothing, and it is reversible from this same switch. */}
        <div className="mb-1 font-eyebrow text-[11px] font-bold tracking-[0.1em] uppercase text-status-wait">
          Weakens a control
        </div>
        <h2 id={CONFIRM_TITLE_ID} className="mb-2.5 font-display text-[19px] font-medium text-ink">
          Enable auto-approve?
        </h2>
        <p className="mb-4 text-[13px] leading-relaxed text-ink-dim">
          New access requests will be approved automatically without human review. This applies
          immediately to every future request until turned off again.
        </p>
        <div className="mt-5 flex justify-end gap-2.5">
          <Button variant="outline" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="default" onClick={onConfirm}>
            Confirm enable
          </Button>
        </div>
      </div>
    </div>
  );
}
