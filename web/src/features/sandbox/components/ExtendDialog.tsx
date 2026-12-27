// web/src/features/sandbox/components/ExtendDialog.tsx
//
// The confirmation for "Extend to N days": the modal shape of
// `settings/ConfirmDialog` (focus entry and restore, Escape, Tab trap, all from
// `lib/modalFocus`) with a body that states the new end date and that it can be
// done once.
//
// ONE IDEMPOTENCY-KEY PER OPEN. The page mounts this component only while the
// dialog is open, so the key minted here lives exactly as long as one open: a
// retry after a failed attempt reuses it (the server replays rather than
// extending twice), and closing and reopening starts a fresh one.
import { useEffect, useRef, useState } from "react";
import { Button } from "../../../components/ui/button";
import { newIdempotencyKey } from "../../../lib/idempotency";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../../lib/modalFocus";
import { formatDate } from "../../../lib/time";
import { useExtendSandbox } from "../api";
import type { SandboxLease } from "../types";
import { SubmitError } from "./SubmitError";

const TITLE_ID = "extend-sandbox-title";
const ERROR_ID = "extend-sandbox-error";
const DAY_MS = 86_400_000;

/** `started_at` + the total term; null when the lease has no start to count from. */
export function extendedEndDate(startedAt: string | null, totalDays: number): string | null {
  if (startedAt === null) return null;
  const started = new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(startedAt) ? startedAt : `${startedAt}Z`);
  if (Number.isNaN(started.getTime())) return null;
  return new Date(started.getTime() + totalDays * DAY_MS).toISOString();
}

export function ExtendDialog({
  lease,
  totalDays,
  onClose,
}: {
  lease: SandboxLease;
  totalDays: number;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);
  const [idempotencyKey] = useState(newIdempotencyKey);
  const { mutate, isPending, isError, error } = useExtendSandbox();

  useEffect(() => {
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, []);

  const endDate = extendedEndDate(lease.started_at, totalDays);

  function confirm() {
    if (isPending) return;
    mutate({ leaseId: lease.lease_id, idempotencyKey }, { onSuccess: onClose });
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, isPending ? () => {} : onClose)}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id={TITLE_ID} className="font-display text-[19px] font-medium text-ink">
            Extend your sandbox
          </h2>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={onClose}
            disabled={isPending}
          >
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-3">
          <p className="text-sm text-ink">
            {`Extend to ${totalDays} days in total? `}
            {endDate !== null && `The sandbox will end on ${formatDate(endDate)}. `}
            You can only extend once.
          </p>

          {isError && <SubmitError error={error} id={ERROR_ID} />}

          <div className="mt-5 flex justify-end gap-2.5">
            <Button variant="outline" onClick={onClose} disabled={isPending}>
              Cancel
            </Button>
            <Button onClick={confirm} disabled={isPending} aria-busy={isPending}>
              {isPending ? "Extending…" : `Extend to ${totalDays} days`}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
