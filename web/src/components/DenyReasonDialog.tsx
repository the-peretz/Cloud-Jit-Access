// web/src/components/DenyReasonDialog.tsx
//
// Task 10 — the reason-collection modal for a Deny action. `core.approvals.deny`
// rejects a blank or oversize reason (`DENIAL_REASON_MAX_LENGTH = 2000`,
// src/core/approvals.py:52) and the same rule is enforced client-side so
// Confirm never even attempts a submission that can only fail — but there is
// NO client-side default reason: a blank textarea can only be fixed by the
// admin typing something real, never silently supplied by this component.
//
// Modality mirrors NewRequestDialog's (Task 9) exactly — initial focus, a
// Tab/Shift+Tab trap, Escape-to-close, focus restore — via the shared
// `lib/modalFocus` module. NewRequestDialog itself is untouched; refactoring
// its own, independently three-round-hardened implementation onto this shared
// module was judged unnecessary regression risk for this task.
import { useEffect, useRef, useState } from "react";
import { Button } from "./ui/button";
import { useDenyRequest } from "../hooks/useDenyRequest";
import { useQueryClient } from "@tanstack/react-query";
import { actionErrorHint, reconcileOnActionError, errorCode, errorRequestId } from "../lib/adminActionError";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../lib/modalFocus";

/** Mirrors `core.approvals.DENIAL_REASON_MAX_LENGTH` (src/core/approvals.py:52). */
export const DENIAL_REASON_MAX_LENGTH = 2000;

const ERROR_ID = "deny-reason-error";

export function DenyReasonDialog({
  requestId,
  open,
  onOpenChange,
}: {
  requestId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [reason, setReason] = useState("");
  const { mutate, isPending, isError, error } = useDenyRequest();
  const queryClient = useQueryClient();

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  const trimmed = reason.trim();
  const isBlank = trimmed === "";
  const isOversize = reason.length > DENIAL_REASON_MAX_LENGTH;
  const canConfirm = !isBlank && !isOversize && !isPending;
  const remaining = DENIAL_REASON_MAX_LENGTH - reason.length;

  function handleConfirm() {
    if (!canConfirm) return;
    mutate(
      { requestId, reason: trimmed },
      {
        onSuccess: () => {
          setReason("");
          onOpenChange(false);
        },
        onError: (err: unknown) => reconcileOnActionError(queryClient, err),
      },
    );
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby="deny-reason-title"
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, () => onOpenChange(false))}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id="deny-reason-title" className="font-display text-[19px] font-medium text-ink">
            Deny request {requestId}
          </h2>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={() => onOpenChange(false)}
            disabled={isPending}
          >
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-2">
          <label htmlFor="deny-reason-textarea" className="block text-xs font-medium text-ink-muted">
            Reason
          </label>
          {/* Deliberately NO `maxLength` attribute — that would silently
              truncate input and make "oversize blocks confirm" unreachable
              by typing. The limit is enforced only in `canConfirm`. */}
          <textarea
            id="deny-reason-textarea"
            className="min-h-24 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 py-2.5 text-sm text-ink placeholder:text-ink-muted"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Why is this request being denied?"
            disabled={isPending}
            aria-invalid={isOversize || isError || undefined}
            aria-describedby={isError ? ERROR_ID : undefined}
          />
          <p
            className={
              isOversize ? "text-xs font-medium text-status-fail" : "text-[13px] leading-relaxed text-ink-dim"
            }
          >
            {isOversize
              ? `${-remaining} characters over the ${DENIAL_REASON_MAX_LENGTH} limit`
              : `${remaining} characters remaining`}
          </p>

          {isError && (
            <div id={ERROR_ID} role="alert" className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm">
              {actionErrorHint(error) && (
                <p className="font-medium text-status-fail">{actionErrorHint(error)}</p>
              )}
              <p className="text-status-fail">
                {errorCode(error) && <span className="font-mono text-xs">{errorCode(error)}</span>}
                {errorCode(error) && ": "}
                {error instanceof Error ? error.message : "Something went wrong."}
              </p>
              {errorRequestId(error) && (
                <p className="mt-1 font-mono text-xs text-ink-muted">Reference: {errorRequestId(error)}</p>
              )}
            </div>
          )}

          <div className="mt-5 flex justify-end gap-2.5">
            <Button variant="outline" onClick={() => onOpenChange(false)} disabled={isPending}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={handleConfirm} disabled={!canConfirm} aria-busy={isPending}>
              Confirm deny
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
