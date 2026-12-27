// web/src/components/RevokeConfirmDialog.tsx
//
// Task 10 — confirmation modal for revoking a live grant. Unlike deny, the
// reason is OPTIONAL: a blank or whitespace-only textarea is sent as no
// `reason` at all (mirrors `useRevokeGrant`'s own "omit rather than send
// empty string" contract — see hooks/useRevokeGrant.ts and client.ts's
// revokeGrant docstring).
//
// A grant has no `grant_id` of its own — it is a projection of a request,
// keyed on `request_id` (api/types.ts). `POST /v1/grants/{id}/revoke` takes
// that same request_id.
import { useEffect, useRef } from "react";
import { useState } from "react";
import { Button } from "./ui/button";
import { useRevokeGrant } from "../hooks/useRevokeGrant";
import { isRevokeQueued } from "../api/client";
import { useQueryClient } from "@tanstack/react-query";
import { actionErrorHint, reconcileOnActionError, errorCode, errorRequestId } from "../lib/adminActionError";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../lib/modalFocus";
import type { Grant } from "../api/types";

const ERROR_ID = "revoke-confirm-error";

export function RevokeConfirmDialog({
  grant,
  open,
  onOpenChange,
}: {
  grant: Grant;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [reason, setReason] = useState("");
  // Set when a pool-account revoke was accepted but is still queued: the dialog stays open to say so rather
  // than closing as if the access were already gone.
  const [queued, setQueued] = useState(false);
  const { mutate, isPending, isError, error } = useRevokeGrant();
  const queryClient = useQueryClient();

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  const trimmedReason = reason.trim();

  function handleDone() {
    setQueued(false);
    onOpenChange(false);
  }

  function handleConfirm() {
    if (isPending) return;
    mutate(
      trimmedReason ? { requestId: grant.request_id, reason: trimmedReason } : { requestId: grant.request_id },
      {
        onSuccess: (result) => {
          setReason("");
          if (isRevokeQueued(result)) {
            setQueued(true);
            return;
          }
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
      aria-labelledby="revoke-confirm-title"
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, handleDone)}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id="revoke-confirm-title" className="font-display text-[19px] font-medium text-ink">
            Revoke access
          </h2>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={handleDone}
            disabled={isPending}
          >
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-3">
          <p className="text-[13px] leading-relaxed text-ink-dim">
            This revokes <span className="font-medium text-ink">{grant.role}</span> on{" "}
            <span className="font-medium text-ink">{grant.account_name ?? grant.account_id}</span>{" "}
            <span className="font-mono text-xs text-ink-muted">({grant.account_id})</span> for{" "}
            <span className="font-medium text-ink">{grant.requester}</span>.
          </p>

          {queued ? (
            <p role="status" className="text-[13px] font-medium text-ink">
              Revocation queued — it will complete within a few minutes
            </p>
          ) : (
            <>
              <div>
                <label htmlFor="revoke-reason-textarea" className="mb-1 block text-xs font-medium text-ink-muted">
                  Reason (optional)
                </label>
                <textarea
                  id="revoke-reason-textarea"
                  className="min-h-20 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 py-2.5 text-sm text-ink placeholder:text-ink-muted"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Optional context for the audit log"
                  disabled={isPending}
                  aria-describedby={isError ? ERROR_ID : undefined}
                />
              </div>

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
            </>
          )}

          <div className="mt-5 flex justify-end gap-2.5">
            {queued ? (
              <Button variant="outline" onClick={handleDone}>
                Done
              </Button>
            ) : (
              <>
                <Button variant="outline" onClick={handleDone} disabled={isPending}>
                  Cancel
                </Button>
                <Button variant="destructive" onClick={handleConfirm} disabled={isPending} aria-busy={isPending}>
                  Confirm revoke
                </Button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
