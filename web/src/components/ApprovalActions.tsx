// web/src/components/ApprovalActions.tsx
//
// Task 10 — inline Approve/Deny for a single Requests-table row. Rendered
// once PER ROW (each instance owns its own useApproveRequest/useDenyRequest,
// so one row's pending mutation never disables another row's buttons).
//
// ADMIN-GATING DECISION (see task-10-report.md for the full rationale): gated
// on `useMe().data?.is_admin` ONLY. There is deliberately NO client-side
// status gate — the backend's permitted-transition set (approve from
// pending/failed/processing/+in-flight-resume; deny from
// {pending, failed}) is derived from a DynamoDB ConditionExpression, and
// duplicating it here as a second, hand-maintained status list is exactly the
// second-source-of-truth this task was told not to invent. An admin can see
// Approve on an already-denied row; clicking it produces a 409 invalid_state,
// which is a first-class, HANDLED outcome (see lib/adminActionError.ts), not
// a client-side ban.
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "./ui/button";
import { DenyReasonDialog } from "./DenyReasonDialog";
import { useApproveRequest } from "../hooks/useApproveRequest";
import { useMe } from "../api/ApiProvider";
import { actionErrorHint, reconcileOnActionError, errorCode, errorRequestId } from "../lib/adminActionError";
import type { RequestRecord } from "../api/types";

export function ApprovalActions({ request }: { request: RequestRecord }) {
  const me = useMe();
  const isAdmin = me.data?.is_admin ?? false;

  const { mutate: approve, isPending: approvePending, isError: approveIsError, error: approveError } =
    useApproveRequest();

  const queryClient = useQueryClient();
  const [denyOpen, setDenyOpen] = useState(false);

  // Nothing renders for a non-admin, or while identity is still resolving —
  // the API is the real authority (403 either way), but flashing the
  // controls on and immediately off while `/v1/me` loads is worse than a
  // brief absence.
  if (!isAdmin) return null;

  const approveErrorId = `approve-error-${request.request_id}`;

  function handleApprove() {
    approve(
      { requestId: request.request_id },
      { onError: (err: unknown) => reconcileOnActionError(queryClient, err) },
    );
  }

  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex gap-2">
        <Button
          size="sm"
          variant="approve"
          aria-label={`Approve request ${request.request_id}`}
          aria-describedby={approveIsError ? approveErrorId : undefined}
          onClick={handleApprove}
          disabled={approvePending}
          aria-busy={approvePending}
        >
          {approvePending ? "Approving…" : "Approve"}
        </Button>
        <Button
          size="sm"
          variant="destructive"
          aria-label={`Deny request ${request.request_id}`}
          onClick={() => setDenyOpen(true)}
        >
          Deny
        </Button>
      </div>

      {approveIsError && (
        <p id={approveErrorId} role="alert" className="text-xs text-status-fail">
          {actionErrorHint(approveError) && (
            <span className="mr-1 font-medium">{actionErrorHint(approveError)}</span>
          )}
          {errorCode(approveError) && <span className="font-mono">{errorCode(approveError)}</span>}
          {errorCode(approveError) && ": "}
          {approveError instanceof Error ? approveError.message : "Something went wrong."}
          {errorRequestId(approveError) && ` (ref: ${errorRequestId(approveError)})`}
        </p>
      )}

      {denyOpen && (
        <DenyReasonDialog requestId={request.request_id} open={denyOpen} onOpenChange={setDenyOpen} />
      )}
    </div>
  );
}
