// web/src/lib/adminActionError.ts
//
// Task 10 — shared conflict-handling policy for the three admin inline
// actions (approve, deny, revoke). Admin actions race against Slack: an
// admin can be looking at a stale row while someone else (or the Slack flow)
// acts on the SAME request first. A 409 `invalid_state` is therefore a NORMAL
// outcome here, not an exceptional one, and every one of the four documented
// failure codes below gets a first-class, deliberate response rather than a
// generic error banner:
//
//   - 409 invalid_state / idempotency_conflict: someone else already acted.
//     Show the server's message VERBATIM and refetch `["requests"]` and
//     `["grants"]` so the row corrects itself — the user must end up looking
//     at the true current state, never a stale row with an error stuck to it.
//   - 404 not_found: the request/grant is gone. Same refetch — the list must
//     reconcile the row out of existence (or to whatever replaced it).
//   - 503 transient: retryable. Say so; invalidate NOTHING, because nothing
//     about server state is known to have changed, and the control must stay
//     enabled so the user can just click again.
//   - 403 not_authorized: the controls render only for admins and `requests`
//     editors, so a 403 arriving anyway means THIS client's `/v1/me` is stale.
//     Surface it honestly and invalidate `["me"]` so the next render re-derives
//     the real rights, rather than silently swallowing the failure and leaving
//     a control the server just refused to honor.
//   - 403 self_approval: a role holder tried to approve their own request. The
//     identity and the row are both current, so show the server's message as it
//     is: no hint, nothing invalidated.
//
// Deliberately NOT a client-side status allowlist for what actions are
// "valid" to attempt — that would be a second source of truth for the
// backend's ConditionExpression-derived transition policy. Offering an
// action that then 409s is an accepted, handled outcome; duplicating the
// permitted-status set here is not.
import type { QueryClient } from "@tanstack/react-query";

import { REQUEST_TIMEOUT_CODE } from "../api/client";

/** Duck-typed, matching NewRequestDialog/RequestAgainButton's error reader — a mocked hook error is a plain Error with code/requestId assigned, not a real ApiError. */
export function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null
    ? (error as { code?: string }).code
    : undefined;
}

export function errorRequestId(error: unknown): string | null {
  const id =
    typeof error === "object" && error !== null
      ? (error as { requestId?: string | null }).requestId
      : undefined;
  return id ?? null;
}

export function errorStatus(error: unknown): number | undefined {
  return typeof error === "object" && error !== null
    ? (error as { status?: number }).status
    : undefined;
}

/**
 * True for the codes/statuses this policy treats as "someone else already
 * changed the world out from under this row" — both 409 flavors and the 404
 * that means the row is simply gone.
 */
function meansStateChanged(code: string | undefined, status: number | undefined): boolean {
  return (
    code === "invalid_state" ||
    code === "idempotency_conflict" ||
    code === "not_found" ||
    status === 409 ||
    status === 404
  );
}

/**
 * An uncertain outcome, not a rejection: the client deadline (`request_timeout`)
 * or the boundary's own 504 (`gateway_timeout`, ~26 s, before the browser's 30 s)
 * fired after the server may already have applied the action.
 */
export function isUncertainOutcome(code: string | undefined, status: number | undefined): boolean {
  return code === REQUEST_TIMEOUT_CODE || code === "gateway_timeout" || status === 504;
}

export function isSelfApproval(code: string | undefined): boolean {
  return code === "self_approval";
}

function isNotAuthorized(code: string | undefined, status: number | undefined): boolean {
  return code === "not_authorized" || status === 403;
}

function isTransient(code: string | undefined, status: number | undefined): boolean {
  return code === "transient" || status === 503;
}

/**
 * Run once from a mutation's `onError`. Reconciles the query cache per the
 * policy above and returns nothing — the component still renders the error
 * verbatim itself via `error`/`errorCode`/`errorRequestId`; this function's
 * only job is deciding WHAT to invalidate, which the hooks (invalidate only
 * on success) never do for us.
 */
export function reconcileOnActionError(queryClient: QueryClient, error: unknown): void {
  const code = errorCode(error);
  const status = errorStatus(error);

  // Uncertain, not rejected: the server may have applied the action before the
  // deadline. Refetch what it could have changed; the caller never replays it.
  if (isUncertainOutcome(code, status)) {
    queryClient.invalidateQueries({ queryKey: ["requests"] });
    queryClient.invalidateQueries({ queryKey: ["request"] });
    queryClient.invalidateQueries({ queryKey: ["grants"] });
    return;
  }

  if (meansStateChanged(code, status)) {
    queryClient.invalidateQueries({ queryKey: ["requests"] });
    queryClient.invalidateQueries({ queryKey: ["grants"] });
    return;
  }

  if (isSelfApproval(code)) return;

  if (isNotAuthorized(code, status)) {
    queryClient.invalidateQueries({ queryKey: ["me"] });
    return;
  }

  // Transient (and anything else undocumented): nothing is known to have
  // changed server-side, so nothing is invalidated. The control stays
  // enabled and the user can just retry.
}

/** A short, honest label for the retry affordance / assistive copy, per code. */
export function actionErrorHint(error: unknown): string | null {
  const code = errorCode(error);
  const status = errorStatus(error);

  if (isUncertainOutcome(code, status)) {
    return "The server did not confirm this in time, so it may or may not have gone through. The list has been refreshed; check the current status before trying again.";
  }
  if (meansStateChanged(code, status)) {
    return "Someone else already changed this. The list has been refreshed.";
  }
  if (isSelfApproval(code)) return null;
  if (isNotAuthorized(code, status)) {
    return "You no longer have permission to do this.";
  }
  if (isTransient(code, status)) {
    return "Temporarily unavailable — you can retry.";
  }
  return null;
}
