import json
from collections.abc import Callable
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import boto3

from src.core import sandbox_gate
from src.core.errors import FinalWriteUnavailable, OffboardedSinceApproval
from src.core.errors import Transient
from src.core.grant_coverage import find_covering_grant
from src.core.lane_contract import LANE_DEFINITE_FAILURES
from src.core.lanes import (
    is_lane_provider,
    lane_a_display_name,
    lane_alert_names,
    lane_display_name,
    lane_operation_id,
    lane_provider_ids,
)
from src.core.flags import is_enabled
from src.core.presenter import NULL_PRESENTER
from src.core.sandbox import work_hook
from src.services import direct_assignment
from src.services.dynamo import (
    claim_grant_reconciliation,
    claim_retire_enqueue_alert,
    claim_row_alert,
    expire_grant_pending_after_reconciliation,
    get_access_request,
    get_config_value,
    get_grant_reconciliation_redrive_cursor,
    get_lane_adoption_cursor,
    hand_off_due_grant_pending_to_granted,
    hand_off_offboarded_grant_pending_to_granted,
    list_grant_reconciliations_for_redrive,
    list_requests_by_status,
    mark_grant_reconciliation_alerted,
    mark_grant_reconciliation_manual_review,
    release_grant_reconciliation_claim,
    release_row_alert,
    save_grant_reconciliation_redrive_cursor,
    save_lane_adoption_cursor,
)
from src.services import lane_notices, lane_request_store
from src.services.grant_writes import transition_grant_pending_request
from src.services.grant_execution import (
    GrantWorkerRefused,
    execute_check_role_assignment,
    execute_revoke_role,
    execute_verify_role_assignment,
)
from src.services.ops_notify import OPERATOR_MESSAGES as _OPERATOR_MESSAGES  # noqa: F401 -- re-export
from src.services.ops_notify import _notify_ops  # noqa: F401 -- re-export; callers and tests patch it by this module's name today
from src.services.ops_notify import alert_unrecorded_grant
from src.services.ops_notify import notify_operators as notify_reconciliation_operators
from src.services.providers import get_provider
from src.services.scheduler import cancel_revocation_schedule, create_one_shot_schedule

logger = logging.getLogger(__name__)
RECONCILE_ACTION = "reconcile_grant"
#: Generation 1 fires immediately and each later one is delayed
#: RECONCILE_RETRY_DELAY_SECONDS, so the alert on generation N represents
#: (N-1) minutes of unconfirmed time. 4 => the operator is told at 3 minutes.
MAX_RECONCILE_ATTEMPTS = 4

#: Real elapsed seconds after which a created-but-unlisted grant is escalated.
#: Matches the creation-side threshold so both paths page at 3 minutes.
_ALERT_AFTER_SECONDS = 180
RECONCILIATION_CLAIM_LEASE_SECONDS = 60
REDRIVE_GRANTS_ACTION = "redrive_grants"
KEEP_SCHEDULE_ON_DECLINE_FLAG = "grants.keep_schedule_on_decline"


def keep_schedule_on_decline() -> bool:
    return is_enabled(KEEP_SCHEDULE_ON_DECLINE_FLAG)


def failure_keeps_schedule(request) -> bool:
    """The one predicate for "a failed row keeps its expiry schedule", read by the create path, reconciliation and
    the failed card so they cannot disagree. A lane keeps it whatever the flag says: a definite refusal does not
    prove nothing is in the cloud, and the scheduled removal of nothing is a harmless ``absent``."""
    return bool(getattr(request, "scheduler_arn", None)) and (
        is_lane_provider(getattr(request, "cloud_provider", None)) or keep_schedule_on_decline()
    )


RECONCILE_RETRY_DELAY_SECONDS = 60

#: Bounded in-invocation poll for generation 1's (the first, immediate) check
#: only. AWS IAM Identity Center's CreateAccountAssignment is asynchronous:
#: DescribeAccountAssignmentCreationStatus typically needs ~1-2s to flip from
#: IN_PROGRESS to a terminal status, but the immediate self-invoke checks
#: ~0.4s after create -- so it almost always sees "pending" and falls back to
#: the 60s scheduled retry (plus 4-46s of EventBridge Scheduler jitter). This
#: window lets a fast-but-not-instant confirmation resolve inline instead.
#:
#: 15s total, well under BOTH the main and API Lambda's ~29-30s ceiling
#: (lambda.tf / api_v1.tf) even after the grant-worker invoke's own latency
#: and the finalize tail -- and the SAME 15s budget is shared across both the
#: status-check stage below and the listing-check (verify) stage further
#: down, never a fresh budget per stage (see _new_fast_poll_deadline).
#:
#: Throttling (verified 2026-09-27 against
#: https://docs.aws.amazon.com/singlesignon/latest/userguide/limits.html#ssothrottlelimits):
#: IAM Identity Center (SSO Admin) APIs -- which is what
#: DescribeAccountAssignmentCreationStatus and ListAccountAssignments both
#: are -- share a COLLECTIVE 20 TPS throttle limit across the whole IAM
#: Identity Center instance (not a higher per-API limit, and not per-account).
#: CreateAccountAssignment separately caps at 15 outstanding async calls,
#: unrelated to this poll. At most one request's reconciliation is fast-
#: polling at claimed_generation==1 at a time per request (every later
#: generation is scheduler-spaced, not fast-polled), each making at most one
#: retry call per _FAST_POLL_INTERVAL_SECONDS (~0.5 calls/s per polling
#: request) -- so this loop alone would need ~40 AWS requests concurrently
#: fast-polling to approach the 20 TPS ceiling by itself, before counting any
#: of the rest of the fleet's SSO Admin traffic. That is a real shared
#: resource to keep an eye on under high concurrent AWS grant volume, but is
#: not tight enough to justify a slower interval for the common case.
#:
#: Concurrency cost: for as long as this poll runs (up to ~15s), the
#: invocation holds one concurrency slot on whichever Lambda called it --
#: main (reserved_concurrent_executions=50, lambda.tf) or API (60,
#: api_v1.tf) -- instead of returning in well under a second. A burst of
#: concurrent AWS grants each fast-polling at once eats into that headroom
#: faster than the pre-fix instant-return check did; this is a real cost
#: traded for the latency win, not a free one.
_FAST_POLL_TOTAL_SECONDS = 15.0
_FAST_POLL_INTERVAL_SECONDS = 2.0
#: Independent hard cap so a frozen or misbehaving clock (real or mocked)
#: cannot turn the deadline check into an infinite loop.
_FAST_POLL_MAX_ATTEMPTS = 10

#: Injected seams so tests never really sleep or depend on wall-clock time.
_sleep = time.sleep
_monotonic = time.monotonic


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fast_poll_eligible(request, claimed_generation: int) -> bool:
    """Only the first, immediate check (claimed_generation == 1) on an AWS
    request may poll in-invocation. Every later generation is already spaced
    out by RECONCILE_RETRY_DELAY_SECONDS and must behave exactly as before --
    stacking a second bounded wait on top of the schedule would not fix
    anything (the schedule already waited) and would just spend Lambda time.
    Every non-AWS provider is untouched: this fast path exists because AWS's
    real confirmation latency (~1-2s) is close enough to be worth spanning
    in-invocation; other providers' pending semantics are unexamined here and
    must not change.
    """
    from src.core.provider_registry import get as get_provider_entry

    try:
        is_aws_family = get_provider_entry(getattr(request, "cloud_provider", None)).family == "aws"
    except Exception:
        is_aws_family = False
    return claimed_generation == 1 and is_aws_family


def _new_fast_poll_deadline() -> float:
    """One deadline for the WHOLE fast-poll window of a single reconciliation
    event -- shared by both the status-check stage and the listing-check
    stage below, never a fresh one per stage. A per-stage deadline would let
    a request that is pending through the first stage's full budget, then
    unverified through the second stage's full budget, spend up to DOUBLE
    _FAST_POLL_TOTAL_SECONDS in one invocation -- which can exceed both the
    main (30s, lambda.tf) and API (29s, api_v1.tf) Lambda timeouts once the
    grant-worker invoke latency and the finalize tail are added on top.
    """
    return _monotonic() + _FAST_POLL_TOTAL_SECONDS


def _poll_while_pending(initial_value, poll_once, *, deadline: float):
    """Re-run ``poll_once`` (a zero-arg callable returning the same dict shape
    as execute_check_role_assignment/verify) while the caller's own reads of
    it still report "still not resolved", bounded by both ``deadline`` and an
    attempt cap.

    ``initial_value`` is the result the caller ALREADY OBTAINED (the check
    that determined a poll was needed at all) -- this loop does not re-issue
    that call, only the SUBSEQUENT re-checks, so a provider that resolves
    between the first check and the first re-check is not silently skipped
    nor double-counted.

    The loop guard requires a FULL interval of remaining budget before
    starting another sleep-then-call cycle (``_monotonic() +
    _FAST_POLL_INTERVAL_SECONDS <= deadline``), not just "some time left" --
    otherwise a call could still be STARTING right as the deadline passes,
    adding up to another full call's latency past the intended budget.

    ``poll_once`` must itself decide "still pending" vs "resolved" by
    returning ``(finished: bool, value)`` -- this loop is deliberately generic
    over both the creation-status check (pending vs success/failure) and the
    listing-verification check (False vs True/None), which use different
    dicts and different "still waiting" predicates.

    Any exception from ``poll_once`` stops the loop immediately and returns
    the LAST successfully-obtained value -- an ambiguous re-check must never
    turn into a raise, and must never silently keep looping on a broken
    provider call either. In practice this rarely fires for a plain AWS
    ThrottlingException: AWSProvider.check_role_assignment and
    verify_role_assignment already catch their own exceptions internally and
    return an ordinary "pending"/None-verified dict rather than raising, so a
    throttled re-check keeps polling (bounded by the same deadline/attempt
    cap) rather than aborting here. This except exists for whatever DOES
    still raise past that -- e.g. the grant-worker invoke path
    (GrantWorkerUnavailable) when the worker seam is enabled.
    """
    value = initial_value
    attempts = 1
    while _monotonic() + _FAST_POLL_INTERVAL_SECONDS <= deadline and attempts < _FAST_POLL_MAX_ATTEMPTS:
        _sleep(_FAST_POLL_INTERVAL_SECONDS)
        attempts += 1
        try:
            finished, value = poll_once()
        except Exception as error:
            logger.warning(
                "Fast reconciliation poll re-check was ambiguous (exception_class=%s)",
                type(error).__name__,
            )
            break
        if finished:
            break
    return value


def _invoke_reconciliation_lambda(request_id: str, expected_generation: int) -> None:
    function_name = os.environ.get("AWS_LAMBDA_FUNCTION_NAME")
    if not isinstance(function_name, str) or not function_name:
        raise RuntimeError("Lambda function name is unavailable")
    payload = json.dumps(
        {
            "action": RECONCILE_ACTION,
            "request_id": request_id,
            "generation": expected_generation,
        }
    ).encode("utf-8")
    response = boto3.client("lambda").invoke(
        FunctionName=function_name,
        Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live"),
        InvocationType="Event",
        Payload=payload,
    )
    if response.get("StatusCode") != 202:
        raise RuntimeError("Async reconciliation was not accepted")


def enqueue_grant_reconciliation(
    request_id: str,
    *,
    expected_generation: int,
) -> None:
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(expected_generation, int) or isinstance(expected_generation, bool) or expected_generation < 0:
        raise ValueError("expected_generation must be a non-negative integer")

    if expected_generation == 0:
        _invoke_reconciliation_lambda(request_id, expected_generation)
        logger.info(
            "Queued grant reconciliation via immediate invoke (generation=%d)",
            expected_generation,
        )
        return

    claimed_generation = expected_generation + 1
    target_arn = os.environ.get("MAIN_LAMBDA_ALIAS_ARN")
    scheduler_role_arn = os.environ.get("SCHEDULER_ROLE_ARN")
    if not target_arn or not scheduler_role_arn:
        logger.error(
            "Delayed reconciliation scheduling is misconfigured "
            "(target_arn_present=%s, scheduler_role_arn_present=%s); "
            "falling back to immediate invoke",
            bool(target_arn),
            bool(scheduler_role_arn),
        )
        _invoke_reconciliation_lambda(request_id, expected_generation)
        logger.info(
            "Queued grant reconciliation via misconfiguration-fallback immediate invoke (generation=%d)",
            expected_generation,
        )
        return

    try:
        create_one_shot_schedule(
            name=f"reconcile-{request_id}-g{claimed_generation}",
            delay_seconds=RECONCILE_RETRY_DELAY_SECONDS,
            target_arn=target_arn,
            scheduler_role_arn=scheduler_role_arn,
            payload={
                "action": RECONCILE_ACTION,
                "request_id": request_id,
                "generation": expected_generation,
            },
        )
    except Exception as error:
        # Fail-open: a broken scheduler must never kill reconciliation
        # entirely. Fall back to the original immediate invoke -- this can
        # still raise (e.g. if the invoke itself is also broken), and that
        # propagation is intentional so the caller reaches manual review.
        logger.error(
            "Could not create delayed reconciliation schedule (exception_class=%s); falling back to immediate invoke",
            type(error).__name__,
        )
        _invoke_reconciliation_lambda(request_id, expected_generation)
        logger.info(
            "Queued grant reconciliation via scheduler-failure-fallback immediate invoke (generation=%d)",
            expected_generation,
        )
        return

    logger.info(
        "Queued grant reconciliation via delayed schedule (generation=%d, claimed_generation=%d)",
        expected_generation,
        claimed_generation,
    )


def redrive_grant_reconciliations(*, client=None) -> dict:
    """Queue one fair, bounded recovery batch and isolate poison enqueues.

    A lane (OCI) row whose grant hop died stays ``processing``; adoption first moves it to ``grant_pending`` so the
    batch below, and reconciliation, can finish or clean it up. It runs in its own try/except so it can neither
    block nor fail the existing batch.
    """
    try:
        adopt_lapsed_lane_processing(client=client)
    except Exception as error:
        logger.error("Lane processing adoption failed (exception_class=%s)", type(error).__name__)
    cursor = get_grant_reconciliation_redrive_cursor()
    candidates, next_cursor = list_grant_reconciliations_for_redrive(
        lease_seconds=RECONCILIATION_CLAIM_LEASE_SECONDS,
        start_key=cursor,
    )
    queued = 0
    failures = 0
    for request, expected_generation in candidates:
        try:
            enqueue_grant_reconciliation(
                request.request_id,
                expected_generation=expected_generation,
            )
            queued += 1
        except Exception as error:
            failures += 1
            logger.error(
                "Could not enqueue grant reconciliation redrive (exception_class=%s)",
                type(error).__name__,
            )
    save_grant_reconciliation_redrive_cursor(next_cursor)
    if failures:
        raise RuntimeError(f"Failed to enqueue {failures} grant reconciliation(s)")
    return {"statusCode": 200, "result": "redriven", "queued": queued}


def verification_enabled(provider_id: str) -> bool:
    """Whether independent assignment verification is switched on.

    Off by default: the check needs sso:ListAccountAssignments on the org
    management-account role, which is granted by hand outside Terraform, so
    the code ships dark and is enabled once that IAM change is live.
    """
    try:
        from src.core.provider_registry import get as get_provider_entry, verify_config_key

        try:
            entry = get_provider_entry(provider_id)
        except Exception:
            return get_config_value("aws_verify_assignments") is True
        return get_config_value(verify_config_key(entry)) is True
    except Exception as error:
        logger.warning(
            "Could not read the assignment verification flag (exception_class=%s)",
            type(error).__name__,
        )
        return False


def verify_provider_assignment(request, provider):
    """Independently confirm the grant really exists at the provider.

    Returns True (listed), False (conclusively absent) or None (not checked /
    could not check). Only False is actionable -- None must never block a
    grant, or a missing IAM permission or an unsupported provider would stall
    every request.
    """
    if not verification_enabled(request.cloud_provider):
        return None
    try:
        result = execute_verify_role_assignment(provider, request)
    except Exception as error:
        # Unchanged posture: ANY verification failure -- including the grant
        # worker being unreachable -- is "not checked" (None), never False.
        # Only False is actionable, and a False here would demote a healthy
        # grant into the reconcile loop.
        logger.warning(
            "Assignment verification was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        return None
    if not isinstance(result, dict):
        return None
    verified = result.get("verified")
    return verified if verified in (True, False) else None


def _provider_status(result) -> str:
    if not isinstance(result, dict):
        return "pending"
    status = result.get("status")
    success = result.get("success")
    if status == "success" and success is True:
        return "success"
    if status == "failure" and success is False:
        return "failure"
    if status == "pending":
        return "pending"
    if status is None and success is True:
        return "success"
    if status is None and success is False:
        return "failure"
    return "pending"


class LaneOutcomeUnknown(RuntimeError):
    """An OCI ``granted`` write raised and a fresh read could not prove it landed: retry, never success."""


def _transition_reconciled(
    request,
    target_status: str,
    *,
    clear_schedule: bool = False,
    email_unverified: bool = False,
    lane_member: str | None = None,
    denial_reason: str | None = None,
    client=None,
) -> bool:
    transition_kwargs = {}
    if denial_reason is not None:
        transition_kwargs["denial_reason"] = denial_reason
    if clear_schedule:
        transition_kwargs["clear_schedule"] = True
    try:
        if target_status == "granted" and is_lane_provider(request.cloud_provider):
            # An OCI `-> granted` also checks the end-intent mark and the de-provision marker (spec 5.1a). A
            # refusal is "not transitioned"; the plain transition below must never write OCI `granted`.
            changed = lane_request_store.transition_lane_grant_pending_to_granted(
                request.request_id,
                attempt_id=request.processing_attempt_id,
                operation_id=request.provider_operation_id,
                reconciliation_generation=request.reconciliation_generation,
                reconciliation_owner=request.reconciliation_owner,
                user_email=request.user_email,
                request_created_at=request.created_at,
                confirmed_at=_utc_now().astimezone(timezone.utc).isoformat(),
                email_unverified=email_unverified,
                **({"lane_member": lane_member} if lane_member else {}),
            )
        else:
            changed = transition_grant_pending_request(
                request.request_id,
                attempt_id=request.processing_attempt_id,
                operation_id=request.provider_operation_id,
                reconciliation_generation=request.reconciliation_generation,
                reconciliation_owner=request.reconciliation_owner,
                status=target_status,
                **transition_kwargs,
            )
    except OffboardedSinceApproval:
        raise
    except Exception as error:
        logger.error(
            "Reconciliation result write was ambiguous (target=%s, exception_class=%s)",
            target_status,
            type(error).__name__,
        )
        try:
            current = get_access_request(request.request_id, consistent=True)
        except Exception:
            current = None
        proven = bool(
            current is not None
            and current.status == target_status
            and current.processing_attempt_id == request.processing_attempt_id
            and current.reconciliation_generation == request.reconciliation_generation
            and current.reconciliation_owner == request.reconciliation_owner
            and (
                target_status != "failed"
                or (
                    (
                        current.scheduler_arn,
                        current.scheduler_name,
                        current.expires_at,
                        current.grant_expiry_due_at,
                    )
                    == (
                        (None, None, None, None)
                        if clear_schedule
                        else (
                            request.scheduler_arn,
                            request.scheduler_name,
                            request.expires_at,
                            request.grant_expiry_due_at,
                        )
                    )
                )
            )
        )
        if not proven and isinstance(error, FinalWriteUnavailable):
            alert_unrecorded_grant(client, request.request_id)
        if not proven and target_status == "granted" and is_lane_provider(request.cloud_provider):
            raise LaneOutcomeUnknown("the OCI granted write could not be confirmed") from error
        return proven
    return bool(changed)


def _covering_grant_for(request):
    """The later approved grant that still needs this assignment, or None to delete as before."""
    try:
        return find_covering_grant(
            request_id=request.request_id,
            user_email=request.user_email,
            account_id=request.account_id,
            permission=request.permission,
            cloud_provider=request.cloud_provider,
            expires_at=request.expires_at,
            provider_principal_id=request.provider_principal_id,
            provider_permission_id=request.provider_permission_id,
        )
    except Exception as error:
        logger.error(
            "Coverage check failed; revoking as before (request_id=%s, exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
        return None


def alert_queue_failure_once(
    client,
    *,
    request_id: str,
    account_id: str,
    error: Exception,
    what: str,
    detail: str | None = None,
) -> None:
    """Log every failure; send the ``sandbox_check_incomplete`` ops alert once per request.

    The conditional write on the row decides who is first (``claim_retire_enqueue_alert``); if that write
    itself fails the alert is sent anyway (fail loud). Shared by the scheduled expiry (``app_revoke``) and the
    reconciled expiry below.
    """
    logger.error(
        "Could not queue the %s of a sandbox grant (account_id=%s, exception_class=%s)",
        what,
        account_id,
        type(error).__name__,
    )
    try:
        first = claim_retire_enqueue_alert(request_id, alerted_at=datetime.now(timezone.utc).isoformat())
    except Exception as claim_error:
        logger.error("Could not record the queue-failure alert (exception_class=%s)", type(claim_error).__name__)
        first = True
    if not first:
        return
    try:
        notify_reconciliation_operators(
            client,
            reason="sandbox_check_incomplete",
            detail=detail
            or (
                f"The {what} of request {request_id} on sandbox pool account {account_id} could not be queued "
                f"({type(error).__name__}). Nothing was deleted inline; convergence closes the account at lease end."
            ),
        )
    except Exception as notify_error:
        logger.error("Sandbox queue-failure ops alert failed (exception_class=%s)", type(notify_error).__name__)


#: The retire a due reconciled expiry hands to the queue (ruling R5-13 attribution).
_RECONCILED_EXPIRY = {
    "actor": "system",
    "actor_type": "system",
    "source": "sandbox",
    "reason": "expired after reconciliation",
    "final_status": "expired",
}


def _queue_pool_row_expiry(request, client) -> dict | None:
    """Hand the expiry of an AWS pool row to the work queue. None means "run the inline delete".

    Same surface rule as ``core.grants.revoke``: with the queue disabled this returns None before anything is
    read or written (Plan 1, unchanged). With it enabled, nothing deletes inline behind the queue's back:

    1. A pool check that cannot be read goes to manual review (never an inline delete).
    2. The row is moved ``grant_pending -> granted`` under the reconciliation fence FIRST, keeping its
       schedule and ``grant_expiry_due_at`` (``dynamo.hand_off_due_grant_pending_to_granted``; no finalize,
       no DM, no new schedule): the retire consumer refuses to act on ``grant_pending``, so without this the
       row would wait for a settlement only reconciliation could make (ruling R5-15, X1).
    3. Then the retire is enqueued. If that fails the row is ALREADY ``granted`` and must not be re-handled by
       a redrive, so the intent is written to the row as the durable retire marker (convergence retries
       marked rows), one ops alert goes out, and the call returns without raising.
    """
    if request.cloud_provider != sandbox_gate.SANDBOX_GATED_PROVIDER or not work_hook.queue_enabled():
        return None
    try:
        is_pool = sandbox_gate.is_sandbox_pool_account(request.account_id)
    except Transient as error:
        logger.error(
            "Pool check failed during a reconciled expiry; not deleting inline (exception_class=%s)",
            type(error).__name__,
        )
        return _manual_review(client, request)
    if not is_pool:
        return None

    try:
        handed_off = hand_off_due_grant_pending_to_granted(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            requested_by=_RECONCILED_EXPIRY["actor"],
            actor_type=_RECONCILED_EXPIRY["actor_type"],
            reason=_RECONCILED_EXPIRY["reason"],
            source=_RECONCILED_EXPIRY["source"],
            final_status=_RECONCILED_EXPIRY["final_status"],
        )
    except Exception as error:
        # The write may or may not have landed. A confirmed hand-off carries the marker; anything else is
        # retryable: raise, so the claim lease expires and the redrive tries again.
        logger.error("Reconciled expiry hand-off write was ambiguous (exception_class=%s)", type(error).__name__)
        try:
            current = get_access_request(request.request_id, consistent=True)
        except Exception:
            current = None
        handed_off = bool(
            current is not None
            and current.status == "granted"
            and current.grant_expiry_due_at
            and current.retire_requested_at
            and current.processing_attempt_id == request.processing_attempt_id
        )
        if not handed_off:
            raise
    if not handed_off:
        # The fence no longer holds (the row settled or was claimed elsewhere): nothing was written.
        return {"statusCode": 200, "result": "stale"}

    try:
        queued = work_hook.enqueue_retire_request(request.request_id, request.account_id, **_RECONCILED_EXPIRY)
        error = None if queued else RuntimeError("the work queue was switched off during the hand-off")
    except (Transient, RuntimeError) as raised:
        error = raised
    if error is None:
        logger.info("Queued the post-create expiry of a sandbox pool grant (request_id=%s)", request.request_id)
        return {"statusCode": 200, "result": "revoke_queued"}

    # The marker was written with the hand-off itself, so the intent is already durable: convergence retries
    # the marked row. Alert once and return; raising would send the redrive back at a row that is now granted.
    alert_queue_failure_once(
        client,
        request_id=request.request_id,
        account_id=request.account_id,
        error=error,
        what="post-create expiry",
        detail=(
            f"The post-create expiry of request {request.request_id} on sandbox pool account "
            f"{request.account_id} could not be queued ({type(error).__name__}). Nothing was deleted inline; the "
            "row is marked and the marked-row retry (and convergence at lease end) will close it."
        ),
    )
    return {"statusCode": 200, "result": "revoke_queue_failed"}


def _expire_reconciled_grant(request, provider, client, *, presenter=NULL_PRESENTER) -> dict:
    if not request.scheduler_name or not request.expires_at:
        return _manual_review(client, request)
    covering = _covering_grant_for(request)
    if covering is None:
        queued_result = _queue_pool_row_expiry(request, client)
        if queued_result is not None:
            return queued_result
        try:
            # {} matches the pre-seam direct call exactly -- this site never
            # passed a provider snapshot, so the provider resolves the principal
            # itself. Flag-on, the worker path (process_provider_revoke) ignores
            # this {} and populates its own snapshot from the durable row's
            # recorded provider_principal_id/provider_permission_id instead -- see
            # execute_revoke_role's docstring.
            revoke_result = execute_revoke_role(provider, request, {})
        except Exception as error:
            logger.error(
                "Post-create expiry revoke was ambiguous (exception_class=%s)",
                type(error).__name__,
            )
            return _manual_review(client, request)
        if not isinstance(revoke_result, dict) or revoke_result.get("success") is not True:
            logger.error("Post-create expiry revoke was not confirmed")
            return _manual_review(client, request)
    else:
        # The covering row's own schedule deletes the assignment at ITS expiry.
        logger.info(
            "Skipped the post-create expiry revoke: a later grant still covers this assignment "
            "(request_id=%s, covering_request_id=%s)",
            request.request_id,
            covering.request_id,
        )

    try:
        expired = expire_grant_pending_after_reconciliation(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
    except Exception as error:
        logger.error(
            "Post-create expiry write was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        try:
            current = get_access_request(request.request_id, consistent=True)
        except Exception:
            current = None
        expired = bool(
            current is not None
            and current.status == "expired"
            and current.scheduler_arn is None
            and current.scheduler_name is None
            and current.expires_at is None
            and current.grant_expiry_due_at is None
        )
        if not expired:
            return _manual_review(client, request)
    if not expired:
        return {"statusCode": 200, "result": "stale"}

    # Do not hoist: this must stay function-local so tests that patch
    # src.core.grants.emit_access_ended keep reaching this call site
    # (tests/services/test_reconciliation_copy_sync_gaps.py,
    # test_grant_reconciliation_coverage.py, test_reconciliation_oci.py). A
    # module-level import would bind the real function at import time.
    from src.core.grants import emit_access_ended

    if covering is None:
        emit_access_ended(
            client,
            request,
            role_name=request.permission,
            account_id=request.account_id,
            cloud_provider=request.cloud_provider,
            reason="expired after reconciliation",
        )
    else:
        logger.info(
            "Expiry DM suppressed: access continues under a covering grant (request_id=%s, covering_request_id=%s)",
            request.request_id,
            covering.request_id,
        )

    # The second of exactly two grant.expired sites. Kept off emit_access_ended
    # above for the same reason as the scheduled path: that emitter is shared
    # with revoke. Reached only after the confirmed expiry write -- the stale
    # and manual-review returns above stay audit-free.
    try:
        from src.core import audit

        details = {
            "account_id": request.account_id,
            "role": request.permission,
            # Request origin, same meaning and fallback as the core emit
            # sites. Available here because this path has the full record;
            # the scheduled-expiry site in app_revoke deliberately omits it,
            # since `request` may be None there.
            "source": request.source or "slack",
            "trigger": "reconciliation_expiry",
        }
        if covering is not None:
            details["provider_revoke"] = "skipped_covered"
            details["covered_by_request_id"] = covering.request_id
        audit.emit(
            "grant.expired",
            audit.SYSTEM_ACTOR,
            "system",
            provider=request.cloud_provider,
            request_id=request.request_id,
            details=details,
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for grant.expired")

    # Issue #49: the copies still offer "Check grant status". The fenced write
    # does not touch the in-memory row, so advance it before drawing.
    request.status = "expired"
    _render_terminal(presenter, request)
    return {"statusCode": 200, "result": "expired"}


def _requeue_late_expiry_tombstone(request_id: str, client) -> dict | None:
    """Recover when expiry raced a normal successful reconciliation write."""
    try:
        current = get_access_request(request_id, consistent=True)
    except Exception:
        return None
    if not (
        current is not None
        and current.status == "grant_pending"
        and current.grant_expiry_due_at
        and isinstance(current.reconciliation_generation, int)
        and not isinstance(current.reconciliation_generation, bool)
        and current.reconciliation_generation >= 0
    ):
        return None
    try:
        enqueue_grant_reconciliation(
            request_id,
            expected_generation=current.reconciliation_generation,
        )
    except Exception as error:
        logger.error(
            "Could not requeue raced expiry reconciliation (exception_class=%s)",
            type(error).__name__,
        )
        return _manual_review(client, current)
    return {"statusCode": 202, "result": "pending"}


def _mark_manual_review(request) -> bool:
    if not (
        request is not None
        and request.processing_attempt_id
        and request.provider_operation_id
        and isinstance(request.reconciliation_generation, int)
        and request.reconciliation_generation >= 1
        and request.reconciliation_owner
        and request.reconciliation_claimed_at
    ):
        return False
    try:
        marked = mark_grant_reconciliation_manual_review(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            reconciliation_claimed_at=request.reconciliation_claimed_at,
        )
    except Exception as error:
        logger.error(
            "Manual-review marker write was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        marked = False
    if marked:
        return True
    try:
        current = get_access_request(request.request_id, consistent=True)
    except Exception:
        current = None
    return bool(
        current is not None
        and current.status == "grant_pending"
        and current.processing_attempt_id == request.processing_attempt_id
        and current.provider_operation_id == request.provider_operation_id
        and current.reconciliation_generation == request.reconciliation_generation
        and current.reconciliation_owner == request.reconciliation_owner
        and current.reconciliation_claimed_at == request.reconciliation_claimed_at
        and current.reconciliation_manual_review_at
    )


def _manual_review(client, request=None) -> dict:
    logger.error("Grant reconciliation requires manual review")
    notified = _notify_ops(
        client,
        "A cloud access grant could not be reconciled safely and needs manual review.",
    )
    if not notified:
        _raise_unconfirmed_hold("manual_review")
    if not _mark_manual_review(request):
        _raise_unconfirmed_hold("manual_review")
    return {"statusCode": 202, "result": "manual_review"}


def _raise_unconfirmed_hold(kind: str) -> None:
    logger.error("Grant reconciliation hold could not be confirmed (kind=%s)", kind)
    raise RuntimeError("grant reconciliation hold could not be confirmed")


def _release_claim_after_handoff(request) -> None:
    try:
        release_grant_reconciliation_claim(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            reconciliation_claimed_at=request.reconciliation_claimed_at,
        )
    except Exception as error:
        logger.error(
            "Reconciliation claim release was ambiguous (exception_class=%s)",
            type(error).__name__,
        )


def _seconds_since_grant_started(request) -> int | None:
    """Real seconds since the provider created this grant, or None.

    Derived from the timestamp rather than a counter so it reflects wall-clock
    time even when generations advance in a burst (the immediate-invoke
    fallback taken when the scheduler is unavailable).
    """
    started = getattr(request, "grant_started_at", None)
    if not isinstance(started, str) or not started.strip():
        return None
    try:
        started_at = datetime.fromisoformat(started.strip())
    except ValueError:
        return None
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    return int((_utc_now().astimezone(timezone.utc) - started_at).total_seconds())


def _alert_unverified_grant(request, client, *, seconds: int) -> None:
    """Tell operators a live-but-invisible grant is overdue.

    Deliberately NOT _handle_alert_threshold: that marks the row alerted,
    which is terminal (it fences the claim and hides the row from redrive).
    This grant is real and still reconciling, so it must stay claimable.
    Failure to notify is logged, never raised -- losing the alert must not
    also stop the loop that is still trying to confirm the grant.
    """
    minutes = max(1, seconds // 60)
    detail = _describe_stuck_grant(request, unverified=True, minutes=minutes)
    try:
        notify_reconciliation_operators(client, reason="threshold", detail=detail)
    except Exception as error:
        logger.error(
            "Could not alert operators about an unlisted grant (exception_class=%s)",
            type(error).__name__,
        )


def _unconfirmed_minutes() -> int:
    """Minutes of unconfirmed time the alert threshold represents."""
    return ((MAX_RECONCILE_ATTEMPTS - 1) * RECONCILE_RETRY_DELAY_SECONDS) // 60


def _describe_stuck_grant(request, *, unverified: bool, minutes: int | None = None) -> str:
    """Operator-facing detail for a grant that has not landed.

    Sent to admin DMs only -- see _notify_ops. Deliberately defensive: a
    partial record must still produce an alert, so every field falls back
    rather than raising.
    """
    elapsed = _unconfirmed_minutes() if minutes is None else minutes
    if unverified:
        headline = (
            "A cloud access assignment was created at the provider but is still "
            "not listed on the account after %d minutes. It is still being "
            "reconciled and the requester has NOT been told they have access. "
            "Operator review is required."
        ) % elapsed
    else:
        headline = (
            "A cloud access assignment is still unconfirmed after %d minutes. "
            "The requester has NOT been told they have access. Operator review "
            "is required."
        ) % elapsed
    fields = [
        ("request", getattr(request, "request_id", None)),
        ("requester", getattr(request, "user_email", None)),
        ("provider", getattr(request, "cloud_provider", None)),
        ("account", getattr(request, "account_id", None)),
        ("permission", getattr(request, "permission", None)),
        ("operation", getattr(request, "provider_operation_id", None)),
    ]
    detail = ", ".join(f"{label}={value}" for label, value in fields if value)
    return f"{headline} ({detail})" if detail else headline


def _handle_alert_threshold(request, client, *, unverified: bool = False) -> dict:
    if not notify_reconciliation_operators(
        client,
        reason="threshold",
        detail=_describe_stuck_grant(request, unverified=unverified),
    ):
        _raise_unconfirmed_hold("threshold")
    try:
        alerted = mark_grant_reconciliation_alerted(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            reconciliation_claimed_at=request.reconciliation_claimed_at,
        )
    except Exception as error:
        logger.error(
            "Reconciliation alert write was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        alerted = False
    if alerted:
        return {"statusCode": 202, "result": "pending_alerted"}

    try:
        current = get_access_request(request.request_id, consistent=True)
    except Exception:
        current = None
    if (
        current is not None
        and current.status == "grant_pending"
        and current.processing_attempt_id == request.processing_attempt_id
        and current.provider_operation_id == request.provider_operation_id
        and current.reconciliation_generation == request.reconciliation_generation
        and current.reconciliation_owner == request.reconciliation_owner
        and current.reconciliation_claimed_at == request.reconciliation_claimed_at
        and current.reconciliation_alerted_at
    ):
        return {"statusCode": 202, "result": "pending_alerted"}
    _raise_unconfirmed_hold("threshold")


def _valid_coordinates(channel_id, message_ts) -> bool:
    return isinstance(channel_id, str) and bool(channel_id) and isinstance(message_ts, str) and bool(message_ts)


def _source_coordinates(request):
    """The approval message reconciliation draws as its source.

    The legacy pair wins: it is the channel post, or the copy an admin last
    clicked. A row whose pair was never written (issue #49) falls back to its
    first valid ``approval`` ref. Auto-approved notices are a different
    message and never qualify.
    """
    legacy = (request.approval_message_channel, request.approval_message_ts)
    if _valid_coordinates(*legacy):
        return legacy
    refs = getattr(request, "approval_message_refs", None)
    for ref in refs if isinstance(refs, list) else []:
        if isinstance(ref, dict) and ref.get("kind") == "approval":
            pair = (ref.get("channel"), ref.get("ts"))
            if _valid_coordinates(*pair):
                return pair
    return None


def _terminal_presenter(request, presenter_factory):
    """A presenter targeting this request's approval message, or NULL_PRESENTER.

    ``presenter_factory`` is injected by ``src.app`` rather than imported here:
    building a Slack presenter means reaching into ``src.handlers``, and no
    module under ``src.services`` does that. The service knows only that it can
    ask for a presenter given a ``(channel, ts)``.

    Falls back to NULL_PRESENTER whenever no source coordinates exist (neither
    the legacy pair nor any valid `approval` ref) or the factory raises.
    Re-rendering the message is a courtesy on top of an already-committed
    transition; it must never be able to break one.
    """
    if presenter_factory is None:
        return NULL_PRESENTER
    source = _source_coordinates(request)
    if source is None:
        return NULL_PRESENTER
    channel_id, message_ts = source
    try:
        presenter = presenter_factory(channel_id, message_ts)
    except Exception as error:
        logger.warning(
            "Could not build the approval message presenter (exception_class=%s)",
            type(error).__name__,
        )
        return NULL_PRESENTER
    return presenter if presenter is not None else NULL_PRESENTER


def _render_terminal(presenter, request) -> None:
    """Draw ``request``'s terminal state on its source copy, then the others:
    one chat.update per copy. Never raises -- the transition already landed."""
    try:
        presenter.render_status(request)
    except Exception as error:
        logger.warning(
            "Could not render the approval message after reconciliation (request_id=%s, exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
    _sync_terminal_copies(presenter, request)


def _sync_terminal_copies(presenter, request) -> None:
    """Redraw the other stored approval copies after a terminal write. Looked
    up by attribute (presenter doubles implement only part of the protocol),
    and a failure is logged, never raised: the transition already landed."""
    sync = getattr(presenter, "sync_copies", None)
    if not callable(sync):
        return
    try:
        sync(request)
    except Exception as error:
        logger.warning(
            "Could not sync approval message copies after reconciliation (request_id=%s, exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )


def _alert_lane(
    client, request_id: str, *, reason: str, detail: str, provider_id: str, release_claim: Callable[[], object]
) -> None:
    """One ops alert for a lane row; the channel copy names no user, the admin DM detail carries the request id.

    The caller already spent a once-only claim. When nothing was delivered (notify returned False or raised) the claim
    is released through ``release_claim`` -- a conditional clear of the exact value that caller wrote -- so the next pass
    alerts again instead of the alert being lost for good. A failed release is logged; the worst case is the old
    behaviour.
    """
    try:
        delivered = notify_reconciliation_operators(
            client, reason=reason, detail=detail, lane_names=lane_alert_names(provider_id)
        )
    except Exception as error:
        logger.error("Could not send the %s ops alert (exception_class=%s)", reason, type(error).__name__)
        delivered = False
    if delivered:
        return
    logger.warning(
        "The %s ops alert was not delivered; releasing its once-only claim so the next pass re-alerts", reason
    )
    try:
        release_claim()
    except Exception as error:
        logger.error("Could not release the %s alert claim (exception_class=%s)", reason, type(error).__name__)


def _requeue_lane(request, client, claimed_generation: int) -> dict:
    """Keep re-ensuring a lane grant that is not confirmed. Never writes ``failed``, never cancels the schedule.

    At every ``MAX_RECONCILE_ATTEMPTS`` multiple the once-only ``lane_alerted_at`` claim sends one alert; the
    requeue follows in the same invocation. ``reconciliation_alerted_at`` is never written, because it would stop
    every later claim and redrive (spec 5.1a).
    """
    if claimed_generation % MAX_RECONCILE_ATTEMPTS == 0:
        alerted_at = _utc_now().isoformat()
        try:
            first = lane_request_store.claim_lane_alert(request.request_id, alerted_at=alerted_at)
        except Exception as error:
            # Fail loud: a duplicate alert is better than none.
            logger.error("Could not record the OCI pending alert (exception_class=%s)", type(error).__name__)
            first = True
        if first:
            _alert_lane(
                client,
                request.request_id,
                reason="lane_grant_pending",
                detail=(
                    f"{lane_a_display_name(request.cloud_provider)} grant (request {request.request_id}) is still "
                    "unconfirmed after automated re-checks. It keeps being re-ensured and its expiry schedule is "
                    "kept; operator review is required."
                ),
                provider_id=request.cloud_provider,
                release_claim=lambda: lane_request_store.release_lane_alert(request.request_id, alerted_at=alerted_at),
            )
    try:
        enqueue_grant_reconciliation(request.request_id, expected_generation=claimed_generation)
    except Exception as error:
        # Not manual review: that marker would stop every later claim. Raising lets the claim lease lapse so the
        # redrive picks the row up again.
        logger.error("Could not requeue OCI grant reconciliation (exception_class=%s)", type(error).__name__)
        raise RuntimeError("OCI grant reconciliation could not be requeued") from error
    _release_claim_after_handoff(request)
    return {"statusCode": 202, "result": "pending"}


def _lane_provider(request):
    """The provider handle for the expiry path, or None. A lane revoke never uses it (grant_execution routes it
    through the revoke worker), so a failed lookup must not stop an expiry."""
    try:
        return get_provider(request.cloud_provider)
    except Exception as error:
        logger.error("Could not resolve the lane provider (exception_class=%s)", type(error).__name__)
        return None


def _fail_definitively(request, result, client, *, presenter_factory) -> dict:
    """A provider's definitive failure: cancel the schedule unless kept, write ``failed``, tell ops, redraw.

    Shared by the generic branch and the lane branch (a lane's ``lane_*`` refusal). A lane refusal is also announced to the admins/operators after the row is
    failed; that notice never raises.
    """
    request_id = request.request_id
    provider_error = ""
    raw_provider_error = result.get("error")
    if isinstance(raw_provider_error, str):
        provider_error = raw_provider_error.strip()
    logger.error(
        "Grant reconciliation resolved to failed (request_id=%s, provider_error=%s)",
        request_id,
        provider_error or "<none>",
    )
    keep_schedule = failure_keeps_schedule(request)
    if request.scheduler_arn and not keep_schedule:
        try:
            cancelled = cancel_revocation_schedule(request.scheduler_arn)
        except Exception as error:
            logger.error(
                "Revocation schedule cancellation was ambiguous (exception_class=%s)",
                type(error).__name__,
            )
            return _manual_review(client, request)
        if cancelled is not True:
            return _manual_review(client, request)
    if request.direct_assignment_check:
        direct_assignment.release_check(request.request_id, request.processing_attempt_id)
    lane_refusal = provider_error in LANE_DEFINITE_FAILURES and is_lane_provider(request.cloud_provider)
    reason = lane_notices.requester_refusal_text(request, provider_error) if lane_refusal else None
    if not _transition_reconciled(
        request, "failed", clear_schedule=not keep_schedule, **({"denial_reason": reason} if reason else {})
    ):
        return {"statusCode": 200, "result": "stale"}
    ops_text = "A cloud access assignment finished with a definitive failure."
    if provider_error:
        ops_text += f" Provider error: {provider_error}"
    _notify_ops(client, ops_text)
    # The fenced write above landed, but _transition_reconciled does not mutate the in-memory object. Without this
    # line render_status would draw the request as it still reads locally, `grant_pending`, and re-post the exact
    # stale "still pending" message this whole change exists to retire.
    request.status = "failed"
    if not keep_schedule:
        request.scheduler_arn = None
        request.scheduler_name = None
        request.expires_at = None
        request.grant_expiry_due_at = None
    _render_terminal(_terminal_presenter(request, presenter_factory), request)
    if lane_refusal:
        lane_notices.notify_add_refusal(request, provider_error, client=client)
    return {"statusCode": 200, "result": "failed"}


def _queue_offboarded_pool_removal(request, client) -> dict | None:
    """Hand an offboarded requester's AWS pool row to the work queue. None means "remove it as any other row".

    The retire consumer cannot act on ``grant_pending``, so the row is first moved to ``granted`` with the retire
    marker, in one write under the reconciliation fence. No other row is moved.
    """
    if request.cloud_provider != sandbox_gate.SANDBOX_GATED_PROVIDER or not work_hook.queue_enabled():
        return None
    try:
        if not sandbox_gate.is_sandbox_pool_account(request.account_id):
            return None
    except Transient as error:
        # The ordinary removal reads it again, and alerts and retries if it still cannot.
        logger.error("Pool check failed during an offboarded removal (exception_class=%s)", type(error).__name__)
        return None

    # Function-local, like the other imports of the offboarding path.
    from src.services.deprovision_identity import DEPROVISION_ACTOR, DEPROVISION_ACTOR_TYPE, DEPROVISION_SOURCE

    retire = {
        "actor": DEPROVISION_ACTOR,
        "actor_type": DEPROVISION_ACTOR_TYPE,
        "source": DEPROVISION_SOURCE,
        "reason": "access de-provisioned in the identity provider during approval",
        "final_status": "revoked",
    }
    try:
        handed_off = hand_off_offboarded_grant_pending_to_granted(
            request.request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=request.reconciliation_generation,
            reconciliation_owner=request.reconciliation_owner,
            requested_by=retire["actor"],
            actor_type=retire["actor_type"],
            reason=retire["reason"],
            source=retire["source"],
            final_status=retire["final_status"],
        )
    except Exception as error:
        # The write may or may not have landed; anything unconfirmed raises, so the redrive tries again.
        logger.error("Offboarded removal hand-off write was ambiguous (exception_class=%s)", type(error).__name__)
        try:
            current = get_access_request(request.request_id, consistent=True)
        except Exception:
            current = None
        handed_off = bool(
            current is not None
            and current.status == "granted"
            and current.retire_requested_at
            and current.processing_attempt_id == request.processing_attempt_id
        )
        if not handed_off:
            raise
    if not handed_off:
        return {"statusCode": 200, "result": "stale"}

    try:
        queued = work_hook.enqueue_retire_request(request.request_id, request.account_id, **retire)
        error = None if queued else RuntimeError("the work queue was switched off during the hand-off")
    except (Transient, RuntimeError) as raised:
        error = raised
    if error is None:
        logger.info("Queued the removal of an offboarded sandbox pool grant (request_id=%s)", request.request_id)
        return {"statusCode": 200, "result": "revoke_queued"}

    alert_queue_failure_once(
        client,
        request_id=request.request_id,
        account_id=request.account_id,
        error=error,
        what="offboarded removal",
        detail=(
            f"The removal of request {request.request_id} on sandbox pool account {request.account_id}, whose "
            f"requester was offboarded, could not be queued ({type(error).__name__}). The access may still be live; "
            "the row is marked and the marked-row retry (and convergence at lease end) will close it."
        ),
    )
    return {"statusCode": 200, "result": "revoke_queue_failed"}


def _end_offboarded_reconciliation(request, client, *, claimed_generation: int, presenter_factory) -> dict:
    """The requester was offboarded after approval: remove the access, or keep the row pending and try again."""
    # Function-local: core.grants imports this module's collaborators.
    from src.core.grants import ACCESS_REMOVED, end_offboarded_grant

    queued_result = _queue_offboarded_pool_removal(request, client)
    if queued_result is not None:
        return queued_result
    if end_offboarded_grant(request.request_id, client=client, alert_once=True) == ACCESS_REMOVED:
        request.status = "revoked"
        _render_terminal(_terminal_presenter(request, presenter_factory), request)
        return {"statusCode": 200, "result": "revoked"}
    # Not yet removed, or only queued. Still grant_pending, which is revocable: the next pass is refused again.
    # A failed enqueue raises, so the claim lapses and the redrive picks the row up.
    enqueue_grant_reconciliation(request.request_id, expected_generation=claimed_generation)
    _release_claim_after_handoff(request)
    return {"statusCode": 202, "result": "pending"}


def _lane_refusal_code(result) -> str | None:
    code = result.get("error_code") if isinstance(result, dict) else None
    return code if isinstance(code, str) else None


def _reconcile_lane_result(request, result, client, *, claimed_generation: int, presenter_factory) -> dict:
    """The lane branch of reconciliation: guarded re-ensure, fenced ``granted``; only a listed refusal fails the row."""
    stamp = result.get("lane_stamp") if isinstance(result, dict) else None
    if _provider_status(result) == "success":
        if request.grant_expiry_due_at:
            return _expire_reconciled_grant(
                request, _lane_provider(request), client, presenter=_terminal_presenter(request, presenter_factory)
            )
        try:
            member = result.get("lane_member")
            transitioned = _transition_reconciled(
                request,
                "granted",
                email_unverified=result.get("work_email_verified") is False,
                client=client,
                **({"lane_member": member} if isinstance(member, str) and member else {}),
            )
        except LaneOutcomeUnknown:
            # A conflict or other non-condition error: unknown outcome, so re-ensure again, never success.
            return _requeue_lane(request, client, claimed_generation)
        if not transitioned:
            raced = _requeue_late_expiry_tombstone(request.request_id, client)
            if raced is not None:
                return raced
            return {"statusCode": 200, "result": "stale"}
        request.status = "granted"
        if isinstance(member, str) and member:
            lane_notices.notify_member_differs(request, member, client=client)
        # Function-local: core.approvals imports this module.
        from src.core.approvals import finalize_approval

        finalize_approval(
            request,
            request.approver_id or "SYSTEM",
            client,
            presenter=_terminal_presenter(request, presenter_factory),
            verified=None,
            email_unverified=result.get("work_email_verified") is False,
        )
        return {"statusCode": 200, "result": "granted"}
    if stamp == lane_request_store.STALE:
        return {"statusCode": 200, "result": "stale"}
    if stamp == lane_request_store.EXPIRY_DUE:
        return _expire_reconciled_grant(
            request, _lane_provider(request), client, presenter=_terminal_presenter(request, presenter_factory)
        )
    if stamp == lane_request_store.NO_EXPIRY:
        claimed_at = _utc_now()
        try:
            first = claim_row_alert(request.request_id, kind="lane_no_expiry", now=claimed_at, window=None)
        except Exception as error:
            logger.error("Could not record the OCI no-expiry alert (exception_class=%s)", type(error).__name__)
            first = True
        if first:
            _alert_lane(
                client,
                request.request_id,
                reason="lane_no_expiry",
                detail=(
                    f"{lane_display_name(request.cloud_provider)} request {request.request_id} reached "
                    "reconciliation with no expiry, so no add was sent. It needs an operator."
                ),
                provider_id=request.cloud_provider,
                release_claim=lambda: release_row_alert(
                    request.request_id, kind="lane_no_expiry", claimed_at=claimed_at
                ),
            )
        return {"statusCode": 200, "result": "stale"}
    if _provider_status(result) == "failure" and _lane_refusal_code(result) in LANE_DEFINITE_FAILURES:
        # The lane DEFINITELY refused the re-ensure add (spec 5.3): the same definitive-failure path every other
        # cloud takes, instead of requeueing forever. An unlisted code still requeues.
        return _fail_definitively(request, result, client, presenter_factory=presenter_factory)
    return _requeue_lane(request, client, claimed_generation)


def _lane_expires_epoch(expires_at) -> int | None:
    if not isinstance(expires_at, str) or not expires_at:
        return None
    try:
        parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(parsed.timestamp()) if parsed.tzinfo is not None else None


#: Pages of 100 ``processing`` rows one redrive pass walks. The redrive has no Lambda deadline in hand, so the
#: page cap is the bound (5 x 100 reads, each row at most one conditional write and one enqueue).
ADOPTION_MAX_PAGES = 5
ADOPTION_PAGE_SIZE = 100


def adopt_lapsed_lane_processing(*, client) -> dict:
    """Move lapsed lane ``processing`` rows (a failed worker hop) to ``grant_pending`` and start reconciliation.

    Walks ``processing`` once per lane provider in the catalog, each with its own cursor kept in the config table
    (``<provider id>_adoption_cursor``), up to ``ADOPTION_MAX_PAGES`` pages a pass per lane; at the end of the status the cursor is cleared so the next pass starts over.
    A cursor read or write failure is logged (class only) and never stops the walk: a failed read starts from the
    beginning. A row needs the snapshot and the safety metadata (schedule, expiry, grant start) a cleanup depends
    on; a row without them is refused with one alert. With no Slack client the rows are still adopted and alerts
    are skipped with an ERROR log.
    """
    from src.core.processing_lease import PROCESSING_LEASE_SECONDS

    now = _utc_now()
    stale_before = (now - timedelta(seconds=PROCESSING_LEASE_SECONDS)).isoformat()
    adopted = refused = 0
    for provider_id in lane_provider_ids():
        try:
            cursor = get_lane_adoption_cursor(provider_id)
        except Exception as error:
            logger.error(
                "Could not read the %s adoption cursor (exception_class=%s)", provider_id, type(error).__name__
            )
            cursor = None
        for _ in range(ADOPTION_MAX_PAGES):
            rows, cursor = list_requests_by_status("processing", limit=ADOPTION_PAGE_SIZE, start_key=cursor)
            page_adopted, page_refused = _adopt_page(rows, client, now, stale_before, provider_id)
            adopted += page_adopted
            refused += page_refused
            if cursor is None:
                break
        try:
            save_lane_adoption_cursor(provider_id, cursor)
        except Exception as error:
            logger.error(
                "Could not store the %s adoption cursor (exception_class=%s)", provider_id, type(error).__name__
            )
    return {"adopted": adopted, "refused": refused}


def _adopt_page(rows, client, now: datetime, stale_before: str, provider_id: str) -> tuple[int, int]:
    adopted = refused = 0
    for row in rows:
        if row.cloud_provider != provider_id:
            continue
        started = row.processing_started_at
        try:
            started_at = datetime.fromisoformat(started)
            if started_at.tzinfo is None:
                started_at = started_at.replace(tzinfo=timezone.utc)
            lapsed = started_at <= datetime.fromisoformat(stale_before)
        except (ValueError, TypeError):
            lapsed = False
        if not lapsed:
            continue
        epoch = _lane_expires_epoch(row.expires_at)
        if not (
            row.provider_principal_id
            and row.provider_permission_id
            and row.processing_attempt_id
            and row.scheduler_arn
            and row.grant_started_at
            and epoch is not None
        ):
            refused += 1
            _alert_adoption_refused(client, row, now)
            continue
        op = lane_operation_id(
            provider_id,
            account_id=row.account_id,
            permission_id=row.provider_permission_id,
            principal_id=row.provider_principal_id,
            expires_epoch=epoch,
            request_id=row.request_id,
        )
        try:
            moved = lane_request_store.adopt_lapsed_lane_row(row, operation_id=op, stale_before=stale_before)
        except Exception as error:
            logger.error("Lane processing adoption write failed (exception_class=%s)", type(error).__name__)
            continue
        if not moved:
            # The row settled or was adopted elsewhere since the listing; nothing to alert.
            continue
        adopted += 1
        try:
            enqueue_grant_reconciliation(row.request_id, expected_generation=0)
        except Exception as error:
            logger.error("Could not queue reconciliation for an adopted row (exception_class=%s)", type(error).__name__)
    return adopted, refused


def _alert_adoption_refused(client, row, now: datetime) -> None:
    if client is None:
        # Before the claim: a once-only claim spent with nobody told would lose the alert for good.
        logger.error("Lane adoption refused for a lapsed processing row; no Slack client, alert skipped")
        return
    try:
        first = claim_row_alert(row.request_id, kind="lane_adoption_refused", now=now, window=None)
    except Exception as error:
        logger.error("Could not record the adoption-refused alert (exception_class=%s)", type(error).__name__)
        return
    if not first:
        return
    _alert_lane(
        client,
        row.request_id,
        reason="lane_adoption_refused",
        detail=(
            f"{lane_display_name(row.cloud_provider)} request {row.request_id} is stuck in processing and lacks the "
            "safety metadata (schedule, expiry, grant start) reconciliation needs, so it was not adopted. It needs "
            "an operator."
        ),
        provider_id=row.cloud_provider,
        release_claim=lambda: release_row_alert(row.request_id, kind="lane_adoption_refused", claimed_at=now),
    )


def handle_grant_reconciliation_event(
    event: dict,
    client,
    *,
    owner_id: str,
    presenter_factory=None,
) -> dict:
    if not isinstance(event, dict) or event.get("action") != RECONCILE_ACTION:
        raise ValueError("invalid reconciliation event")
    request_id = event.get("request_id")
    expected_generation = event.get("generation")
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("invalid reconciliation request")
    if not isinstance(expected_generation, int) or isinstance(expected_generation, bool) or expected_generation < 0:
        raise ValueError("invalid reconciliation generation")
    if not isinstance(owner_id, str) or not owner_id:
        raise ValueError("invalid reconciliation owner")

    request = get_access_request(request_id, consistent=True)
    if request is None or request.status != "grant_pending":
        return {"statusCode": 200, "result": "ignored"}
    if not request.processing_attempt_id or not request.provider_operation_id:
        return _manual_review(client, request)
    claimed_generation = expected_generation + 1
    if request.reconciliation_generation not in (
        expected_generation,
        claimed_generation,
    ):
        return {"statusCode": 200, "result": "stale"}

    claimed_at = _utc_now().astimezone(timezone.utc).isoformat()
    try:
        claimed = claim_grant_reconciliation(
            request_id,
            attempt_id=request.processing_attempt_id,
            operation_id=request.provider_operation_id,
            expected_generation=expected_generation,
            owner_id=owner_id,
            lease_seconds=RECONCILIATION_CLAIM_LEASE_SECONDS,
            claimed_at=claimed_at,
        )
    except Exception as error:
        logger.error(
            "Reconciliation claim was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        claimed = bool(
            current is not None
            and current.status == "grant_pending"
            and current.processing_attempt_id == request.processing_attempt_id
            and current.provider_operation_id == request.provider_operation_id
            and current.reconciliation_generation == claimed_generation
            and current.reconciliation_owner == owner_id
            and current.reconciliation_claimed_at == claimed_at
        )
        if claimed:
            request = current
    if not claimed:
        return {"statusCode": 200, "result": "stale"}
    request.reconciliation_generation = claimed_generation
    request.reconciliation_owner = owner_id
    request.reconciliation_claimed_at = claimed_at

    lane = is_lane_provider(request.cloud_provider)
    try:
        provider = get_provider(request.cloud_provider)
    except Exception:
        if not lane:
            raise
        provider = None  # a lane check goes through the worker; the lookup is not needed for it
    # ONE deadline for this whole invocation's fast-poll window, shared by
    # both the status check below and the listing check further down --
    # never a fresh budget per stage (see _new_fast_poll_deadline's
    # docstring for why that would double the worst-case wait).
    fast_poll_deadline = _new_fast_poll_deadline() if _fast_poll_eligible(request, claimed_generation) else None
    try:
        result = execute_check_role_assignment(provider, request)
    except GrantWorkerRefused as refusal:
        if lane and refusal.code in ("stale", "not_found"):
            # The worker's _load_pending says the row moved on; it is not an unconfirmed grant.
            return {"statusCode": 200, "result": "stale"}
        logger.error("Provider reconciliation check was ambiguous (exception_class=%s)", type(refusal).__name__)
        result = {"status": "pending", "success": False}
    except Exception as error:
        logger.error(
            "Provider reconciliation check was ambiguous (exception_class=%s)",
            type(error).__name__,
        )
        result = {"status": "pending", "success": False}
    if lane:
        return _reconcile_lane_result(
            request,
            result,
            client,
            claimed_generation=claimed_generation,
            presenter_factory=presenter_factory,
        )
    status = _provider_status(result)

    if status == "pending" and fast_poll_deadline is not None:

        def _poll_check_once():
            poll_result = execute_check_role_assignment(provider, request)
            poll_status = _provider_status(poll_result)
            return poll_status != "pending", poll_result

        result = _poll_while_pending(result, _poll_check_once, deadline=fast_poll_deadline)
        status = _provider_status(result)

    if status == "pending":
        if claimed_generation % MAX_RECONCILE_ATTEMPTS == 0:
            return _handle_alert_threshold(request, client)
        try:
            enqueue_grant_reconciliation(
                request_id,
                expected_generation=claimed_generation,
            )
        except Exception as error:
            logger.error(
                "Could not requeue grant reconciliation (exception_class=%s)",
                type(error).__name__,
            )
            return _manual_review(client, request)
        _release_claim_after_handoff(request)
        return {"statusCode": 202, "result": "pending"}

    verification = None
    # `and not request.grant_expiry_due_at`: an already-expired grant is on its
    # way to being revoked, and nobody will be told they have access. Verifying
    # it would spend an API call to maybe requeue -- delaying the safety revoke
    # -- for a notification that is never sent. Expiry wins.
    if status == "success" and not request.grant_expiry_due_at:
        verification = verify_provider_assignment(request, provider)
        if verification is False and fast_poll_deadline is not None:

            def _poll_verify_once():
                poll_verification = verify_provider_assignment(request, provider)
                # Only True ends the poll. verify_provider_assignment returns
                # None for ANY ambiguous outcome -- missing config, an
                # unsupported provider, a page-budget exhaustion, or a plain
                # exception (including a throttle) -- and None must never be
                # treated as "resolved" here: at baseline (fast poll disabled)
                # a False always requeues, and a re-check that comes back
                # None must keep that exact behavior, not silently upgrade
                # into an inline finalize with verified=None.
                return poll_verification is True, (True if poll_verification is True else False)

            verification = _poll_while_pending(verification, _poll_verify_once, deadline=fast_poll_deadline)
        if verification is False:
            # AWS confirmed it CREATED the assignment, but it is not listed on
            # the account yet. Treat as propagation lag, not a denial.
            #
            # This branch must ALWAYS requeue. Alerting is terminal: it writes
            # reconciliation_alerted_at, which fences claim_grant_reconciliation
            # AND makes the redrive sweep skip the row forever
            # (_grant_reconciliation_redrive_generation returns None for an
            # alerted row). Returning here would strand a grant that is LIVE in
            # AWS: DB stuck grant_pending, requester never DM'd, revoke still
            # firing later -- silent access with no user-visible record. So the
            # operator is told and the loop continues.
            unverified_seconds = _seconds_since_grant_started(request)
            logger.error(
                "Grant created but not yet listed on the account (request_id=%s, unverified_seconds=%s)",
                request_id,
                unverified_seconds if unverified_seconds is not None else "unknown",
            )
            # Driven by REAL elapsed time since the grant was created, not by
            # claimed_generation: the creation counter answers a different
            # question and may already sit on an alert multiple when the first
            # verification runs, which would claim minutes that never elapsed.
            # Elapsed time is also immune to the sub-second generation burst
            # that the scheduler-fallback path can produce.
            if unverified_seconds is not None and unverified_seconds >= _ALERT_AFTER_SECONDS:
                _alert_unverified_grant(request, client, seconds=unverified_seconds)
            try:
                enqueue_grant_reconciliation(
                    request_id,
                    expected_generation=claimed_generation,
                )
            except Exception as error:
                logger.error(
                    "Could not requeue unverified grant reconciliation (exception_class=%s)",
                    type(error).__name__,
                )
                return _manual_review(client, request)
            _release_claim_after_handoff(request)
            return {"statusCode": 202, "result": "pending"}

    target_status = "granted" if status == "success" else "failed"
    if target_status == "failed":
        return _fail_definitively(request, result, client, presenter_factory=presenter_factory)
    if target_status == "granted" and request.grant_expiry_due_at:
        return _expire_reconciled_grant(
            request,
            provider,
            client,
            presenter=_terminal_presenter(request, presenter_factory),
        )
    try:
        transitioned = _transition_reconciled(request, target_status, clear_schedule=False, client=client)
    except OffboardedSinceApproval:
        return _end_offboarded_reconciliation(
            request, client, claimed_generation=claimed_generation, presenter_factory=presenter_factory
        )
    if not transitioned:
        raced_expiry_result = _requeue_late_expiry_tombstone(request_id, client)
        if raced_expiry_result is not None:
            return raced_expiry_result
        return {"statusCode": 200, "result": "stale"}

    request.status = "granted"
    # Function-local: core.approvals imports this module, so a module-level
    # import here would be circular.
    from src.core.approvals import finalize_approval

    finalize_approval(
        request,
        request.approver_id or "SYSTEM",
        client,
        presenter=_terminal_presenter(request, presenter_factory),
        verified=verification,
    )
    return {"statusCode": 200, "result": "granted"}
