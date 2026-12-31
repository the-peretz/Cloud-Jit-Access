"""The access-request approval engine.

Moved verbatim from ``src.handlers.actions`` — this module owns the whole
approve/deny lifecycle: the pure helpers, and the stateful engine that reads
and writes DynamoDB, calls cloud providers, and drives notifications.

The engine is *bodyless*: it never sees a Slack payload. Everything it needs
to say to a human goes through a ``Presenter`` (``src.core.presenter``), so
the same code path serves a Slack button click, an automated approval, and a
scheduled reconciliation. ``src.handlers.actions`` is now a thin adapter that
parses Slack payloads, authorizes the actor, and calls in here.

``src.core`` must never import ``src.handlers`` (enforced by
``tests/core/test_layering.py``).
"""

import logging
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid4, uuid5

from src.core import audit
from src.core import config as core_config
from src.core import grants as core_grants
from src.core import processing_lease
from src.core.flags import is_enabled
from src.core.errors import (
    FinalWriteUnavailable,
    InvalidState,
    NotFound,
    OffboardedSinceApproval,
    PolicyViolation,
    ProviderDisabled,
    SelfApproval,
    Transient,
)
from src.core.github_requests import is_github_provider, refuse_github_request
from src.core.lane_contract import LANE_DEFINITE_FAILURES
from src.core.lanes import is_lane_provider, lane_alert_names, lane_display_name, lane_short_name
from src.core.policies import evaluate_request
from src.core.presenter import NULL_PRESENTER
from src.core.processing_lease import PROCESSING_LEASE_SECONDS
from src.core.processing_lease import normalized_utc_timestamp as _normalized_utc_timestamp
from src.core.provider_catalog import get as get_provider_entry
from src.core.provider_gate import OP_APPROVE, is_provider_enabled, require_provider_enabled
from src.core.risk import requires_manual_review
from src.core.sandbox import work_hook
from src.core.sandbox_gate import (
    NOT_LEASED_MESSAGE,
    SANDBOX_NOT_LEASED,
    display_message,
    lease_end_for_grant,
    require_sandbox_access_allowed,
)
from src.services import direct_assignment
from src.services.dynamo import (
    claim_request_finalization,
    claim_request_processing,
    claim_row_alert,
    deny_access_request,
    get_access_request,
    get_account,
    mark_request_superseded,
    persist_processing_grant_safety,
    query_requests_by_status,
    restart_grant_reconciliation_after_manual_review,
    stamp_sandbox_lease_id,
    update_approval_message_coordinates,
    update_request_schedule_metadata,
)
from src.services import lane_notices, lane_request_store
from src.services.grant_writes import transition_processing_request, transition_request_status
from src.services.grant_execution import create_retry_fits_after, execute_assign_role
from src.services.grant_reconciliation import (
    enqueue_grant_reconciliation,
    failure_keeps_schedule,
    notify_reconciliation_operators,
    verification_enabled,
    verify_provider_assignment,
)
from src.services.ops_notify import alert_unrecorded_grant
from src.services.notifications import render_superseded_notice, send_request_result, send_request_superseded
from src.services.providers import get_provider
from src.services.revocation import maybe_schedule_revocation, reschedule_revocation, validate_role_policy
from src.services.scheduler import cancel_revocation_schedule

logger = logging.getLogger(__name__)

SYSTEM_APPROVER_ID = "auto-approve"
FINALIZATION_LEASE_SECONDS = 600
CONSERVATIVE_GRANT_TIMESTAMP_FALLBACK = "1970-01-01T00:00:00+00:00"
DENIAL_REASON_MAX_LENGTH = 2000
DECLINED_AFTER_CREATE_MESSAGE = (
    "Access could not be granted. This request cannot be retried; deny it and ask the requester to submit a new one."
)

#: Persisted ``approval_mode`` values that authorize the grant engine to run
#: without a human clicking Approve. "manual" is deliberately absent, and any
#: value not recognized here is treated as manual: an unknown mode is a row
#: written by a NEWER image than this one (a rolling deploy, or a rollback),
#: and defaulting an unrecognized authorization to "yes" is the wrong direction
#: to fail.
#:
#: "workflow:<id>" is matched by PREFIX (see _mode_authorizes_grant), because
#: the id is per-rule and unbounded.
_AUTO_APPROVING_MODES = frozenset({"policy", "global"})
_WORKFLOW_MODE_PREFIX = "workflow:"


def _mode_authorizes_grant(approval_mode) -> bool:
    """Does this persisted decision authorize the grant engine?

    Unknown values are refused, not accepted -- see _AUTO_APPROVING_MODES.
    """
    if not isinstance(approval_mode, str):
        return False
    if approval_mode in _AUTO_APPROVING_MODES:
        return True
    return approval_mode.startswith(_WORKFLOW_MODE_PREFIX) and len(approval_mode) > len(_WORKFLOW_MODE_PREFIX)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def processing_lease_is_live(request, *, now: datetime | None = None) -> bool:
    """Thin wrapper so patches on this module's ``_utc_now`` keep driving the lease check."""
    return processing_lease.processing_lease_is_live(request, now=now or _utc_now())


def _reclaimed_processing_safety_state(request, *, time_limited: bool) -> bool | None:
    """Return True for reusable safety, False for an untouched legacy row, else None."""
    grant_started_at = _normalized_utc_timestamp(request.grant_started_at)
    raw_schedule = (
        request.scheduler_arn,
        request.scheduler_name,
        request.expires_at,
    )
    has_any_schedule = any(value is not None for value in raw_schedule)

    if grant_started_at is None:
        if request.grant_started_at is not None or request.granted_at is not None:
            return None
        return None if has_any_schedule else False

    if request.granted_at is not None:
        granted_at = _normalized_utc_timestamp(request.granted_at)
        if granted_at != grant_started_at:
            return None

    if has_any_schedule:
        if not all(isinstance(value, str) and value for value in raw_schedule):
            return None
        expected_name = f"revoke-{request.request_id}"
        if request.scheduler_name != expected_name or request.scheduler_arn.rsplit("/", 1)[-1] != expected_name:
            return None
        expires_at = _normalized_utc_timestamp(request.expires_at)
        if expires_at is None or expires_at < grant_started_at:
            return None
        if expires_at <= _utc_now().astimezone(timezone.utc).isoformat():
            return None
    elif time_limited:
        return None

    return True


def _grant_timestamp_fallback(request) -> str:
    if request.status == "granted":
        status_updated_at = _normalized_utc_timestamp(request.status_updated_at)
        if status_updated_at is not None:
            return status_updated_at
    created_at = _normalized_utc_timestamp(request.created_at)
    if created_at is not None:
        return created_at
    return CONSERVATIVE_GRANT_TIMESTAMP_FALLBACK


def _provider_result_status(result) -> tuple[str, str | None]:
    if not isinstance(result, dict):
        return "pending", None
    status = result.get("status")
    operation_id = result.get("operation_id")
    if not isinstance(operation_id, str) or not operation_id:
        operation_id = None
    if status == "success":
        if result.get("success") is True:
            return "success", operation_id
        return "pending", operation_id
    if status == "failure":
        if result.get("success") is False:
            return "failure", operation_id
        return "pending", operation_id
    if status == "pending":
        return "pending", operation_id
    if result.get("success") is True:
        return "success", operation_id
    if result.get("success") is False:
        return "failure", operation_id
    return "pending", operation_id


def _provider_snapshot_kwargs(request) -> dict:
    principal_id = getattr(request, "provider_principal_id", None)
    permission_id = getattr(request, "provider_permission_id", None)
    if isinstance(principal_id, str) and principal_id and isinstance(permission_id, str) and permission_id:
        return {
            "provider_principal_id": principal_id,
            "provider_permission_id": permission_id,
        }
    return {}


def _prepare_provider_snapshot(provider, request) -> tuple[bool, dict]:
    prepare = getattr(type(provider), "prepare_role_assignment", None)
    if not callable(prepare):
        return True, {}
    result = prepare(
        provider,
        request.user_email,
        request.account_id,
        request.permission,
    )
    if not isinstance(result, dict) or result.get("success") is not True:
        return False, {}
    principal_id = result.get("provider_principal_id")
    permission_id = result.get("provider_permission_id")
    if not isinstance(principal_id, str) or not principal_id or not isinstance(permission_id, str) or not permission_id:
        return False, {}
    request.provider_principal_id = principal_id
    request.provider_permission_id = permission_id
    return True, {
        "provider_principal_id": principal_id,
        "provider_permission_id": permission_id,
    }


def _sandbox_lease_cap(request, account) -> datetime | None:
    """The lease end a grant on this request's account must not outlive; None for an ordinary account.

    Reads the lease through the gate's own rules and refuses (never returns an
    uncapped answer) when: no lease is open, the lease is not the one the request
    is stamped with (including a pool account the request was never stamped for),
    the request is stamped but the account is no longer leased, or the role is
    permanent so there is no schedule to cap. A read error raises ``Transient``.
    """
    stamped = getattr(request, "sandbox_lease_id", None)
    cap = lease_end_for_grant(request.cloud_provider, request.account_id, expected_lease_id=stamped)
    if (cap is None) != (stamped is None):
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
    if (
        cap is not None
        and not validate_role_policy(account, request.cloud_provider, request.permission)["time_limited"]
    ):
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
    return cap


def _cap_kwargs(lease_end_cap: datetime | None) -> dict:
    return {} if lease_end_cap is None else {"lease_end_cap": lease_end_cap}


def _schedule_outlives(request, lease_end_cap: datetime) -> bool:
    """Whether the request's recorded expiry is later than the lease end (an unreadable one counts as later)."""
    expires_at = _normalized_utc_timestamp(request.expires_at)
    if expires_at is None:
        return True
    return datetime.fromisoformat(expires_at) > lease_end_cap


def _recap_reused_schedule(
    request, account, lease_end_cap: datetime, *, attempt_id: str, client, presenter, provider_kwargs: dict
) -> bool:
    """A reclaim found an earlier attempt's schedule that outlives the lease: re-time it IN PLACE, capped.

    One ``UpdateSchedule`` of ``revoke-<request_id>`` (never cancel-then-create), then the new
    expiry is recorded on the row before the assign. The scheduler therefore always holds a schedule:
    a failed or interrupted update leaves the old one, and a crash after the update leaves the capped
    one beside a stale, still-later ``expires_at`` on the row, which the next reclaim finds outliving
    the cap and re-updates (idempotent). Returns True only when the capped schedule exists and the row
    records it. Any other outcome grants nothing, leaves the row ``processing`` with its old metadata
    (no dangling ARN), and sends ONE ops alert: a ``processing`` row is not swept by convergence, so a
    human must know.
    """
    request_id = request.request_id
    grant_started_at = _normalized_utc_timestamp(request.grant_started_at)
    # Work on a copy: the caller's row keeps its old metadata unless every step succeeds.
    candidate = replace(request)
    stage = "update"
    try:
        reschedule_revocation(candidate, account, request.permission, lease_end_cap=lease_end_cap)
        stage = "record"
        persisted = grant_started_at is not None and persist_processing_grant_safety(
            request_id,
            attempt_id=attempt_id,
            grant_started_at=grant_started_at,
            scheduler_arn=candidate.scheduler_arn,
            expires_at=candidate.expires_at,
            **provider_kwargs,
        )
        error_class = "ConditionFailed"
    except Exception as error:
        logger.error(
            "Could not cap the reused schedule (category=recap_exception, stage=%s, exception_class=%s)",
            stage,
            type(error).__name__,
        )
        persisted = False
        error_class = type(error).__name__
    if not persisted:
        if stage == "update":
            outcome = f"updating its revoke schedule failed ({error_class}); the earlier schedule is still in place"
        else:
            outcome = (
                f"recording the capped schedule failed ({error_class}); the schedule was updated but the row "
                "still carries the old expiry"
            )
        _alert_sandbox_check_incomplete(
            client,
            f"Request {request_id} on sandbox pool account {request.account_id} was retried and its reused "
            f"revoke schedule outlives the lease, but {outcome}. Nothing was assigned and the access is NOT "
            f"scheduled to end at the lease end. Approve again to retry; the row stays processing.",
        )
        presenter.render_status(request)
        return False
    request.scheduler_arn = candidate.scheduler_arn
    request.scheduler_name = candidate.scheduler_name
    request.expires_at = candidate.expires_at
    return True


def refresh_and_render(request_id: str, presenter):
    try:
        current = get_access_request(request_id, consistent=True)
    except Exception:
        logger.exception("Failed to refresh approval request %s", request_id)
        return None
    if current is None:
        logger.error("Approval request %s disappeared during processing", request_id)
        return None
    presenter.render_status(current)
    return current


def record_approval_message_coordinates(
    request_id: str,
    *,
    channel_id: str,
    message_ts: str,
) -> None:
    """Backfill where the approval message lives, from an actor's click.

    The post-time capture in ``services.submission_delivery`` covers requests
    created from this branch onward. This covers the other two cases: rows
    written BEFORE it existed, and a message Slack relocated (a different ts, or
    a DM the admin actually pressed rather than the channel copy).

    Entirely best-effort, and deliberately WRITE-ONLY -- no read-back compare.
    The write is an idempotent two-field SET, so re-writing identical
    coordinates costs one WCU on a human-clicked path, while a compare-first
    read would add a strongly-consistent round-trip to EVERY approve click. The
    "does this request still exist" question the compare would also have
    answered is answered server-side instead, by the update's
    ``attribute_exists`` condition.
    """
    try:
        update_approval_message_coordinates(
            request_id,
            channel_id=channel_id,
            message_ts=message_ts,
        )
    except Exception as error:
        logger.warning(
            "Could not backfill the approval message coordinates (exception_class=%s)",
            type(error).__name__,
        )


def _get_validated_account(request):
    account = get_account(request.account_id, consistent=True)
    if not isinstance(account, dict):
        raise ValueError("account not found")
    account_name = account.get("account_name")
    account_id = account.get("account_id")
    if not isinstance(account_name, str) or not account_name.strip():
        raise ValueError("account name is missing")
    if account_id != request.account_id:
        raise ValueError("account identifier does not match request")
    validate_role_policy(account, request.cloud_provider, request.permission)
    return account


def _notify_existing_assignment(request, client) -> None:
    """Tell the requester why nothing was granted. Never raises."""
    if not request.slack_user_id:
        return
    try:
        from src.services.notifications import send_lane_refusal_notice

        message_id = uuid5(NAMESPACE_URL, f"cloud-access-existing-assignment:{request.request_id}")
        send_lane_refusal_notice(
            client,
            slack_user_id=request.slack_user_id,
            client_msg_id=str(message_id),
            text=direct_assignment.ALREADY_ASSIGNED,
        )
    except Exception as error:
        logger.error("Could not send the requester refusal notice (exception_class=%s)", type(error).__name__)


def _record_provider_failure(
    request_id: str,
    approver_id: str,
    attempt_id: str,
    client,
    presenter,
    scheduler_arn: str | None = None,
    *,
    request=None,
    actor_message: str = "Access could not be granted. Retry approval or deny the request.",
    schedule_kept: bool = False,
    denial_reason: str | None = None,
) -> bool:
    """Fail the attempt; True only when this call moved the row to ``failed``.

    ``request`` is the caller's in-hand row. When given, the other stored
    approval copies are redrawn to the failed view once the failure is durable
    (issue #49). A kept schedule draws the source from that same row."""
    if scheduler_arn and not schedule_kept:
        try:
            cancelled = cancel_revocation_schedule(scheduler_arn)
        except Exception as error:
            logger.error(
                "Pre-grant schedule cancellation was ambiguous (category=cancel_exception, exception_class=%s)",
                type(error).__name__,
            )
            notify_reconciliation_operators(client, reason="cancel_failed")
            refresh_and_render(request_id, presenter)
            return False
        if cancelled is not True:
            notify_reconciliation_operators(client, reason="cancel_failed")
            refresh_and_render(request_id, presenter)
            return False
    transition_kwargs = {}
    if denial_reason is not None:
        transition_kwargs["denial_reason"] = denial_reason
    if scheduler_arn and not schedule_kept:
        transition_kwargs["clear_schedule"] = True
    try:
        failed = transition_processing_request(
            request_id,
            attempt_id=attempt_id,
            status="failed",
            **transition_kwargs,
        )
    except Exception as error:
        logger.error(
            "Failed to record provider failure for request %s (category=failure_write_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        failed = bool(
            current is not None
            and current.status == "failed"
            and current.processing_attempt_id == attempt_id
            and (
                not scheduler_arn
                or (
                    (current.scheduler_arn, current.scheduler_name, current.expires_at, current.grant_expiry_due_at)
                    == (
                        (request.scheduler_arn, request.scheduler_name, request.expires_at, request.grant_expiry_due_at)
                        if schedule_kept and request is not None
                        else (None, None, None, None)
                    )
                )
            )
        )

    if not failed:
        logger.info("Provider failure state changed concurrently for request %s", request_id)
        refresh_and_render(request_id, presenter)
        return False

    presenter.notify_actor(
        approver_id,
        actor_message,
    )
    if request is not None:
        # The fenced write landed but did not touch the in-memory row.
        request.status = "failed"
        if scheduler_arn and not schedule_kept:
            request.scheduler_arn = None
            request.scheduler_name = None
            request.expires_at = None
            request.grant_expiry_due_at = None
    if schedule_kept and request is not None:
        presenter.render_status(request)
    else:
        presenter.show_provider_failure(request_id)
    if request is not None:
        _sync_copies(presenter, request)
    return True


def _handle_provider_disabled_create(
    request,
    *,
    approver_id: str,
    attempt_id: str,
    client,
    presenter,
    reclaiming_processing: bool,
    reuse_safety: bool,
) -> None:
    entry = get_provider_entry(request.cloud_provider)
    if not reclaiming_processing or reuse_safety is False:
        _record_provider_failure(
            request.request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
            scheduler_arn=request.scheduler_arn,
            request=request,
            actor_message=f"{entry.display_name} is currently disabled. Nothing was granted; approve again after it is re-enabled.",
        )
        notify_reconciliation_operators(client, reason="provider_disabled_grant_refused")
        return

    expiry_clause = f"; it stays scheduled to expire at {request.expires_at}" if request.expires_at else ""
    presenter.notify_actor(
        approver_id,
        f"{entry.display_name} is currently disabled. An earlier attempt for this request may already have granted access{expiry_clause}. Approve again after re-enable to finish.",
    )
    notify_reconciliation_operators(client, reason="provider_disabled_uncertain_grant")
    presenter.render_status(request)


def _handle_sandbox_refused_create(
    request,
    *,
    approver_id: str,
    attempt_id: str,
    client,
    presenter,
    reclaiming_processing: bool,
    reuse_safety: bool,
) -> None:
    """The create step was refused because the account is in the sandbox pool.

    A DEFINITE no-grant for THIS attempt (the gate refuses before any provider
    call), so it is neither ambiguous nor retryable: leaving the row
    ``processing`` would make it undeniable and unapprovable (the top gate
    refuses every later click). Modelled on ``_handle_provider_disabled_create``.

    A first attempt (or a reclaim that never reached the provider) is recorded
    ``failed`` with the refusal sentence and its pre-grant schedule cancelled.
    A reclaim with reusable safety state may follow an earlier attempt that DID
    grant: keep the schedule (it is the backstop), alert ops, tell the actor,
    and leave the row for a manual check (the convergence pass skips `processing` rows).
    """
    if not reclaiming_processing or reuse_safety is False:
        _record_provider_failure(
            request.request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
            scheduler_arn=request.scheduler_arn,
            request=request,
            actor_message=NOT_LEASED_MESSAGE,
        )
        return

    expiry_clause = f"; it stays scheduled to expire at {request.expires_at}" if request.expires_at else ""
    presenter.notify_actor(
        approver_id,
        f"This account is in the AWS sandbox pool. An earlier attempt for this request may already have "
        f"granted access{expiry_clause}. Operators were alerted.",
    )
    _alert_sandbox_check_incomplete(
        client,
        f"Request {request.request_id} was refused on sandbox pool account {request.account_id} after an "
        "earlier attempt that may have granted access. No revoke was attempted. Its safety schedule is kept; "
        f"the access on account {request.account_id} should be checked manually.",
    )
    presenter.render_status(request)


#: The one provider signal the conflict classifier reads (Task 2 tags it).
CREATE_CONFLICT_ERROR_CODE = "ConflictException"

#: A sibling in one of these states has its OWN create for the identical
#: assignment in flight or just confirmed. approved is excluded: a conflict
#: against a live grant is most likely its expiry revoke deleting the
#: assignment. processing counts only while its lease is live.
_IDENTICAL_SIBLING_STATUSES = ("processing", "grant_pending", "granted", "finalizing")
_SIBLING_SCAN_MAX_PAGES = 10
_SIBLING_SCAN_PAGE_SIZE = 100


#: Seconds to wait before each re-attempt of a create that hit ConflictException.
#: The incident's conflicting delete was 6 s old when the create ran; AWS
#: Identity Center deletes normally finish within seconds. 3 s then 5 s covers
#: that window (re-attempts land 3 s and 8 s after the first conflict) while
#: the whole wait stays at 8 s of the 29-30 s Lambda budget.
CREATE_CONFLICT_RETRY_BACKOFFS = (3.0, 5.0)
CREATE_CONFLICT_RETRY_FLAG = "grants.create_conflict_retry"

#: Patchable so tests never sleep.
_sleep = time.sleep


def _create_conflict_retry_enabled() -> bool:
    return is_enabled(CREATE_CONFLICT_RETRY_FLAG)


def _is_create_conflict(result) -> bool:
    return isinstance(result, dict) and result.get("error_code") == CREATE_CONFLICT_ERROR_CODE


def _identical_assignment_sibling(request):
    """ONE bounded by_status walk per sibling status; no scan, no retry."""
    email = (request.user_email or "").strip().casefold()
    account = (request.account_id or "").strip()
    if not email or not account:
        return None
    for status in _IDENTICAL_SIBLING_STATUSES:
        start_key = None
        for _ in range(_SIBLING_SCAN_MAX_PAGES):
            page, start_key = query_requests_by_status(status, limit=_SIBLING_SCAN_PAGE_SIZE, start_key=start_key)
            for candidate in page:
                if candidate.request_id == request.request_id or candidate.status != status:
                    continue
                if status == "processing" and not (
                    processing_lease_is_live(candidate)
                    # STRICTLY OLDER only. A processing row proves no accepted
                    # create, so two racing requests whose creates BOTH hit an
                    # outside conflict (a revoke, a permission-set provision)
                    # would otherwise supersede EACH OTHER: nothing granted, no
                    # human asked. The older one falls through to today's path.
                    and candidate.created_at < request.created_at
                ):
                    continue
                if (
                    (candidate.user_email or "").strip().casefold() == email
                    and candidate.cloud_provider == request.cloud_provider
                    and (candidate.account_id or "").strip() == account
                    and candidate.permission == request.permission
                ):
                    return candidate
            if start_key is None:
                break
        else:
            logger.warning("Conflict sibling lookup stopped after %d pages of %s", _SIBLING_SCAN_MAX_PAGES, status)
    return None


def _supersede_identical_assignment(request, sibling, *, approver_id, attempt_id, client, presenter) -> None:
    logger.warning(
        "Create conflicted with an identical in-flight assignment; superseding "
        "(request_id=%s sibling_request_id=%s sibling_status=%s)",
        request.request_id,
        sibling.request_id,
        sibling.status,
    )
    # The marker is what makes auto_approve skip the manual fallback, so nothing
    # else happens unless it is durably written: a row failed WITHOUT it would be
    # told "closed" and then asked of a human on the same notice. Unmarked =>
    # today's path (row stays processing, a human is asked).
    try:
        marked = mark_request_superseded(
            request.request_id, attempt_id=attempt_id, superseded_by_request_id=sibling.request_id
        )
    except Exception as error:
        logger.error(
            "Could not mark the duplicate superseded (request_id=%s, exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
        marked = False
    if marked is not True:
        presenter.render_status(request)
        return
    # Cancels THIS request's pre-grant revoke schedule first, then marks it failed.
    failed = _record_provider_failure(
        request.request_id,
        approver_id,
        attempt_id,
        client,
        presenter,
        scheduler_arn=request.scheduler_arn,
        request=request,
        actor_message=(
            f"This request duplicates request {sibling.request_id}, which is already granting "
            "the same access. Nothing was granted by this one."
        ),
    )
    if not failed:
        # Cancel was ambiguous or the row moved concurrently: it is NOT closed,
        # so tell nobody it is. The ops alert / current state owns it.
        return
    try:
        send_request_superseded(
            client,
            slack_user_id=request.slack_user_id,
            blocking_request_id=sibling.request_id,
            client_msg_id=str(uuid5(NAMESPACE_URL, f"cloud-access-superseded:{request.request_id}")),
        )
    except Exception as error:
        logger.error("Superseded requester DM failed (exception_class=%s)", type(error).__name__)
    refs = request.approval_message_refs if isinstance(request.approval_message_refs, list) else []
    rendered = set()
    for ref in refs:
        if not (isinstance(ref, dict) and ref.get("kind") == "auto_approved"):
            continue
        channel, ts = ref.get("channel"), ref.get("ts")
        # One chat.update per message: a delivery redrive can append the same ref twice.
        if not (channel and ts) or (channel, ts) in rendered:
            continue
        rendered.add((channel, ts))
        try:
            render_superseded_notice(
                client,
                channel_id=channel,
                message_ts=ts,
                blocking_request_id=sibling.request_id,
            )
        except Exception as error:
            logger.warning("Could not re-render the superseded notice (exception_class=%s)", type(error).__name__)


def _abandon_offboarded_approval(request_id: str, approver_id: str, client, presenter) -> None:
    """Undo an approval whose requester was offboarded while it ran."""
    logger.warning("Approval overtaken by offboarding; removing access (request_id=%s)", request_id)
    outcome = core_grants.end_offboarded_grant(request_id, client=client)
    presenter.notify_actor(
        approver_id,
        "The requester was removed from the directory while this request was being approved, so it was not "
        + {
            core_grants.ACCESS_REMOVED: "completed and the access was removed.",
            core_grants.REMOVAL_QUEUED: "completed. Removal of the access is queued and not yet done.",
            core_grants.NOT_REMOVED: "completed. Removing the access failed: check it.",
        }[outcome],
    )
    refresh_and_render(request_id, presenter)


def _reconcile_provider_transition(
    request_id: str,
    attempt_id: str,
    target_status: str,
    *,
    operation_id: str | None = None,
    grant_started_at: str | None = None,
    scheduler_arn: str | None = None,
    expires_at: str | None = None,
    request=None,
    email_unverified: bool = False,
    lane_member: str | None = None,
    client=None,
):
    transition_kwargs = {
        "attempt_id": attempt_id,
        "status": target_status,
        "operation_id": operation_id,
    }
    if target_status == "grant_pending":
        transition_kwargs.update(
            {
                "grant_started_at": grant_started_at,
                "scheduler_arn": scheduler_arn,
                "expires_at": expires_at,
            }
        )
    # An OCI `-> granted` also checks the end-intent mark and the de-provision marker and records the confirmation
    # (spec 5.1a); a refusal reads as "not transitioned" and the caller re-renders without finalizing.
    lane_granted = target_status == "granted" and request is not None and is_lane_provider(request.cloud_provider)
    try:
        if lane_granted:
            transitioned = lane_request_store.transition_lane_processing_to_granted(
                request_id,
                attempt_id=attempt_id,
                user_email=request.user_email,
                request_created_at=request.created_at,
                confirmed_at=datetime.now(timezone.utc).isoformat(),
                email_unverified=email_unverified,
                **({"lane_member": lane_member} if lane_member else {}),
            )
        else:
            transitioned = transition_processing_request(
                request_id,
                **transition_kwargs,
            )
    except OffboardedSinceApproval:
        raise
    except Exception as error:
        logger.error(
            "Provider result write was ambiguous for request %s (target=%s, exception_class=%s)",
            request_id,
            target_status,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        transitioned = bool(
            current is not None
            and current.status == target_status
            and current.processing_attempt_id == attempt_id
            and (target_status != "grant_pending" or current.provider_operation_id == operation_id)
        )
        if not transitioned and isinstance(error, FinalWriteUnavailable):
            alert_unrecorded_grant(client, request_id)
        return transitioned, current

    if not transitioned:
        return False, None
    return True, None


def _recover_finalization_failure(
    request_id: str,
    approver_id: str,
    attempt_id: str,
    client,
    presenter,
) -> None:
    try:
        recovered = transition_request_status(
            request_id,
            expected_statuses=("finalizing",),
            status="granted",
            approver_id=approver_id,
            resolved=False,
            finalization_attempt_id=attempt_id,
        )
    except Exception as error:
        logger.error(
            "Finalization recovery failed for request %s (category=recovery_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        recovered = bool(
            current is not None and current.status == "granted" and current.finalization_attempt_id == attempt_id
        )

    if not recovered:
        logger.error("Finalization state changed while recovering request %s", request_id)
        presenter.notify_actor(
            approver_id,
            "Access was granted, but request finalization needs manual review.",
        )
        refresh_and_render(request_id, presenter)
        return

    presenter.notify_actor(
        approver_id,
        "Access was granted, but finalization needs retry.",
    )
    presenter.show_granted_pending_finalization(request_id)


def _audit_actor(approver_id: str, actor_type: str | None = None, actor: str | None = None) -> tuple[str, str]:
    """``(actor, actor_type)`` for an audit row; the system sentinel maps to system.

    This compares against the module's own ``SYSTEM_APPROVER_ID`` rather than
    calling ``core.identity.is_system_actor``: ``core.identity`` imports that
    constant *from here*, so importing identity at module scope would be
    circular. The predicate is that one equality, and it is checked FIRST,
    unconditionally -- before ``actor`` is even consulted -- so nothing may
    relabel an auto-approval as a human or machine action by supplying an
    explicit ``actor`` alongside the sentinel ``approver_id``.

    ``actor_type`` lets a non-Slack caller declare what kind of principal it
    is (``"api_key"`` for a machine token). It is threaded down from the
    entry point rather than emitted as a second audit row by the caller --
    core owns emission (the phase-4 duplicate-audit-row ruling), so the only
    way an API principal's real actor_type can reach the audit trail is as an
    argument. Absent (the Slack path, which never passes it) keeps the
    historical ``"user"``.

    ``actor`` is a SEPARATE identity from ``approver_id``: ``approver_id`` is
    the stored/displayed identity on the request record and Slack messages
    (untouched by this parameter), while ``actor`` -- when given -- is what
    the AUDIT row records instead. This closes the gap where an api_key
    caller's audit actor was the key owner's email (indistinguishable from
    any other key that owner holds) while ``approver_id`` correctly stayed
    the owner email for display. Absent (every pre-Task-5 caller) falls back
    to ``approver_id``, preserving every historical audit row exactly.
    """
    if approver_id == SYSTEM_APPROVER_ID:
        return audit.SYSTEM_ACTOR, "system"
    return actor or approver_id, actor_type or "user"


def _emit_approval_audit(request, approver_id: str, actor_type: str | None = None, actor: str | None = None) -> None:
    actor, actor_type = _audit_actor(approver_id, actor_type, actor)
    action = "request.auto_approved" if actor_type == "system" else "request.approved"
    details = {
        "account_id": request.account_id,
        "role": request.permission,
        "source": request.source or "slack",
        "requester": request.user_email,
        # Which rung of the ladder decided, and -- for a workflow -- WHICH
        # rule. approver_id stays the existing auto-approve sentinel; the mode
        # is the answer to "why was this not reviewed by a human", which
        # approver_id alone cannot give. This is the ONLY place the workflow id
        # is exposed outside the admin API, deliberately: the response schema
        # omits it (an internal rule id is not a requester's business), and the
        # audit log is where an admin reconstructs a decision.
        "approval_mode": request.approval_mode,
    }
    if isinstance(request.approval_mode, str) and request.approval_mode.startswith("workflow:"):
        details["workflow_id"] = request.approval_mode.split(":", 1)[1]
    try:
        audit.emit(
            action,
            actor,
            actor_type,
            provider=request.cloud_provider,
            request_id=request.request_id,
            details=details,
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for %s", action)


def _emit_denial_audit(
    request,
    approver_id: str,
    source: str,
    reason: str,
    actor_type: str | None = None,
    actor: str | None = None,
) -> None:
    actor, actor_type = _audit_actor(approver_id, actor_type, actor)
    try:
        audit.emit(
            "request.denied",
            actor,
            actor_type,
            provider=request.cloud_provider,
            request_id=request.request_id,
            details={
                "account_id": request.account_id,
                "role": request.permission,
                # ``source`` is the REQUEST's origin on every action, so a
                # reader can filter one key with one meaning. The surface that
                # drove this particular action is a different fact and gets its
                # own key -- collapsing them would make "web" mean "requested
                # via web" on one row and "denied via web" on the next.
                "source": request.source or "slack",
                "action_source": source,
                "reason": reason,
                "requester": request.user_email,
            },
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for request.denied")


def _emit_grant_created_audit(
    request, approver_id: str, actor_type: str | None = None, actor: str | None = None
) -> None:
    actor, actor_type = _audit_actor(approver_id, actor_type, actor)
    try:
        audit.emit(
            "grant.created",
            actor,
            actor_type,
            provider=request.cloud_provider,
            request_id=request.request_id,
            details={
                "account_id": request.account_id,
                "role": request.permission,
                "requester": request.user_email,
                # Request origin, same meaning and fallback as every other
                # emit site -- a Task 10 `source=` filter must not silently
                # drop grant.created rows.
                "source": request.source or "slack",
                "expires_at": request.expires_at,
                "provider_operation_id": request.provider_operation_id,
            },
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for grant.created")


def _sync_copies(presenter, request) -> None:
    """Courtesy re-render of the other stored approval copies after a committed
    human decision. Looked up by attribute because many presenter doubles
    implement only part of the protocol (same rule as ``_terminal_presenter``),
    and a failed re-render must never undo or fail the transition."""
    sync = getattr(presenter, "sync_copies", None)
    if not callable(sync):
        return
    try:
        sync(request)
    except Exception as error:
        logger.warning(
            "Could not sync approval message copies for request %s (exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )


def finalize_approval(
    request,
    approver_id: str,
    client,
    presenter=NULL_PRESENTER,
    *,
    actor_type: str | None = None,
    actor: str | None = None,
    verified: bool | None = None,
    email_unverified: bool = False,
) -> None:
    """See ``approve``'s docstring for ``approver_id`` vs ``actor``: the
    former is unchanged (stored on the request record, rendered to Slack);
    ``actor``, when given, overrides only the AUDIT row's actor.

    ``verified`` is True only when this grant was independently confirmed to
    be listed at the provider. It is surfaced to the requester, so callers
    must never pass True on the strength of the creation-status API alone.

    ``email_unverified`` is True only when a lane provider reported the user's work email unverified. It adds a
    requester line and sends one admin DM, both only after this call won the finalization claim.
    """
    request_id = request.request_id
    if request.grant_expiry_due_at or request.retire_requested_at:
        # The row's expiry is already due (reconciliation handed it to the sandbox work queue) or a queued
        # retire marked it: it is on its way to being removed. Finalizing would schedule a revoke for a
        # past time and tell the requester they have access (Plan 2 Task 5a, X1). Do nothing; the queue
        # consumer (or convergence, from the marker) ends the row.
        logger.warning(
            "Refusing to finalize a request whose expiry is due or whose retirement is queued (request_id=%s)",
            request_id,
        )
        refresh_and_render(request_id, presenter)
        return
    attempt_id = str(uuid4())
    grant_timestamp_fallback = _grant_timestamp_fallback(request)
    try:
        claimed = claim_request_finalization(
            request_id,
            approver_id=approver_id,
            attempt_id=attempt_id,
            lease_seconds=FINALIZATION_LEASE_SECONDS,
            grant_timestamp_fallback=grant_timestamp_fallback,
        )
    except Exception as error:
        logger.error(
            "Finalization claim failed for request %s (category=claim_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        claimed = bool(
            current is not None and current.status == "finalizing" and current.finalization_attempt_id == attempt_id
        )
        if claimed:
            request = current

    if not claimed:
        logger.info("Approval finalization for request %s was already claimed", request_id)
        current = refresh_and_render(request_id, presenter)
        if current is None or current.status != "finalizing":
            presenter.notify_actor(
                approver_id,
                "Access was granted, but finalization could not be started and needs manual review.",
            )
        return

    request.status = "finalizing"
    request.approver_id = approver_id
    request.finalization_attempt_id = attempt_id
    try:
        current = get_access_request(request_id, consistent=True)
    except Exception as error:
        logger.error(
            "Finalization state reload failed for request %s (category=reload_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        current = None
    if current is None or current.status != "finalizing" or current.finalization_attempt_id != attempt_id:
        _recover_finalization_failure(
            request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
        )
        return
    request = current
    # The granted write recorded the lane's report; a resumed finalization has no result to read it from.
    email_unverified = email_unverified or request.lane_email_unverified is True
    presenter.show_finalizing(request_id, approver_id)

    cap_refused = False
    try:
        account = _get_validated_account(request)
        account_name = account.get("account_name")

        has_scheduler_arn = bool(request.scheduler_arn)
        has_expires_at = bool(request.expires_at)
        if has_scheduler_arn != has_expires_at:
            raise ValueError("revocation schedule metadata is incomplete")
        if not has_scheduler_arn:
            # The cap keyword is passed only for a leased sandbox: every other
            # grant calls maybe_schedule_revocation exactly as before.
            try:
                lease_cap = _sandbox_lease_cap(request, account)
            except PolicyViolation:
                # A definite refusal (pool account not leased, or leased under another
                # lease than the request's): the access is already live and cannot be
                # capped. Skip the schedule and revoke once the grant is recorded below.
                cap_refused = True
            else:
                maybe_schedule_revocation(request, account, request.permission, **_cap_kwargs(lease_cap))
            has_scheduler_arn = bool(request.scheduler_arn)
            has_expires_at = bool(request.expires_at)
            if has_scheduler_arn != has_expires_at:
                raise ValueError("revocation schedule metadata is incomplete")
        if has_scheduler_arn:
            if not request.scheduler_name:
                request.scheduler_name = request.scheduler_arn.rsplit("/", 1)[-1]
            try:
                metadata_saved = update_request_schedule_metadata(
                    request_id,
                    request.scheduler_arn,
                    request.expires_at,
                    finalization_attempt_id=attempt_id,
                )
            except Exception:
                current = get_access_request(request_id, consistent=True)
                metadata_saved = bool(
                    current is not None
                    and current.status == "finalizing"
                    and current.finalization_attempt_id == attempt_id
                    and current.scheduler_arn == request.scheduler_arn
                    and current.scheduler_name == request.scheduler_name
                    and current.expires_at == request.expires_at
                )
            if not metadata_saved:
                raise RuntimeError("revocation schedule metadata state changed")

        try:
            approved = transition_request_status(
                request_id,
                expected_statuses=("finalizing",),
                status="approved",
                approver_id=approver_id,
                resolved=True,
                finalization_attempt_id=attempt_id,
            )
        except OffboardedSinceApproval:
            raise
        except Exception as error:
            current = get_access_request(request_id, consistent=True)
            approved = bool(
                current is not None and current.status == "approved" and current.finalization_attempt_id == attempt_id
            )
            if approved:
                request = current
            elif isinstance(error, FinalWriteUnavailable):
                alert_unrecorded_grant(client, request_id)
        if not approved:
            raise RuntimeError("approval finalization state changed")
    except OffboardedSinceApproval:
        _abandon_offboarded_approval(request_id, approver_id, client, presenter)
        return
    except Exception as error:
        logger.error(
            "Approval finalization failed for request %s (category=finalization_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        _recover_finalization_failure(
            request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
        )
        return

    request.status = "approved"

    # Both events belong HERE, not in ``approve``: this is the only site in the
    # module that writes ``approved``, and the write above is confirmed by the
    # ``if not approved: raise`` guard, so neither event can describe a
    # transition that did not happen. ``approve`` reaches this function for
    # every successful grant (directly, or via its ``granted``/``finalizing``
    # re-entry), which makes single-emission structural rather than incidental
    # -- ``auto_approve`` delegating to ``approve`` cannot double-write.
    _emit_approval_audit(request, approver_id, actor_type, actor)
    # Distinct from the approval: approval is the decision, this is the
    # provisioning that the provider has now confirmed.
    _emit_grant_created_audit(request, approver_id, actor_type, actor)

    if cap_refused:
        _revoke_closed_sandbox_grant(request, approver_id, client, presenter, demote_attempt_id=attempt_id)
        return
    if _revoke_if_sandbox_closed(request, approver_id, client, presenter):
        return

    try:
        send_request_result(
            client,
            slack_user_id=request.slack_user_id,
            status="approved",
            account_name=account_name,
            permission=request.permission,
            cloud_provider=request.cloud_provider,
            account_id=request.account_id,
            # Sent AFTER maybe_schedule_revocation has run in this same
            # function, so this is the exact scheduled expiry, not a
            # prediction. None for a permanent role, which renders nothing.
            expires_at=request.expires_at,
            verified=verified,
            email_unverified=email_unverified,
        )
    except Exception as error:
        logger.error(
            "Requester notification failed for approved request %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )

    if email_unverified:
        _alert_email_unverified(request, client, account_name)

    presenter.show_resolved("approved", approver_id)
    _sync_copies(presenter, request)


def _lane_member(result) -> str | None:
    """The member string a lane stored at the add, when it reported one."""
    member = result.get("lane_member") if isinstance(result, dict) else None
    return member if isinstance(member, str) and member else None


def _email_unverified(result) -> bool:
    """True only for an explicit ``False``: None means the lane could not tell, which is not a claim."""
    return isinstance(result, dict) and result.get("work_email_verified") is False


def _alert_email_unverified(request, client, account_name) -> None:
    """One admin DM per request. The finalization claim already fences concurrent calls; its lease can lapse and be
    re-claimed, so the once-only row claim is the real once. A failed claim write alerts anyway (an extra DM beats
    none); a failed delivery is logged, and the requester line still tells the user."""
    try:
        first = claim_row_alert(request.request_id, kind="lane_email_unverified", now=_utc_now(), window=None)
    except Exception as error:
        logger.error("Could not record the unverified-email alert (exception_class=%s)", type(error).__name__)
        first = True
    if not first:
        return
    try:
        delivered = notify_reconciliation_operators(
            client,
            reason="lane_email_unverified",
            lane_names=lane_alert_names(request.cloud_provider),
            detail=(
                f"{lane_display_name(request.cloud_provider)} request {request.request_id} on "
                f"{account_name or request.account_id} (account {request.account_id}) was granted, but "
                f"{request.user_email}'s {lane_short_name(request.cloud_provider)} work email is not verified, so "
                "console sign-in will fail until IT verifies it. The bot does not fix this."
            ),
        )
    except Exception as error:
        logger.error("Unverified-email ops alert raised (exception_class=%s)", type(error).__name__)
        return
    if not delivered:
        logger.error("Unverified-email ops alert was not fully delivered (request_id=%s)", request.request_id)


def _alert_sandbox_check_incomplete(client, detail: str) -> None:
    """For a check that could not finish, with NO revoke attempted. Best effort, like the sweep alert."""
    try:
        notify_reconciliation_operators(client, reason="sandbox_check_incomplete", detail=detail)
    except Exception as error:
        logger.error("Sandbox check ops alert failed (exception_class=%s)", type(error).__name__)


def _alert_sandbox_sweep_failed(client, detail: str) -> None:
    """For a revoke or delete that really failed. Best effort: never raises into, or blocks, finalization."""
    try:
        notify_reconciliation_operators(client, reason="sandbox_sweep_failed", detail=detail)
    except Exception as error:
        logger.error("Sandbox sweep ops alert failed (exception_class=%s)", type(error).__name__)


def _revoke_if_sandbox_closed(request, approver_id: str, client, presenter) -> bool:
    """Post-assign recheck: pull back an AWS grant whose account joined the pool.

    The approve-time gate and the provider assignment are separate steps; a sync
    that marks the account in between would otherwise leave a live grant on a
    pool account. Checking again once the grant is recorded shrinks that window
    to assign-to-finalize; the sandbox convergence pass closes whatever is left.

    Returns True when the grant was (or should have been) revoked, so the caller
    does not announce an approval for access that was just pulled back. A
    ``Transient`` read does not revoke (that would be a guess); it alerts ops with
    ``sandbox_check_incomplete`` (no revoke was attempted) to check the account manually.
    A revoke that raises anything but NotFound/InvalidState (already handled)
    also alerts ops. The alert is best effort and never blocks finalization.
    """
    lease_changed = False
    try:
        current_lease_id = require_sandbox_access_allowed(request.cloud_provider, request.account_id)
        if current_lease_id != getattr(request, "sandbox_lease_id", None):
            # F2: "open" is not enough. A grant bound to lease A is pulled back
            # when lease B holds the account now, and one never bound to a lease
            # is pulled back when the account has since become leased.
            lease_changed = True
            raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: the lease changed")
    except Transient as error:
        # The grant is already live and nothing was revoked: say so loudly rather than leaving it to a silent warning.
        logger.error(
            "Post-assign sandbox recheck could not read the account; no revoke attempted, ops alerted "
            "(request_id=%s account_id=%s exception_class=%s)",
            request.request_id,
            request.account_id,
            type(error).__name__,
        )
        _alert_sandbox_check_incomplete(
            client,
            f"Sandbox recheck after granting could not read account {request.account_id} "
            f"(request {request.request_id}, {type(error).__name__}). No revoke was attempted. "
            f"Access is live; the access on account {request.account_id} should be checked manually.",
        )
        return False
    except PolicyViolation:
        return _revoke_closed_sandbox_grant(request, approver_id, client, presenter, lease_changed=lease_changed)
    return False


def _revoke_closed_sandbox_grant(
    request,
    approver_id: str,
    client,
    presenter,
    *,
    lease_changed: bool = False,
    demote_attempt_id: str | None = None,
) -> bool:
    """Pull back a grant that sits on a closed or re-leased sandbox account.

    Shared by the post-assign recheck and by finalization when it cannot cap the
    grant at the lease end: both mean "this grant must not stay". Returns True
    unless the revoke itself failed AND ``demote_attempt_id`` was given.

    ``demote_attempt_id`` is for the uncapped case: the row was just written
    ``approved`` with no schedule, so a failed revoke would leave live access
    with no expiry. It then moves the row back to ``granted`` (which the
    convergence pass retires), sends ONE ``sandbox_check_incomplete`` ops alert
    and returns False.
    """
    logger.error(
        "The sandbox closed while access was being granted; revoking (request_id=%s account_id=%s)",
        request.request_id,
        request.account_id,
    )
    retire_reason = (
        "the sandbox lease changed while access was being granted"
        if lease_changed
        else "the sandbox closed while access was being granted"
    )
    queued = False
    try:
        # This row is always a pool row (the gate only refuses a pool account), and every removal on a pool
        # account runs in its message group: queue it. QueueDisabled means Plan 1's inline path. A failed
        # enqueue (Transient) or no registered enqueuer (RuntimeError) falls to the failed branch below,
        # never to an inline delete, which would be a second writer.
        # Ask the switch first, like every other producer: disabled means Plan 1's inline revoke and the
        # enqueuer is never called.
        queued = work_hook.queue_enabled() and work_hook.enqueue_retire_request(
            request.request_id,
            request.account_id,
            actor="sandbox-sweep",
            actor_type="system",
            source="sandbox",
            reason=retire_reason,
            final_status="revoked",
        )
        if not queued:
            core_grants.revoke_now(
                request.request_id,
                "sandbox-sweep",
                "sandbox",
                client=client,
                reason=retire_reason,
                actor_type="system",
            )
    except (NotFound, InvalidState) as error:
        # Already revoked or no longer an active grant: nothing left to pull back.
        logger.warning(
            "Sandbox revoke found the grant already handled (request_id=%s exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
        refresh_and_render(request.request_id, presenter)
        return True
    except Exception as error:
        logger.error(
            "Could not revoke the grant issued on a closed sandbox account; the convergence pass will "
            "retry (request_id=%s exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
        if demote_attempt_id is not None:
            _demote_uncapped_grant(request, approver_id, client, demote_attempt_id, type(error).__name__)
        else:
            _alert_sandbox_sweep_failed(
                client,
                f"Revoking request {request.request_id} on sandbox pool account {request.account_id} failed "
                f"({type(error).__name__}). Access is live until the next convergence pass.",
            )
        presenter.notify_actor(
            approver_id,
            "Access was granted on an AWS sandbox pool account and could not be revoked automatically. "
            "It needs manual review.",
        )
        refresh_and_render(request.request_id, presenter)
        return demote_attempt_id is None
    outcome = "is being removed" if queued else "was revoked"
    presenter.notify_actor(
        approver_id,
        f"The sandbox lease changed while access was being granted, so the access {outcome}."
        if lease_changed
        else f"This account joined the AWS sandbox pool while access was being granted, so the access {outcome}.",
    )
    refresh_and_render(request.request_id, presenter)
    return True


def _demote_uncapped_grant(request, approver_id: str, client, attempt_id: str, error_class: str) -> None:
    """The revoke of an uncapped, unscheduled grant failed: stop calling it `approved`.

    Back to ``granted`` (the convergence pass retires it; a later click resumes finalization and
    repeats the cap and the revoke), and one ops alert that says no schedule exists.
    """
    try:
        demoted = transition_request_status(
            request.request_id,
            expected_statuses=("approved",),
            status="granted",
            approver_id=approver_id,
            resolved=False,
            finalization_attempt_id=attempt_id,
        )
    except Exception as error:
        logger.error(
            "Could not return an uncapped grant to granted (request_id=%s exception_class=%s)",
            request.request_id,
            type(error).__name__,
        )
        demoted = False
    _alert_sandbox_check_incomplete(
        client,
        f"Request {request.request_id} on sandbox pool account {request.account_id} could not be capped at the "
        f"lease end and its revoke failed ({error_class}). Access is live with NO expiry schedule"
        f"{'' if demoted else ' and the row could not be returned to granted'}; "
        f"check account {request.account_id} manually.",
    )


def _demote_unlisted_grant_to_reconciliation(request, approver_id, client, presenter) -> None:
    """Hand a resumed-but-unlisted grant back to the reconciliation loop.

    Only re-enters the loop when the record still carries the fencing metadata
    the loop needs (a processing attempt, a provider operation, a generation).
    Without those there is nothing to poll, so the safest available action is
    to leave the request where it is and tell the actor -- never to announce
    access we could not find, and never to write a status the loop cannot
    later resolve.
    """
    if (
        request.processing_attempt_id
        and request.provider_operation_id
        and isinstance(request.reconciliation_generation, int)
        and not isinstance(request.reconciliation_generation, bool)
        and request.reconciliation_generation >= 0
    ):
        request.status = "grant_pending"
        process_grant_pending(request, approver_id, client, presenter)
        return
    logger.error(
        "Unlisted grant cannot re-enter reconciliation without fencing metadata (request_id=%s)",
        request.request_id,
    )
    presenter.notify_actor(
        approver_id,
        "This grant could not be confirmed at the cloud provider and needs manual review.",
    )


def process_grant_pending(
    request, approver_id, client, presenter=NULL_PRESENTER, *, actor_type: str | None = None, actor: str | None = None
) -> None:
    """Accepts ``actor`` for signature symmetry with the other entry points
    (``approve``, ``finalize_approval``) -- this function emits no audit row
    and forwards nothing onward, so ``actor`` is intentionally unused today.
    """
    if (
        not request.processing_attempt_id
        or not request.provider_operation_id
        or not isinstance(request.reconciliation_generation, int)
        or isinstance(request.reconciliation_generation, bool)
        or request.reconciliation_generation < 0
    ):
        logger.error("Grant-pending request has incomplete fencing metadata")
        presenter.render_status(request)
        presenter.notify_actor(
            approver_id,
            "This grant's status could not be re-checked automatically. Please contact an operator.",
        )
        return
    if request.reconciliation_alerted_at is not None or request.reconciliation_manual_review_at is not None:
        try:
            restarted = restart_grant_reconciliation_after_manual_review(
                request.request_id,
                attempt_id=request.processing_attempt_id,
                operation_id=request.provider_operation_id,
                reconciliation_generation=request.reconciliation_generation,
            )
        except Exception as error:
            logger.error(
                "Manual grant reconciliation restart was ambiguous (category=restart_exception, exception_class=%s)",
                type(error).__name__,
            )
            restarted = False
        if not restarted:
            try:
                current = get_access_request(request.request_id, consistent=True)
            except Exception:
                current = None
            restarted = bool(
                current is not None
                and current.status == "grant_pending"
                and current.processing_attempt_id == request.processing_attempt_id
                and current.provider_operation_id == request.provider_operation_id
                and current.reconciliation_generation == request.reconciliation_generation
                and current.reconciliation_alerted_at is None
                and current.reconciliation_manual_review_at is None
                and current.reconciliation_owner is None
                and current.reconciliation_claimed_at is None
            )
        if not restarted:
            notify_reconciliation_operators(client, reason="enqueue_failed")
            presenter.render_status(request)
            presenter.notify_actor(
                approver_id,
                "Could not re-queue the grant status check. Operators have been notified.",
            )
            return
        request.reconciliation_alerted_at = None
        request.reconciliation_manual_review_at = None
        request.reconciliation_owner = None
        request.reconciliation_claimed_at = None
    try:
        enqueue_grant_reconciliation(
            request.request_id,
            expected_generation=request.reconciliation_generation,
        )
    except Exception as error:
        logger.error(
            "Could not enqueue manual grant reconciliation (category=enqueue_exception, exception_class=%s)",
            type(error).__name__,
        )
        notify_reconciliation_operators(client, reason="enqueue_failed")
        presenter.render_status(request)
        presenter.notify_actor(
            approver_id,
            "Could not re-queue the grant status check. Operators have been notified.",
        )
        return
    presenter.render_status(request)
    presenter.notify_actor(
        approver_id,
        "Cloud grant is still in progress at the provider — the status check was re-queued. "
        "This message will update when it completes.",
    )


def approve(
    *,
    request_id: str,
    approver_id: str,
    client,
    presenter=NULL_PRESENTER,
    source: str = "slack",
    actor_type: str | None = None,
    actor: str | None = None,
) -> None:
    """Drive one approve attempt for ``request_id``.

    Authorization is the caller's responsibility: by the time the engine runs,
    ``approver_id`` is already an actor entitled to approve (a Slack admin, or
    the system actor for headless flows).

    ``source`` records which surface drove this *approval action* (a distinct
    concept from ``AccessRequest.source``, which records the *request's*
    origin and is persisted by ``core.requests``). This action source is
    logged on the claim path and nothing else.

    ``approver_id`` vs ``actor``: ``approver_id`` is stored on the request
    record (``request.approver_id``) and rendered to Slack/presenters --
    never touched by ``actor``. ``actor``, when given, is a SEPARATE identity
    that overrides only what the AUDIT row records (e.g. an api_key's key_id
    rather than its owner's email, so two keys held by the same person stay
    distinguishable in the audit trail). Omitted -- every Slack and
    auto-approve call -- the audit row falls back to ``approver_id`` exactly
    as before Task 5. The system sentinel (``SYSTEM_APPROVER_ID``) always
    wins over ``actor`` in the audit row; see ``_audit_actor``.
    """
    assert isinstance(approver_id, str) and approver_id, "approver_id is required"

    try:
        request = get_access_request(request_id, consistent=True)
    except Exception as error:
        logger.error(
            "Approval request load failed for %s (category=request_load_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        presenter.notify_actor(
            approver_id,
            "Unable to load this access request. Please retry or ask for manual review.",
        )
        return

    if request is None:
        logger.error("Approval request %s not found", request_id)
        presenter.notify_actor(
            approver_id,
            "This access request could not be found.",
        )
        return

    # THE GITHUB BOUNDARY on the grant engine itself -- the door the Slack
    # approve BUTTON comes through, distinct from approve_for_actor's
    # (which the API uses) and from auto_approve's. All three are guarded
    # because a guard on one of several doors is not a boundary.
    #
    # PRESENTER-SHAPED, not a raise, and that difference is deliberate:
    # ``approve`` returns None unconditionally and reports every other
    # refusal through the presenter, so raising here would be the one
    # exception a Slack lazy listener does not expect and would surface as
    # a retry rather than a message. The headless callers get the raising
    # form from approve_for_actor below, which pre-checks the same
    # condition -- the same split this function already has for the
    # rules-denied case.
    #
    # Placed AFTER the load because the provider is a property of the
    # RECORD, not of the request id: there is nothing to check until the
    # row is in hand.
    if is_github_provider(getattr(request, "cloud_provider", None)):
        logger.error(
            "Refusing to approve request %s through the general engine: GitHub grants are "
            "issued by the GitHub authority, not this path",
            request_id,
        )
        presenter.notify_actor(
            approver_id,
            "GitHub access is issued by the GitHub authority and cannot be approved here.",
        )
        return

    if request.status in ("granted", "finalizing"):
        # Resuming an interrupted finalization. Whether this grant was verified
        # is not carried on the record, so re-derive it rather than silently
        # dropping the Verified line from a DM for a grant that did earn it.
        # Guarded on verification_enabled() so the flag-off path resolves no
        # provider at all: get_provider assumes a role, and this resume path
        # must stay side-effect-free when the feature is dark.
        resumed_verification = None
        if not request.grant_expiry_due_at and verification_enabled(request.cloud_provider):
            try:
                resumed_verification = verify_provider_assignment(request, get_provider(request.cloud_provider))
            except Exception as error:
                logger.warning(
                    "Could not re-verify a resumed finalization (exception_class=%s)",
                    type(error).__name__,
                )
        if resumed_verification is False:
            # Same signal, same response as the synchronous path: a grant that
            # is conclusively absent at the provider must not produce an
            # "approved" DM. Hand it to the reconciliation loop, which requeues
            # with backoff and escalates to operators if it never lands.
            logger.error(
                "Resumed grant is not listed on the account; reconciling (request_id=%s)",
                request_id,
            )
            _demote_unlisted_grant_to_reconciliation(request, approver_id, client, presenter)
            return
        finalize_approval(
            request,
            approver_id,
            client,
            presenter,
            actor_type=actor_type,
            actor=actor,
            verified=resumed_verification,
        )
        return
    if request.status == "grant_pending":
        process_grant_pending(request, approver_id, client, presenter, actor_type=actor_type, actor=actor)
        return
    if request.status not in ("pending", "failed", "processing"):
        presenter.render_status(request)
        return

    # Taken before the rules read the directory: an offboarding after this point stops the approval.
    approval_started_at = _utc_now().isoformat()
    try:
        recheck = evaluate_request(request.user_email, request.cloud_provider, request.account_id, request.permission)
    except Exception as error:
        # Wrapped for the same reason get_access_request above is: this reads
        # the ruleset document (and possibly SCIM/group rows), and an uncaught
        # error here would surface as an unhandled 500 on the web route (which
        # catches only CoreError) and as NOTHING AT ALL on the Slack click path
        # (no try/except there). Fails closed: an unreadable ruleset must not
        # approve.
        logger.error(
            "Could not re-evaluate the access rules; refusing approval (request_id=%s exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        presenter.notify_actor(
            approver_id,
            "Could not verify this request against the access rules. Please retry.",
        )
        return
    if recheck.action == "deny":
        logger.warning(
            "Refusing approval: the access rules deny this request (request_id=%s account_id=%s rule_id=%s)",
            request_id,
            request.account_id,
            recheck.rule_id,
        )
        audit_actor, audit_actor_type = _audit_actor(approver_id, actor_type, actor)
        audit.emit(
            "request.approve_blocked",  # name kept: audit-vocabulary continuity
            audit_actor,
            audit_actor_type,
            provider=request.cloud_provider,
            request_id=request_id,
            details={
                "account_id": request.account_id,
                # "role", not "permission": every other emitter on the platform
                # keys request.permission as details["role"], and an audit query
                # filtering on it must not silently miss these rows.
                "role": request.permission,
                "rule_id": recheck.rule_id,
            },
        )
        presenter.notify_actor(
            approver_id,
            "This request is denied by the current access rules, so it cannot be "
            "approved. Deny it, or adjust the rules first.",
        )
        return

    # THE SANDBOX GATE. Every approval surface (Slack, web, MCP, API and
    # auto-approve) reaches this function, so one check covers them all, and it
    # covers a request that was filed BEFORE its account was marked pool: the
    # catalog row is read now, not trusted from filing time. Placed like the
    # deny block, before the lease claim, so a refused request keeps its status
    # and stays answerable. Fails closed: an unreadable row refuses (the actor
    # is told to retry), it never allows.
    lease_stamped = True
    try:
        lease_id = require_sandbox_access_allowed(request.cloud_provider, request.account_id)
        if lease_id is not None:
            # F2: bind the request to the lease it is authorized under. A
            # request already bound to another lease refuses below.
            lease_stamped = stamp_sandbox_lease_id(request_id, lease_id)
            if lease_stamped:
                request.sandbox_lease_id = lease_id
    except PolicyViolation as violation:
        logger.warning(
            "Refusing approval: the account is in the AWS sandbox pool (request_id=%s account_id=%s)",
            request_id,
            request.account_id,
        )
        audit_actor, audit_actor_type = _audit_actor(approver_id, actor_type, actor)
        audit.emit(
            "request.approve_blocked",
            audit_actor,
            audit_actor_type,
            provider=request.cloud_provider,
            request_id=request_id,
            details={
                "account_id": request.account_id,
                "role": request.permission,
                "reason": SANDBOX_NOT_LEASED,
            },
        )
        presenter.notify_actor(approver_id, display_message(violation))
        return
    except Transient as error:
        logger.error(
            "Could not verify sandbox status; refusing approval (request_id=%s exception_class=%s reason_code=%s)",
            request_id,
            type(error).__name__,
            getattr(error, "reason_code", None),
        )
        presenter.notify_actor(approver_id, "Could not verify sandbox status. Try again in a minute.")
        return
    except Exception as error:
        # The lease stamp write (or any other unexpected failure): nothing was claimed or granted.
        logger.error(
            "Could not record the sandbox lease on the request; refusing approval (request_id=%s exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        presenter.notify_actor(approver_id, "Could not verify sandbox status. Try again in a minute.")
        return
    if not lease_stamped:
        logger.warning(
            "Refusing approval: the sandbox lease changed since this request was bound to one "
            "(request_id=%s account_id=%s)",
            request_id,
            request.account_id,
        )
        audit_actor, audit_actor_type = _audit_actor(approver_id, actor_type, actor)
        audit.emit(
            "request.approve_blocked",
            audit_actor,
            audit_actor_type,
            provider=request.cloud_provider,
            request_id=request_id,
            details={
                "account_id": request.account_id,
                "role": request.permission,
                "reason": "sandbox_lease_changed",
            },
        )
        presenter.notify_actor(
            approver_id,
            "The sandbox lease changed since this request was made, so it cannot be approved. "
            "Ask the requester to file a new one.",
        )
        return

    if not is_provider_enabled(request.cloud_provider):
        presenter.notify_actor(
            approver_id,
            f"{get_provider_entry(request.cloud_provider).display_name} is currently unavailable, so this request cannot be approved now. It stays {request.status}; approve it again after it is re-enabled.",
        )
        return

    reclaiming_processing = request.status == "processing"
    attempt_id = str(uuid4())
    logger.info("Claiming approval for request %s (source=%s)", request_id, source)
    try:
        claimed = claim_request_processing(
            request_id,
            approver_id=approver_id,
            attempt_id=attempt_id,
            lease_seconds=PROCESSING_LEASE_SECONDS,
            approval_started_at=approval_started_at,
        )
    except Exception as error:
        logger.error(
            "Approval claim was ambiguous for request %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception:
            current = None
        claimed = bool(
            current is not None and current.status == "processing" and current.processing_attempt_id == attempt_id
        )
        if claimed:
            request = current

    if not claimed:
        logger.info("Approval request %s has an active or completed claim", request_id)
        refresh_and_render(request_id, presenter)
        return

    request.status = "processing"
    request.approver_id = approver_id
    request.processing_attempt_id = attempt_id
    if reclaiming_processing:
        try:
            reclaimed = get_access_request(request_id, consistent=True)
        except Exception as error:
            logger.error(
                "Reclaimed processing state reload failed for request %s (exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            presenter.render_status(request)
            return
        if reclaimed is None or reclaimed.status != "processing" or reclaimed.processing_attempt_id != attempt_id:
            logger.info("Reclaimed processing state changed concurrently")
            if reclaimed is not None:
                presenter.render_status(reclaimed)
            return
        request = reclaimed
    presenter.show_processing(request_id, approver_id)

    try:
        validated_account = _get_validated_account(request)
    except Exception as error:
        logger.error(
            "Approval policy validation failed for request %s (category=policy_validation, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        _record_provider_failure(
            request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
            request=request,
        )
        return

    role_policy = validate_role_policy(
        validated_account,
        request.cloud_provider,
        request.permission,
    )
    reuse_safety = False
    if reclaiming_processing:
        reuse_safety = _reclaimed_processing_safety_state(
            request,
            time_limited=role_policy["time_limited"],
        )
        if reuse_safety is None:
            logger.error("Reclaimed processing safety metadata is invalid")
            presenter.render_status(request)
            return

    try:
        provider = get_provider(request.cloud_provider)
    except Exception as error:
        logger.error(
            "Provider initialization failed for request %s (category=provider_init_exception, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        presenter.render_status(request)
        return

    provider_kwargs = _provider_snapshot_kwargs(request)
    prepared_snapshot = False
    if not provider_kwargs:
        try:
            prepared, provider_kwargs = _prepare_provider_snapshot(provider, request)
        except Exception as error:
            logger.error(
                "Provider snapshot preparation failed for request %s "
                "(category=provider_prepare_exception, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            prepared = False
        if not prepared:
            _record_provider_failure(
                request_id,
                approver_id,
                attempt_id,
                client,
                presenter,
                request=request,
            )
            return
        prepared_snapshot = bool(provider_kwargs)

    # A grant on a leased sandbox ends no later than the lease, on EVERY path to
    # the assign, a reclaim that reuses an earlier attempt's schedule included.
    # Read BEFORE anything is written or granted: a read error or a changed lease
    # means no grant at all (never an uncapped one).
    try:
        lease_end_cap = _sandbox_lease_cap(request, validated_account)
    except PolicyViolation:
        _handle_sandbox_refused_create(
            request,
            approver_id=approver_id,
            attempt_id=attempt_id,
            client=client,
            presenter=presenter,
            reclaiming_processing=reclaiming_processing,
            reuse_safety=reuse_safety,
        )
        return
    except Exception as error:
        logger.error(
            "Could not read the sandbox lease end (category=lease_cap_exception, exception_class=%s)",
            type(error).__name__,
        )
        if reuse_safety:
            # A reclaim that would reuse an earlier schedule it could not check against the lease end.
            _alert_sandbox_check_incomplete(
                client,
                f"Request {request_id} on sandbox pool account {request.account_id} was retried but the lease end "
                f"could not be read ({type(error).__name__}), so its reused revoke schedule was NOT checked "
                "against the lease end. Nothing was assigned; approve again to retry.",
            )
        presenter.render_status(request)
        return

    if reuse_safety and lease_end_cap is not None and _schedule_outlives(request, lease_end_cap):
        if not _recap_reused_schedule(
            request,
            validated_account,
            lease_end_cap,
            attempt_id=attempt_id,
            client=client,
            presenter=presenter,
            provider_kwargs=provider_kwargs,
        ):
            return

    if not reuse_safety:
        grant_started_at = approval_started_at
        request.grant_started_at = grant_started_at
        request.granted_at = grant_started_at
        check_existing = direct_assignment.applies(request.cloud_provider)
        if role_policy["time_limited"]:
            try:
                maybe_schedule_revocation(request, validated_account, request.permission, **_cap_kwargs(lease_end_cap))
            except Exception as error:
                logger.error(
                    "Could not create the pre-grant safety schedule (category=schedule_exception, exception_class=%s)",
                    type(error).__name__,
                )
                presenter.render_status(request)
                return

        try:
            safety_persisted = persist_processing_grant_safety(
                request_id,
                attempt_id=attempt_id,
                grant_started_at=grant_started_at,
                scheduler_arn=request.scheduler_arn,
                expires_at=request.expires_at,
                **provider_kwargs,
                **({"require_direct_assignment_check": True} if check_existing else {}),
            )
        except Exception as error:
            logger.error(
                "Pre-grant safety metadata write was ambiguous (category=safety_write_exception, exception_class=%s)",
                type(error).__name__,
            )
            try:
                current = get_access_request(request_id, consistent=True)
            except Exception:
                current = None
            safety_persisted = bool(
                current is not None
                and current.status == "processing"
                and current.processing_attempt_id == attempt_id
                and current.grant_started_at == grant_started_at
                and current.scheduler_arn == request.scheduler_arn
                and current.scheduler_name == request.scheduler_name
                and current.expires_at == request.expires_at
            )
            if safety_persisted:
                request = current
        if not safety_persisted:
            presenter.render_status(request)
            return
        if check_existing:
            request.direct_assignment_check = request.direct_assignment_check or direct_assignment.REQUIRED
    elif prepared_snapshot:
        grant_started_at = _normalized_utc_timestamp(request.grant_started_at)
        if grant_started_at is None:
            presenter.render_status(request)
            return
        try:
            safety_persisted = persist_processing_grant_safety(
                request_id,
                attempt_id=attempt_id,
                grant_started_at=grant_started_at,
                scheduler_arn=request.scheduler_arn,
                expires_at=request.expires_at,
                **provider_kwargs,
            )
        except Exception as error:
            logger.error(
                "Reclaimed provider snapshot write was ambiguous "
                "(category=snapshot_write_exception, exception_class=%s)",
                type(error).__name__,
            )
            safety_persisted = False
        if not safety_persisted:
            presenter.render_status(request)
            return

    conflict_retries = 0
    sibling = None
    sibling_checked = False  # the loop already looked for a sibling of the LAST result
    while True:
        try:
            result = execute_assign_role(provider, request, provider_kwargs)
        except ProviderDisabled:
            _handle_provider_disabled_create(
                request,
                approver_id=approver_id,
                attempt_id=attempt_id,
                client=client,
                presenter=presenter,
                reclaiming_processing=reclaiming_processing,
                reuse_safety=reuse_safety,
            )
            return
        except PolicyViolation:
            # The sandbox gate in execute_assign_role (the only PolicyViolation
            # source on this call): nothing was granted. A gate Transient is NOT
            # here on purpose: it stays in the retryable branch below, where the
            # lease reclaim re-runs the top gate.
            _handle_sandbox_refused_create(
                request,
                approver_id=approver_id,
                attempt_id=attempt_id,
                client=client,
                presenter=presenter,
                reclaiming_processing=reclaiming_processing,
                reuse_safety=reuse_safety,
            )
            return
        except Exception as error:
            # Unchanged branch: a grant worker that is unreachable or refuses is
            # exactly as ambiguous as a provider exception was -- nothing durable
            # has been transitioned, so render the current status and leave the row
            # for redrive. GrantWorkerRefused/GrantWorkerUnavailable are both
            # RuntimeErrors and land here by design; adding a dedicated branch
            # would change the user-visible behavior this task must preserve.
            logger.error(
                "Provider grant outcome is ambiguous for request %s (category=provider_exception, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            presenter.render_status(request)
            return

        sibling_checked = False
        if not (_is_create_conflict(result) and _create_conflict_retry_enabled()):
            break
        if conflict_retries >= len(CREATE_CONFLICT_RETRY_BACKOFFS):
            logger.error(
                "create_conflict_retry.exhausted request_id=%s reason=attempts attempts=%d",
                request_id,
                conflict_retries + 1,
            )
            break
        try:
            sibling = _identical_assignment_sibling(request)
        except Exception as error:
            logger.error(
                "Conflict sibling lookup failed for request %s (category=sibling_lookup_exception, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            sibling = None
        sibling_checked = True
        if sibling is not None:
            # The branch below supersedes; waiting for an identical in-flight
            # assignment would only delay that.
            break
        wait = CREATE_CONFLICT_RETRY_BACKOFFS[conflict_retries]
        if not create_retry_fits_after(wait):
            logger.error(
                "create_conflict_retry.exhausted request_id=%s reason=budget attempts=%d",
                request_id,
                conflict_retries + 1,
            )
            break
        conflict_retries += 1
        logger.warning(
            "create_conflict_retry.attempt request_id=%s retry=%d wait_seconds=%s",
            request_id,
            conflict_retries,
            wait,
        )
        _sleep(wait)

    status, operation_id = _provider_result_status(result)
    from src.core.grant_worker_actions import PROVIDER_DISABLED_RESULT_ERROR

    if isinstance(result, dict) and result.get("error") == PROVIDER_DISABLED_RESULT_ERROR:
        _handle_provider_disabled_create(
            request,
            approver_id=approver_id,
            attempt_id=attempt_id,
            client=client,
            presenter=presenter,
            reclaiming_processing=reclaiming_processing,
            reuse_safety=reuse_safety,
        )
        return
    if isinstance(result, dict) and result.get("error") == SANDBOX_NOT_LEASED:
        _handle_sandbox_refused_create(
            request,
            approver_id=approver_id,
            attempt_id=attempt_id,
            client=client,
            presenter=presenter,
            reclaiming_processing=reclaiming_processing,
            reuse_safety=reuse_safety,
        )
        return
    if status == "failure":
        logger.error(
            "Provider grant failed for approval request %s (category=provider_declined)",
            request_id,
        )
        refusal = result.get("error") if isinstance(result, dict) else None
        lane_refusal = refusal in LANE_DEFINITE_FAILURES and is_lane_provider(request.cloud_provider)
        # Refused before the create call: there is nothing for the schedule to remove, and it must not fire.
        existing_refusal = refusal if refusal in direct_assignment.REFUSALS else None
        # A first attempt that found another person's account added nothing, and the scheduled removal would be
        # by the same account name: it must not fire. A reclaimed attempt keeps it, as the earlier one may have added.
        other_account = lane_refusal and refusal == "lane_user_email_mismatch" and not reclaiming_processing
        keep_schedule = existing_refusal is None and not other_account and failure_keeps_schedule(request)
        failed = _record_provider_failure(
            request_id,
            approver_id,
            attempt_id,
            client,
            presenter,
            scheduler_arn=request.scheduler_arn,
            request=request,
            actor_message=existing_refusal
            or (
                DECLINED_AFTER_CREATE_MESSAGE
                if keep_schedule
                else "Access could not be granted. Retry approval or deny the request."
            ),
            schedule_kept=keep_schedule,
            denial_reason=lane_notices.requester_refusal_text(request, refusal) if lane_refusal else existing_refusal,
        )
        if failed and existing_refusal == direct_assignment.ALREADY_ASSIGNED:
            _notify_existing_assignment(request, client)
        if failed and lane_refusal:
            lane_notices.notify_add_refusal(request, refusal, client=client)
        return
    if status == "pending" and operation_id is None:
        if _is_create_conflict(result):
            if not sibling_checked:
                try:
                    sibling = _identical_assignment_sibling(request)
                except Exception as error:
                    # The lookup is an optimization on an already-ambiguous path: a
                    # throttled query must not escape approve() (a lazy-listener
                    # retry would re-invoke it) -- fall through to today's render.
                    logger.error(
                        "Conflict sibling lookup failed for request %s (category=sibling_lookup_exception, exception_class=%s)",
                        request_id,
                        type(error).__name__,
                    )
                    sibling = None
            if sibling is not None:
                _supersede_identical_assignment(
                    request,
                    sibling,
                    approver_id=approver_id,
                    attempt_id=attempt_id,
                    client=client,
                    presenter=presenter,
                )
                return
        presenter.render_status(request)
        return

    target = "granted" if status == "success" else "grant_pending"
    verification = None
    # `not request.grant_expiry_due_at` mirrors the reconciliation handler:
    # an already-expired grant is on its way to being revoked, so verifying it
    # burns a cross-account call on the latency-critical path and could demote
    # it into the 60s reconcile loop for a DM that is never sent.
    if (
        target == "granted"
        and operation_id
        and not request.grant_expiry_due_at
        and verification_enabled(request.cloud_provider)
    ):
        # The provider confirmed synchronously, so there is no reconciliation
        # cycle to hang the check on. If the assignment is not actually listed
        # on the account, demote into the pending loop rather than telling the
        # requester they have access: the loop re-checks with backoff and
        # raises the same operator alert if it never lands. Verification that
        # could not run (None) deliberately leaves the grant alone.
        verification = verify_provider_assignment(request, provider)
        if verification is False:
            logger.error(
                "Synchronous grant is not listed on the account; reconciling (request_id=%s)",
                request_id,
            )
            target = "grant_pending"
    try:
        transitioned, reconciled = _reconcile_provider_transition(
            request_id,
            attempt_id,
            target,
            operation_id=operation_id,
            grant_started_at=request.grant_started_at,
            scheduler_arn=request.scheduler_arn,
            expires_at=request.expires_at,
            request=request,
            email_unverified=_email_unverified(result),
            lane_member=_lane_member(result),
            client=client,
        )
    except OffboardedSinceApproval:
        _abandon_offboarded_approval(request_id, approver_id, client, presenter)
        return
    if not transitioned:
        refresh_and_render(request_id, presenter)
        return
    if _lane_member(result):
        lane_notices.notify_member_differs(request, _lane_member(result), client=client)
    if target == "grant_pending":
        pending_request = reconciled or request
        pending_request.status = "grant_pending"
        pending_request.provider_operation_id = operation_id
        try:
            enqueue_grant_reconciliation(request_id, expected_generation=0)
        except Exception as error:
            logger.error(
                "Could not enqueue grant reconciliation (category=enqueue_exception, exception_class=%s)",
                type(error).__name__,
            )
            notify_reconciliation_operators(client, reason="enqueue_failed")
        presenter.render_status(pending_request)
        return

    granted_request = reconciled or request
    granted_request.status = "granted"
    granted_request.approver_id = approver_id
    finalize_approval(
        granted_request,
        approver_id,
        client,
        presenter,
        actor_type=actor_type,
        actor=actor,
        verified=verification,
        email_unverified=_email_unverified(result),
    )


def _auto_approve_enabled() -> bool:
    """Return True only when the global auto-approve toggle is explicitly enabled."""
    return core_config.auto_approve_enabled()


#: request_ids whose last auto_approve authorized the grant, ran the engine and
#: left the row non-effective. route_approval consumes it to label the manual
#: fallback. A side channel (not a new return type) because auto_approve is an
#: injection seam whose bool contract and call shape tests pin.
_ENGINE_INCOMPLETE = threading.local()

#: What the fallback may truthfully tell an admin, by the row's state
#: (read off ``dynamo.claim_request_processing``): a ``processing`` row is
#: re-claimed only after its lease; a ``failed`` row with no schedule at once;
#: a ``failed`` row whose schedule was kept never.
ENGINE_INCOMPLETE_STATES = ("processing", "failed_retry_now", "failed_schedule_kept")


def _mark_engine_incomplete(request_id: str, state: str) -> None:
    marked = getattr(_ENGINE_INCOMPLETE, "ids", None)
    if marked is None:
        marked = _ENGINE_INCOMPLETE.ids = {}
    marked[request_id] = state


def take_engine_incomplete(request_id: str) -> str | None:
    """The incomplete state recorded by the last ``auto_approve`` for this
    request (one of ``ENGINE_INCOMPLETE_STATES``), or None; consumes it."""
    marked = getattr(_ENGINE_INCOMPLETE, "ids", None)
    if not marked:
        return None
    return marked.pop(request_id, None)


def auto_approve(client, request_id: str) -> bool:
    """Run the grant engine automatically when global auto-approve is enabled.

    On success the requester is DM'd by the engine (``finalize_approval``). The
    engine runs under the system approver identity with a null presenter: there is
    no source message to update and no human actor to notify.

    Returns True when the reloaded request is in ``AUTO_APPROVE_EFFECTIVE_STATUSES``
    -- the engine (or its reconciliation loop) owns the outcome; see that constant's
    comment for the full rationale, including why this is broader than terminal
    "approved". The caller falls back to the manual Approve/Deny message only on False.
    """
    take_engine_incomplete(request_id)  # a stale marker must never be read as this run's
    # THE SINGLE ENFORCEMENT GATE, reading the decision the submission seam
    # already WROTE (services/submission_delivery._resolve_submission_snapshot).
    #
    # It used to re-derive from the global toggle alone, which is the two-gate
    # bug: with a per-policy auto_approve=True and the toggle OFF, the decision
    # layer posted the buttonless "Auto-Approved" channel notice while this
    # gate refused to grant, so route_approval ALSO posted the Approve/Deny
    # fallback -- two messages, no access. Reading the persisted mode makes the
    # decision single-sourced by construction rather than by two derivations
    # that happen to agree.
    #
    # ABSENT approval_mode falls back to the toggle, and that fallback is what
    # lets this ship dark: every row already in the table, and every row
    # written by an older image during a rolling deploy, has no mode and keeps
    # behaving exactly as it does today.
    try:
        request = get_access_request(request_id, consistent=True)
    except Exception:
        logger.error(
            "Auto-approve could not load request %s to read its approval mode",
            request_id,
            exc_info=True,
        )
        return False
    if request is None:
        logger.warning("Auto-approve found no request %s", request_id)
        return False

    # THE GITHUB BOUNDARY on the auto-approve seam.
    #
    # The global auto_approve toggle is PROTECTED STORAGE, not a wire field:
    # core_config.auto_approve_enabled() reads it from the config table and
    # fails closed on any exception, and no request payload can set it.
    # ``core.requests.route_approval``'s ``_auto_approve`` parameter is a
    # test-injection seam, not a public input. So this guard is not closing
    # a caller-controlled hole -- it is making the refusal independent of
    # whether the earlier doors held.
    #
    # It returns False rather than raising for the same reason the engine
    # notifies rather than raising: route_approval treats False as "the
    # engine did not take the outcome" and posts the manual Approve/Deny
    # fallback, which for a github row is itself refused by the engine
    # guard. A raise here would escape into the lazy listener whose retry
    # is the durability mechanism for genuine transients.
    if is_github_provider(getattr(request, "cloud_provider", None)):
        logger.error(
            "Refusing to auto-approve request %s: GitHub grants are issued by the GitHub authority",
            request_id,
        )
        return False

    # Deployment policy may have tightened since the delivery snapshot.
    if requires_manual_review(request.permission, request.account_id, request.requested_duration_hours):
        return False

    if request.approval_mode is None:
        if not _auto_approve_enabled():
            return False
    elif not _mode_authorizes_grant(request.approval_mode):
        logger.info(
            "Auto-approve declined for request %s (approval_mode=%s)",
            request_id,
            request.approval_mode,
        )
        return False

    try:
        approve(
            request_id=request_id,
            approver_id=SYSTEM_APPROVER_ID,
            client=client,
            presenter=NULL_PRESENTER,
            source="auto_approve",
        )
    except Exception:
        logger.error(
            "Auto-approve grant engine raised for request %s",
            request_id,
            exc_info=True,
        )
        return False

    try:
        current = get_access_request(request_id, consistent=True)
    except Exception:
        logger.warning(
            "Auto-approve could not reload request %s to confirm outcome",
            request_id,
            exc_info=True,
        )
        return False
    if current is None:
        return False
    if current.status in AUTO_APPROVE_EFFECTIVE_STATUSES:
        return True
    # Removed because the requester was offboarded mid-approval: nothing is left for a human to decide.
    if current.status == "revoked":
        return True
    # A superseded duplicate is settled: its sibling owns the assignment, so no
    # human is asked. A plain `failed` still falls back.
    if current.status == "failed" and bool(getattr(current, "superseded_by_request_id", None)):
        return True
    if current.status in ("processing", "failed"):
        # The engine claimed the row (still pending would mean it never did)
        # and could not finish: the fallback must not read as a request that
        # is waiting on a decision.
        if current.status == "processing":
            state = "processing"
        elif current.scheduler_arn:
            state = "failed_schedule_kept"
        else:
            state = "failed_retry_now"
        _mark_engine_incomplete(request_id, state)
    return False


def _report_denial_state(request_id: str, actor_id: str, presenter) -> None:
    current = refresh_and_render(request_id, presenter)
    if current is None:
        message = "This request could not be denied. Please review its current state."
    else:
        message = f"This request was not denied; its current state is {current.status}."
    presenter.notify_actor(actor_id, message)


def deny(
    *,
    request_id: str,
    approver_id: str,
    reason: str,
    client,
    presenter=NULL_PRESENTER,
    source: str = "slack",
    actor_type: str | None = None,
    actor: str | None = None,
) -> None:
    """Deny ``request_id`` on behalf of an already-authorized approver.

    Authorization is the caller's responsibility, mirroring ``approve``. Deny
    authorizes on ``is_admin`` alone -- there is deliberately no system-actor
    bypass, because nothing in the product denies on the sentinel's behalf.

    ``source`` records which surface drove this *denial action* (a distinct
    concept from ``AccessRequest.source``, which records the *request's*
    origin and is persisted by ``core.requests``). This action source is
    logged on the claim path and nothing else.

    ``approver_id`` vs ``actor``: same split as ``approve`` -- ``approver_id``
    is stored/displayed, ``actor`` (when given) overrides only the audit row.
    See ``approve``'s docstring for the full rationale.

    Raises ``ValueError`` when ``reason`` is empty or exceeds
    ``DENIAL_REASON_MAX_LENGTH``. The Slack adapter validates the same rule
    while parsing, so this is the engine's own guard for headless callers.
    """
    assert isinstance(approver_id, str) and approver_id, "approver_id is required"

    reason = reason.strip() if isinstance(reason, str) else ""
    if not reason or len(reason) > DENIAL_REASON_MAX_LENGTH:
        raise ValueError("denial reason length is invalid")

    try:
        request = get_access_request(request_id, consistent=True)
    except Exception as error:
        logger.error(
            "Denial request load failed for %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        _report_denial_state(request_id, approver_id, presenter)
        return

    if request is None:
        logger.error("Denial request %s not found", request_id)
        presenter.notify_actor(
            approver_id,
            "This access request could not be found.",
        )
        return

    denial_attempt_id = str(uuid4())
    logger.info("Claiming denial for request %s (source=%s)", request_id, source)
    try:
        denied = deny_access_request(
            request_id,
            approver_id=approver_id,
            denial_attempt_id=denial_attempt_id,
            denial_reason=reason,
        )
    except Exception as error:
        logger.error(
            "Denial write response was ambiguous for request %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        try:
            current = get_access_request(request_id, consistent=True)
        except Exception as read_error:
            logger.error(
                "Denial reconciliation failed for request %s (exception_class=%s)",
                request_id,
                type(read_error).__name__,
            )
            current = None

        owned_commit = bool(
            current is not None and current.status == "denied" and current.denial_attempt_id == denial_attempt_id
        )
        if not owned_commit:
            if current is not None:
                presenter.render_status(current)
                presenter.notify_actor(
                    approver_id,
                    f"This request was not denied; its current state is {current.status}.",
                )
            else:
                presenter.notify_actor(
                    approver_id,
                    "This request could not be denied and needs manual review.",
                )
            return

        denied = True
        request = current
        persisted_reason = current.denial_reason
        if isinstance(persisted_reason, str) and persisted_reason:
            reason = persisted_reason

    if not denied:
        logger.info("Denial request %s changed before it could be claimed", request_id)
        _report_denial_state(request_id, approver_id, presenter)
        return

    request.status = "denied"
    request.approver_id = approver_id
    request.denial_attempt_id = denial_attempt_id
    request.denial_reason = reason

    # One site covers both routes to here: the clean conditional write, and the
    # ambiguous-write path above that re-read the row and proved this attempt
    # owns the commit (and refreshed ``reason`` from what was persisted). Both
    # are confirmed transitions; the lost-claim path returns before this.
    _emit_denial_audit(request, approver_id, source, reason, actor_type, actor)

    account_name = "requested account"
    try:
        account = get_account(request.account_id, consistent=True)
        if isinstance(account, dict) and account.get("account_id") == request.account_id:
            configured_name = account.get("account_name")
            if isinstance(configured_name, str) and configured_name.strip():
                account_name = configured_name
    except Exception as error:
        logger.error(
            "Account lookup failed for denied request %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )

    try:
        send_request_result(
            client,
            slack_user_id=request.slack_user_id,
            status="denied",
            account_name=account_name,
            permission=request.permission,
            cloud_provider=request.cloud_provider,
            account_id=request.account_id,
            denial_reason=reason,
        )
    except Exception as error:
        logger.error(
            "Requester notification failed for denied request %s (exception_class=%s)",
            request_id,
            type(error).__name__,
        )

    presenter.show_resolved("denied", approver_id)
    _sync_copies(presenter, request)


# ---------------------------------------------------------------------------
# Raising wrappers for headless (web/API) callers
# ---------------------------------------------------------------------------
#
# WHY THESE EXIST. ``approve`` and ``deny`` above are Slack-shaped: they return
# ``None`` unconditionally and report every failure -- request-not-found, load
# failure, wrong status -- by calling the presenter and returning. That is
# correct for a Slack button (the human sees a message), but with
# ``NULL_PRESENTER``, which a headless caller MUST use because there is no
# Slack surface to update, those failures become completely silent. An HTTP
# route calling the engine directly would answer 200 for a nonexistent request
# and 200 for an already-denied one.
#
# These wrappers make the same transitions raise instead. They live HERE, in
# core, and not in the API layer, because "which statuses permit this
# transition" is a business rule; deciding it in ``src/api/`` would put
# lifecycle logic outside core (Global Constraint 1) and is caught by
# ``tests/api/test_api_layering.py``.
#
# The Slack path is UNTOUCHED: ``src/handlers/actions.py`` keeps calling
# ``approve``/``deny`` directly with a real presenter, and their behavior above
# is unchanged. These are purely additive.

#: Statuses from which ``approve`` will actually act. Read off the engine:
#: ``pending``/``failed`` are fresh attempts and ``processing`` is a lease
#: reclaim; anything else falls through to ``presenter.render_status`` and
#: returns.
APPROVE_ACTIONABLE_STATUSES = ("pending", "failed", "processing")

#: Statuses where ``approve`` legitimately RESUMES an in-flight grant rather
#: than starting one -- ``granted``/``finalizing`` re-enter
#: ``finalize_approval`` and ``grant_pending`` re-enters
#: ``process_grant_pending``. These are valid resume paths, not errors, so the
#: wrapper must not raise on them.
APPROVE_RESUMABLE_STATUSES = ("granted", "finalizing", "grant_pending")

#: Reloaded statuses meaning an ``auto_approve`` call took effect and the grant
#: engine -- or, for async providers like AWS, ``grant_reconciliation.py`` --
#: now owns the outcome, so no human needs the manual Approve/Deny message.
#: This is the single source of truth for that semantics; docstrings elsewhere
#: point here instead of repeating it. ``"approved"`` is terminal success; the
#: :data:`APPROVE_RESUMABLE_STATUSES` members are the engine-owned in-flight
#: states (``grant_pending`` = an async provider accepted the request and
#: reconciliation owns it from here). ``"processing"`` is deliberately
#: EXCLUDED even though it is also in-flight: nothing enqueues reconciliation
#: for it, and ``approve()`` treats it as re-claimable alongside the rest of
#: :data:`APPROVE_ACTIONABLE_STATUSES` (a fresh attempt, not a hand-off) -- an
#: auto-approve call that aborts leaving the row there has no owner and must
#: fall back to the manual message. A LATER definitive failure (reconciliation
#: marks the row ``"failed"`` after this already returned True) is recovered
#: by reconciliation's own ops alert, not by the manual Slack fallback.
#:
#: One status outside this set is ALSO settled: ``"failed"`` carrying
#: ``superseded_by_request_id`` -- a duplicate closed because an identical
#: request owns the assignment (see ``_supersede_identical_assignment``).
#: ``auto_approve`` checks that marker separately; a plain ``"failed"`` is not
#: settled and still falls back to the manual message.
AUTO_APPROVE_EFFECTIVE_STATUSES = frozenset(APPROVE_RESUMABLE_STATUSES) | {"approved"}

#: The full set ``approve_for_actor`` accepts.
APPROVE_PERMITTED_STATUSES = APPROVE_ACTIONABLE_STATUSES + APPROVE_RESUMABLE_STATUSES

#: Statuses from which a denial can actually be claimed. This is NOT a taste
#: judgement -- it is read directly off the conditional write that performs the
#: denial, ``src.services.dynamo.deny_access_request``, whose
#: ``ConditionExpression`` is ``#status IN (:pending, :failed)``. ``deny``
#: itself has no status gate; it just attempts that write and reports failure
#: through the presenter. Permitting any status the conditional would refuse
#: would reopen the very silent-success hole these wrappers close, so the gate
#: is exactly the conditional's own set: an already-``granted``/``revoked``/
#: ``expired`` request is not deniable, and neither is a ``processing`` one
#: (its lease is held) nor an ``initializing`` one (still mid-submission).
DENY_PERMITTED_STATUSES = ("pending", "failed")


def _load_or_raise(request_id: str):
    """Strongly-consistent load, or ``NotFound``.

    Uses the same loader and the same ``consistent=True`` the engines use, so
    the wrapper's pre-check cannot disagree with what the engine reads a
    moment later for any reason other than a genuine concurrent write.
    """
    request = get_access_request(request_id, consistent=True)
    if request is None:
        raise NotFound(f"Request {request_id} was not found")
    return request


def approve_for_actor(
    *,
    request_id: str,
    approver_id: str,
    client,
    source: str = "web",
    actor_type: str | None = None,
    actor: str | None = None,
    presenter=NULL_PRESENTER,
    forbid_self_approval_by: str | None = None,
):
    """``approve`` for a headless caller: raises instead of going silent.

    Raises ``NotFound`` when the request does not exist and ``InvalidState``
    (carrying ``current_status``) when its status does not permit approval.
    Otherwise delegates to :func:`approve` unchanged and returns the record as
    re-read afterwards, so the caller can serialize the resulting status
    rather than the pre-call one.

    Authorization remains the caller's responsibility, exactly as for
    :func:`approve`. ``actor`` is forwarded unchanged -- see :func:`approve`'s
    docstring for the ``approver_id`` vs ``actor`` split.

    ``forbid_self_approval_by`` is the email of an approver who may not approve their own request
    (someone admitted by a console role). When it is not ``None``, ``SelfApproval`` is raised if it
    matches the requester's email, or if either of the two is blank.
    """
    request = _load_or_raise(request_id)
    # The RAISING form of the engine's presenter-shaped github guard above.
    # This wrapper's whole contract is "raises instead of going silent", so
    # the boundary must be re-expressed here rather than inherited: the
    # engine would notify the caller's presenter and return, and the API caller
    # would read HTTP 200 / status "pending" as success.
    #
    # Checked BEFORE the status gate so the answer is the same whatever
    # state a stray github row is in -- a status-dependent boundary is not
    # a boundary.
    refuse_github_request(request, detail=f"(request_id={request_id})")
    # Before any status check, so the answer is the same whatever state the row is in.
    if forbid_self_approval_by is not None:
        approver = forbid_self_approval_by.strip().casefold()
        requester = (request.user_email or "").strip().casefold()
        if not approver or not requester or approver == requester:
            raise SelfApproval("You cannot approve your own request.")
    if request.status not in APPROVE_PERMITTED_STATUSES:
        raise InvalidState(
            f"Request {request_id} is {request.status} and cannot be approved",
            current_status=request.status,
        )
    if request.status in APPROVE_ACTIONABLE_STATUSES:
        require_provider_enabled(request.cloud_provider, OP_APPROVE)
        # The sandbox gate, raised. ``approve`` refuses a pool account by
        # notifying the (silent) presenter and returning, so a headless caller
        # would read HTTP 200 / status "pending" as success -- and a throttled
        # read the same. PolicyViolation maps to 422 and Transient to 503; both
        # are CoreErrors the callers already audit as request.approve_failed.
        # Nothing durable has been written yet. ``approve`` re-checks it.
        lease_id = require_sandbox_access_allowed(request.cloud_provider, request.account_id)
        # A request already bound to another lease: ``approve`` refuses it too, but
        # through the silent presenter, so raise it here as well (nothing written).
        stamped_lease_id = getattr(request, "sandbox_lease_id", None)
        if stamped_lease_id is not None and lease_id != stamped_lease_id:
            raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
    # The access-rules re-check, raised rather than notified. ``approve``
    # refuses a rules-denied request by notifying the presenter and returning,
    # which is right for the Slack click path but would leave a headless
    # caller reading HTTP 200 / status "pending" as success -- an agent could
    # retry forever. This wrapper promises "raises instead of going silent",
    # so it pre-checks the same condition here, exactly as it pre-checks the
    # status above.
    # Wrapped for the same reason the identical read inside ``approve`` is:
    # this reads the ruleset document (and possibly SCIM/group rows), and an
    # uncaught error would surface as an unhandled 500 on the web route, which
    # catches only CoreError. Wrapping it inside ``approve`` alone was not
    # enough -- this pre-check runs BEFORE delegating, so a blip escapes HERE
    # and never reaches the wrapped call one frame down.
    #
    # ``Transient`` (code "transient" -> HTTP 503), not ``InvalidState`` (409):
    # we did not determine that the request IS denied, only that we could not
    # tell, so the honest answer is "retry", not "this request is in the wrong
    # state". Nothing durable has been written at this point, satisfying
    # Transient's leave-durable-state-untouched contract.
    #
    # RAISES rather than notify-and-return, which is where this diverges from
    # ``approve``: that path serves the Slack click and can tell a human to
    # retry, while this wrapper's whole contract is "raises instead of going
    # silent" for a headless caller. Fails CLOSED either way -- an unreadable
    # ruleset must never fall through to ``approve``.
    try:
        recheck = evaluate_request(request.user_email, request.cloud_provider, request.account_id, request.permission)
    except Exception as error:
        logger.error(
            "Could not re-evaluate the access rules; refusing approval (request_id=%s exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        raise Transient(
            "Could not verify this request against the access rules. Please retry.",
            reason_code="rules_recheck_failed",
        ) from error
    if recheck.action == "deny":
        raise InvalidState(
            "The access rules deny this request, so it cannot be approved",
            current_status=request.status,
        )

    approve(
        request_id=request_id,
        approver_id=approver_id,
        client=client,
        presenter=presenter,
        source=source,
        actor_type=actor_type,
        actor=actor,
    )
    return _load_or_raise(request_id)


def deny_for_actor(
    *,
    request_id: str,
    approver_id: str,
    reason: str,
    client,
    source: str = "web",
    actor_type: str | None = None,
    actor: str | None = None,
    presenter=NULL_PRESENTER,
):
    """``deny`` for a headless caller: raises instead of going silent.

    Raises ``NotFound`` when the request does not exist and ``InvalidState``
    when its status is outside :data:`DENY_PERMITTED_STATUSES`. ``ValueError``
    from the engine's own blank/oversize reason guard is deliberately NOT
    caught -- the caller validates the reason before reaching core.

    The status check happens TWICE, and both are necessary. The pre-check
    turns the common case (denying something already resolved) into a clean
    ``InvalidState`` without attempting a write. The post-check exists because
    the pre-check is inherently racy: between the read and the conditional
    write, another actor can move the row, at which point the conditional
    refuses, ``deny`` reports through the presenter and returns normally, and
    without a re-read the caller would be told the denial succeeded. So the
    record is re-read afterwards and anything other than ``denied`` is raised
    as ``InvalidState``.

    ``actor`` is forwarded unchanged -- see :func:`approve`'s docstring for
    the ``approver_id`` vs ``actor`` split.
    """
    request = _load_or_raise(request_id)
    if request.status not in DENY_PERMITTED_STATUSES:
        raise InvalidState(
            f"Request {request_id} is {request.status} and cannot be denied",
            current_status=request.status,
        )

    deny(
        request_id=request_id,
        approver_id=approver_id,
        reason=reason,
        client=client,
        presenter=presenter,
        source=source,
        actor_type=actor_type,
        actor=actor,
    )

    resolved = _load_or_raise(request_id)
    if resolved.status != "denied":
        raise InvalidState(
            f"Request {request_id} was not denied; it is {resolved.status}",
            current_status=resolved.status,
        )
    return resolved
