import json
import logging
import os
import re
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Literal

# Imported for its module-attribute identity, not for use in this file:
# tests patch "src.app_revoke.get_config" to assert the revoke path never
# loads full config. Removing it (e.g. an automated unused-import fix) breaks
# those patch targets with AttributeError.
from src.config import get_config  # noqa: F401
from src.core.grants import _provider_snapshot_kwargs as _request_snapshot_kwargs
from src.core.grant_coverage import (
    Coverage,
    CoverageTruncated,
    classify_coverage,
    find_covering_grant,
    transient_identical_sibling,
)
from src.core import agent_session_expiry, continuous_hold
from src.core.grants import emit_access_ended
from src.core.manifest import EntrypointManifest
from src.core.provider_catalog import shares_membership
from src.services.direct_assignment import REQUIRED as DIRECT_ASSIGNMENT_REQUIRED
from src.core.lanes import is_lane_provider
from src.core.provider_catalog import get as get_provider_entry
from src.core import sandbox_gate
from src.core.audit import SYSTEM_ACTOR
from src.core.errors import Transient
from src.core.readiness import READINESS_ACTION, readiness
from src.core.flags import is_enabled
from src.core.sandbox import dispatch, events, lifecycle, work, work_hook
from src.core.sandbox.ownership import IN_FLIGHT, SETTLED
from src.services.dynamo import (
    EXPIRY_CLOSED_STATUSES,
    ensure_legacy_schedule_name,
    claim_expiry_attempt,
    claim_sweep_redrive,
    expire_request_for_matching_schedule,
    get_access_request,
    mark_expiry_failed,
    mark_expiry_status_alert,
    mark_grant_expiry_due,
    mark_retire_requested,
    mark_invariant_alerted,
)
from src.services.grant_invariants import SweepDeps, auto_expire, load_rows, run_sweep
from src.services.scheduler import create_one_shot_schedule, revocation_schedule_exists
from src.services.grant_reconciliation import (
    alert_queue_failure_once,
    enqueue_grant_reconciliation,
    notify_reconciliation_operators,
    verification_enabled,
)
from src.services.providers import get_provider
from src.services.providers.aws import DELETION_PENDING
from src.services import (
    lane_hold_drill,
    lane_drift,
    lane_cleanup,
    lane_deprovision,
    azure_drift,  # noqa: F401 (registers Azure tenant drift runners)
    gcp_drift,  # noqa: F401 (registers the gcp lane drift runner)
    gcp_end,  # noqa: F401 (registers the gcp end handler)
    lane_end,
    oci_drift,  # noqa: F401 (registers the oci lane adapter)
    sandbox_lease_store,
)
from src.services.sandbox_sweep import run_convergence
from src.security.log_token_guard import install_token_namespace_guard
from src.services.scim_deprovision import (
    ALARM_TOKEN_EXTRA,
    DEPROVISION_LOST_EVENT,
    SCIM_DEPROVISION_ACTION,
    process_scim_deprovision,
)
from src.services.slack_client import get_slack_client as _get_slack_client
from src.services.sync import sync_accounts_for_all_providers, sync_slack_users

# Mirrors src/api/handler.py. basicConfig() alone is not enough here: it is a
# no-op whenever root already has a handler, which is exactly awslambdaric's
# bootstrap -- it attaches its own handler (for the CloudWatch request-id
# prefix) before this module ever imports, typically at WARNING. Without the
# explicit setLevel below, every logger.info(...) in this module is silently
# dropped, which is how a live revoke could run to completion (or FAIL) while
# CloudWatch showed nothing but START/END/REPORT. pytest's caplog forces
# levels and therefore masks this entirely -- see tests/test_app_revoke_logging.py,
# which reproduces the awslambdaric condition instead of trusting caplog.
logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)
# The lost-event metric filter reads this log group: see src/security/log_token_guard.py.
install_token_namespace_guard()

logger = logging.getLogger(__name__)

# core.grants and core.approvals may not import work.py (its env reads pin which Lambdas enqueue); the
# entrypoints that really enqueue register it for them.
work_hook.register(work.enqueue, work.queue_enabled)
# The consumer forwards a lease message that arrived in lease#<id> once the lease has an account (dispatch).
work_hook.register_forwarder(work.forward_if_assigned)

#: The scheduled AWS sandbox convergence pass (src.services.sandbox_sweep).
SANDBOX_IDLE_CHECK_ACTION = "sandbox_idle_check"
#: An operator's direct invoke that ONLY enqueues ``sandbox_operator_resolve`` on the lease's group (R5-6). It is
#: not a work action: the work itself runs in the queue consumer, in the group that owns it.
SANDBOX_OPERATOR_RESOLVE_ENQUEUE_ACTION = "sandbox_operator_resolve_enqueue"

# _get_slack_client is now a thin re-export of src.services.slack_client.get_slack_client
# (promoted so src.services.sync can share the same SSM read without duplicating it).
# Kept as a module-level name here -- rather than inlined at each call site -- because
# existing tests patch "src.app_revoke._get_slack_client".


def _provider_snapshot_kwargs(event: dict, request) -> dict:
    event_principal_id = event.get("provider_principal_id")
    event_permission_id = event.get("provider_permission_id")
    if (
        isinstance(event_principal_id, str)
        and event_principal_id
        and isinstance(event_permission_id, str)
        and event_permission_id
    ):
        return {
            "provider_principal_id": event_principal_id,
            "provider_permission_id": event_permission_id,
        }
    request_principal_id = getattr(request, "provider_principal_id", None)
    request_permission_id = getattr(request, "provider_permission_id", None)
    if (
        isinstance(request_principal_id, str)
        and request_principal_id
        and isinstance(request_permission_id, str)
        and request_permission_id
    ):
        return {
            "provider_principal_id": request_principal_id,
            "provider_permission_id": request_permission_id,
        }
    return {}


def _kept_schedule_failed_row(row) -> bool:
    return row is not None and row.status == "failed" and shares_membership(row.cloud_provider)


def _covering_grant(
    event: dict,
    request_before,
    *,
    request_id,
    user_email,
    account_id,
    role_name,
    cloud_provider,
    fail_closed=False,
    hold_on_truncation=False,
):
    """The later approved grant that still needs this assignment, or None to delete as before."""
    snapshot = _provider_snapshot_kwargs(event, request_before)
    expires_at = event.get("expires_at")
    if not isinstance(expires_at, str) or not expires_at:
        expires_at = getattr(request_before, "expires_at", None)
    try:
        return find_covering_grant(
            request_id=request_id,
            user_email=user_email,
            account_id=account_id,
            permission=role_name,
            cloud_provider=cloud_provider,
            expires_at=expires_at,
            provider_principal_id=snapshot.get("provider_principal_id"),
            provider_permission_id=snapshot.get("provider_permission_id"),
            raise_on_truncation=hold_on_truncation,
        )
    except CoverageTruncated:
        raise
    except Exception as error:
        if fail_closed:
            raise
        logger.error(
            "Coverage check failed; revoking as before (request_id=%s, exception_class=%s)",
            request_id,
            type(error).__name__,
        )
        return None


class _StaleScheduleEvent(Exception):
    """Internal: the schedule event no longer matches the row, so no retire marker is written for it."""


class _PoolCheckUnreadable(Transient):
    """The pool check failed with the queue enabled; the durable retry and the alert are already done."""


#: How a scheduled expiry whose pool check was unreadable is recorded on the row (ruling R5-20). The marked-row
#: retry replays it: ``source="scheduler"`` is a revoke-only source, the reason is the bare phrase.
_UNREADABLE_POOL_RETIRE = {
    "actor": SYSTEM_ACTOR,
    "actor_type": "system",
    "source": "scheduler",
    "reason": "expired",
    "final_status": "expired",
}


def _record_unreadable_pool_check(
    request_id: str, account_id: str, error: Exception, *, stale_event: bool = False
) -> None:
    """Make the retry of an expiry whose pool check could not be read DURABLE, then alert once (R5-20).

    The one-shot schedule invokes this function asynchronously, so Lambda's own async retry (two retries, about
    1 and 2 minutes apart: roughly three minutes in all) is the whole retry budget a plain re-raise relies on;
    EventBridge Scheduler's default RetryPolicy (185 attempts / 24 h) only covers failing to deliver the event,
    and ``create_revocation_schedule`` sets none of its own. Without a marker an expiry could therefore be
    dropped when the accounts table stays unreadable for a few minutes. The R5-12 marker is the retry that
    does not depend on the schedule: the marked-row walk (Task 5b's convergence, every 15 minutes) replays it
    through ``core.sandbox.retire.retire_marked_row``, a plain revoke for a non-pool account and the ownership
    path for a pool row. Nothing here deletes anything: this account is not known to be a pool account.
    """
    logger.error(
        "Pool check unreadable during a scheduled expiry; marking the row for retry (account_id=%s, "
        "exception_class=%s)",
        account_id,
        type(error).__name__,
    )
    try:
        if stale_event:
            # A superseded schedule (the row was extended or re-capped since): the marker carries no schedule
            # identity, so writing it would retire the row at a time that is no longer its expiry.
            raise _StaleScheduleEvent
        mark_retire_requested(
            request_id,
            expected_statuses=tuple(sorted(SETTLED | IN_FLIGHT)),
            requested_at=datetime.now(timezone.utc).isoformat(),
            requested_by=_UNREADABLE_POOL_RETIRE["actor"],
            actor_type=_UNREADABLE_POOL_RETIRE["actor_type"],
            reason=_UNREADABLE_POOL_RETIRE["reason"],
            source=_UNREADABLE_POOL_RETIRE["source"],
            final_status=_UNREADABLE_POOL_RETIRE["final_status"],
        )
    except _StaleScheduleEvent:
        logger.warning("Not marking a row for a superseded schedule event (account_id=%s)", account_id)
    except Exception as marker_error:
        logger.error("Could not write the retire marker (exception_class=%s)", type(marker_error).__name__)
    alert_queue_failure_once(
        _get_slack_client(),
        request_id=request_id,
        account_id=account_id,
        error=error,
        what="scheduled expiry",
        detail=(
            f"The scheduled expiry of request {request_id} on account {account_id} could not be carried out: the "
            f"pool check could not be read ({type(error).__name__}), so it is not known whether this is a sandbox "
            "pool account. Nothing was deleted. The expiry is retried by the schedule and by the marked-row "
            "retry; check the account if it is still live past its expiry."
        ),
    )


def _queue_pool_row_retire(
    cloud_provider: str,
    account_id: str,
    request_id: str,
    duration_hours,
    *,
    stale_event: bool = False,
    schedule_name: str | None = None,
    expires_at: str | None = None,
) -> bool:
    """Queue the expiry of an AWS row on a sandbox pool account; True when it is the queue's now.

    False means "run the existing path": not an AWS pool account, or the queue is disabled. With the queue
    ENABLED an unreadable pool check (``Transient``), a failed enqueue (``Transient``) and an unregistered hook
    (``RuntimeError``) all propagate to the caller, which alerts once and fails the invocation so the schedule
    retries. It must NOT fall back to an inline delete: that would be an out-of-group, ownership-blind delete
    (ruling R5-17).

    The message ends the row ``expired`` (not ``revoked``) with the same DM phrase the inline path uses, and
    carries the schedule identity the event fired for when it has one, so the consumer can ack an event whose
    schedule was superseded without retiring the row (controller addition G).
    """
    if cloud_provider != sandbox_gate.SANDBOX_GATED_PROVIDER or not work_hook.queue_enabled():
        # Queue disabled: Plan 1's inline path, and no accounts-table read (R5-18).
        return False
    try:
        is_pool = sandbox_gate.is_sandbox_pool_account(account_id)
    except Transient as error:
        _record_unreadable_pool_check(request_id, account_id, error, stale_event=stale_event)
        raise _PoolCheckUnreadable(str(error), reason_code="sandbox_gate_unavailable") from error
    if not is_pool:
        return False
    return work_hook.enqueue_retire_request(
        request_id,
        account_id,
        actor=SYSTEM_ACTOR,
        actor_type="system",
        source="sandbox",
        reason=f"expired after {duration_hours} hours",
        final_status="expired",
        schedule_name=schedule_name,
        expires_at=expires_at,
    )


def _alert_queue_failure_once(request_id: str, account_id: str, error: Exception) -> None:
    """Log every failure; one ``sandbox_check_incomplete`` ops alert per request (shared with the reconciler).

    The invocation then fails and the scheduler retries it: each retry logs again but only the first alerts.
    """
    alert_queue_failure_once(
        _get_slack_client(),
        request_id=request_id,
        account_id=account_id,
        error=error,
        what="scheduled expiry",
        detail=(
            f"The scheduled expiry of request {request_id} on sandbox pool account {account_id} could not be "
            f"queued ({type(error).__name__}). Nothing was deleted inline; the schedule retries it and "
            "convergence closes the account at lease end."
        ),
    )


def _event_is_stale(request_before, schedule_name, expires_at) -> bool:
    """True when a fenced schedule event no longer matches the row it fired for (legacy events: unknown)."""
    if not (isinstance(schedule_name, str) and schedule_name and isinstance(expires_at, str) and expires_at):
        return False
    return request_before is None or not _matches_schedule(request_before, schedule_name, expires_at)


def _retry_would_exit_stale(request_before, schedule_name, expires_at) -> bool:
    """True when a retry of this fire is bound to hit the retry pre-check's silent "stale" exit.

    Mirrors that pre-check (row gone or unread, fence moved, row closed). Unfenced legacy events answer False:
    ``schedule_expiry_retry`` already refuses them and logs why.
    """
    if not (isinstance(schedule_name, str) and schedule_name and isinstance(expires_at, str) and expires_at):
        return False
    return _event_is_stale(request_before, schedule_name, expires_at) or request_before.status in EXPIRY_CLOSED_STATUSES


def _matches_schedule(request, schedule_name: str, expires_at: str) -> bool:
    return bool(request is not None and request.scheduler_name == schedule_name and request.expires_at == expires_at)


def _legacy_schedule_fence(
    request,
    *,
    request_id: str,
    account_id: str,
    user_email: str,
    role_name: str,
    cloud_provider: str,
) -> tuple[str, str] | None:
    if request is None or (
        request.request_id != request_id
        or request.account_id != account_id
        or request.user_email != user_email
        or request.permission != role_name
        or request.cloud_provider != cloud_provider
    ):
        return None

    expected_name = f"revoke-{request_id}"
    scheduler_arn = request.scheduler_arn
    if (
        not isinstance(scheduler_arn, str)
        or not scheduler_arn
        or scheduler_arn.rsplit("/", 1)[-1] != expected_name
        or request.scheduler_name not in (None, expected_name)
    ):
        return None
    expires_at = request.expires_at
    if not isinstance(expires_at, str) or not expires_at:
        return None
    try:
        timestamp = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return None
    return expected_name, expires_at


def _notify_enqueue_failure() -> None:
    try:
        notify_reconciliation_operators(
            _get_slack_client(),
            reason="enqueue_failed",
        )
    except Exception as error:
        logger.error(
            "Could not notify operators about expiry reconciliation (exception_class=%s)",
            type(error).__name__,
        )


#: Issue #46. The FIXED event the revoke_expiry_delete_failed metric filter
#: counts (infrastructure/terraform/alarms.tf). Renaming it mutes that alarm;
#: tests/terraform/test_revoke_expiry_failure_alarm.py pins both sides.
EXPIRY_DELETE_FAILED_EVENT = "cloud_access.revoke.expiry_delete_failed"
EXPIRY_VERIFY_CLOSE_FLAG = "revoke.expiry_verify_close"
EXPIRY_RETRY_FLAG = "revoke.expiry_retry"
#: ON: a truncated coverage walk holds the scheduled delete (retry or alert) instead of deleting.
COVERAGE_TRUNCATION_HOLDS_FLAG = "revoke.coverage_truncation_holds"
AGENT_SESSION_CLOSE_FLAG = "agent_sessions.close_expired"
COVERAGE_HOLD_EVENT = "cloud_access.revoke.coverage_hold"
EXPIRY_RETRY_DELAYS_SECONDS = (120, 600, 3600)
#: Declared here (not imported): the flag-registry scan only resolves module-level string constants.
AWS_CONFIRM_DELETION_FLAG = "revoke.aws_confirm_deletion"
#: Retry-event key carrying the AWS deletion RequestId of a still-pending delete (flag-gated; AWS only).
DELETION_REQUEST_ID_KEY = "aws_deletion_request_id"
#: The AWS RequestId shape (lowercase UUID), matched with fullmatch; anything else in the event is ignored.
_DELETION_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
EXPIRY_RETRY_SCHEDULED_EVENT = "cloud_access.revoke.expiry_delete_retry_scheduled"
EXPIRY_DELETE_RESOLVED_EVENT = "cloud_access.revoke.expiry_delete_resolved"
#: A sweep re-drive whose delete did not resolve. Not alarmed: the sweep's own D1 and overdue-open alarms page.
SWEEP_REDRIVE_FAILED_EVENT = "cloud_access.revoke.sweep_redrive_failed"
#: The FIXED event the revoke_expiry_status_write_failed metric filter counts (alarms.tf). Four exits of
#: run_scheduled_expiry return 500 without raising (so Lambda Errors never sees them); each logs this first.
#: tests/core/test_expiry_status_write_failed.py scans the function so a fifth exit cannot go silent.
EXPIRY_STATUS_WRITE_FAILED_EVENT = "cloud_access.revoke.expiry_status_write_failed"
# Task 4 (PR2a). The sweep is alert-only: it reads rows, writes only the per-kind dedupe mark, and never
# changes a row status or deletes an assignment.
SWEEP_ACTION = "sweep_grant_invariants"
# LIFE-11: the weekly continuous-hold report (read-only). Payload {action}, no request_id.
CONTINUOUS_HOLD_ACTION = "continuous_hold_report"
EXPIRY_SWEEP_FLAG = "revoke.expiry_sweep"
# Also needs EXPIRY_SWEEP_FLAG: the re-drive only ever runs inside a sweep tick.
EXPIRY_SWEEP_AUTO_FLAG = "revoke.expiry_sweep_auto_revoke"

_SAFE_ERROR_CODE = re.compile(r"[A-Za-z0-9_.]{1,64}")


def _safe_error_code(result) -> str | None:
    """The provider's machine error code, only if it cannot carry a body.

    Never ``result["error"]``: Tencent/Alicloud put ``str(e)`` there.
    """
    code = result.get("error_code") if isinstance(result, dict) else None
    return code if isinstance(code, str) and _SAFE_ERROR_CODE.fullmatch(code) else None


def _safe_exception_error_code(error) -> str | None:
    """Return only a safe machine code from an SDK exception, never its message."""
    response = getattr(error, "response", None)
    details = response.get("Error") if isinstance(response, dict) else None
    code = details.get("Code") if isinstance(details, dict) else None
    return code if isinstance(code, str) and _SAFE_ERROR_CODE.fullmatch(code) else None


def expiry_retry_schedule_name(request_id: str, attempt: int) -> str:
    name = f"expiry-retry-{request_id}-a{attempt}"
    if len(name) > 64 or not re.fullmatch(r"[0-9a-zA-Z-_.]+", name):
        raise ValueError("invalid expiry retry schedule name")
    return name


def _retry_target_arn(context) -> str | None:
    arn = getattr(context, "invoked_function_arn", None)
    return arn if isinstance(arn, str) and arn.endswith(":live") else None


def _absent_after_failed_delete(
    *, provider, cloud_provider: str, account_id: str, event: dict, request_before, result
) -> str | None:
    """Verify a failed AWS-family expiry delete before deciding it is unresolved."""
    try:
        if get_provider_entry(cloud_provider).family != "aws" or not is_enabled(EXPIRY_VERIFY_CLOSE_FLAG):
            return None
        if not verification_enabled(cloud_provider):
            return None
        snapshot = _provider_snapshot_kwargs(event, request_before)
        principal_id = snapshot.get("provider_principal_id")
        permission_id = snapshot.get("provider_permission_id")
        if not principal_id or not permission_id:
            return None
        verification = provider.verify_role_assignment(
            account_id=account_id,
            provider_principal_id=principal_id,
            provider_permission_id=permission_id,
        )
        # Only an exact False closes: None means we could not establish absence.
        if verification == {"verified": False}:
            return "verified_absent"
    except Exception as error:
        logger.warning(
            "cloud_access.revoke.expiry_verify_unavailable provider=%s account_id=%s exception_class=%s error_code=%s",
            cloud_provider,
            account_id,
            type(error).__name__,
            _safe_error_code(result),
        )
        return None
    return None


def _record_expiry_failed(
    *,
    request_id: str,
    cloud_provider: str,
    account_id: str,
    role_name: str,
    expires_at: str | None,
    trigger: str,
    error_code: str | None,
    exception_class: str | None,
) -> None:
    """Leave one durable grant.expire_failed audit row per (row, expiry). Never raises.

    The conditional mark is what makes it once: it returns False for a repeat. With no expires_at (a legacy event)
    or an unreadable mark the row is emitted anyway, because a duplicate is better than none. Safe error codes only,
    never provider prose and never an email.
    """
    try:
        if expires_at:
            try:
                if not mark_expiry_failed(
                    request_id, expires_at=expires_at, failed_at=datetime.now(timezone.utc).isoformat()
                ):
                    return
            except Exception as error:
                logger.warning("expiry_failed.mark_unavailable exception_class=%s", type(error).__name__)
        from src.core import audit

        audit.emit(
            "grant.expire_failed",
            audit.SYSTEM_ACTOR,
            "system",
            provider=cloud_provider,
            request_id=request_id,
            details={
                "account_id": account_id,
                "role": role_name,
                "trigger": trigger,
                "error_code": error_code,
                "exception_class": exception_class,
            },
        )
    except Exception as error:
        logger.warning("expiry_failed.audit_unavailable exception_class=%s", type(error).__name__)


def _alert_expiry_delete_failed(
    *,
    request_id: str,
    user_email: str,
    account_id: str,
    role_name: str,
    cloud_provider: str,
    expires_at: str | None = None,
    error_code: str | None = None,
    exception_class: str | None = None,
    retries_exhausted: bool = False,
) -> None:
    """Make a declined or raising expiry delete visible. Never raises, never retries.

    LOG FIRST, SLACK SECOND (src/github_jit/revoke.py::_default_alert): the
    log line is what the alarm counts, so a Slack/SSM/gateway failure cannot
    suppress it. Identifiers go only to the admin DM -- CloudWatch and the
    shared channel get none.
    """
    logger.error(
        "%s provider=%s account_id=%s role=%s error_code=%s exception_class=%s",
        EXPIRY_DELETE_FAILED_EVENT,
        cloud_provider,
        account_id,
        role_name,
        error_code,
        exception_class,
    )
    _record_expiry_failed(
        request_id=request_id,
        cloud_provider=cloud_provider,
        account_id=account_id,
        role_name=role_name,
        expires_at=expires_at,
        trigger="scheduled_expiry",
        error_code=error_code,
        exception_class=exception_class,
    )
    detail = (
        (
            "A scheduled expiry could not remove cloud access after 3 automatic retries; it may still be live past its approved expiry. "
            if retries_exhausted
            else "A scheduled expiry could not remove cloud access; it may still be live past its approved expiry and nothing will retry it. "
        )
        + "Revoke the request from the console, or remove the assignment at the "
        f"provider. request={request_id}, requester={user_email}, provider={cloud_provider}, "
        f"account={account_id}, permission={role_name}, cause={error_code or exception_class or 'declined'}"
    )
    try:
        notified = notify_reconciliation_operators(
            _get_slack_client(),
            reason="scheduled_expiry_revoke_failed",
            detail=detail,
        )
    except Exception as error:
        # Exception CLASS only: a Slack or SSM error body can carry tokens.
        logger.error(
            "cloud_access.revoke.ops_slack_failed provider=%s account_id=%s exception_class=%s",
            cloud_provider,
            account_id,
            type(error).__name__,
        )
        return
    if not notified:
        logger.error(
            "cloud_access.revoke.ops_slack_failed provider=%s account_id=%s",
            cloud_provider,
            account_id,
        )


def _alert_expiry_status_write_failed(
    *,
    stage: str,
    request_id: str,
    account_id: str,
    cloud_provider: str,
    expires_at: str | None,
    error: Exception,
) -> None:
    """Log the alarmed token, then tell the ops channel which request, once per (row, expiry). Never raises.

    CloudWatch gets stage/provider/account/exception class only; the request id goes to the ops alert alone. The
    alert has its own dedupe marker so it neither spends the grant.expire_failed audit's nor writes a second row.
    """
    exception_class = type(error).__name__
    logger.error(
        "%s stage=%s provider=%s account_id=%s exception_class=%s",
        EXPIRY_STATUS_WRITE_FAILED_EVENT,
        stage,
        cloud_provider,
        account_id,
        exception_class,
    )
    try:
        if expires_at:
            try:
                if not mark_expiry_status_alert(
                    request_id, expires_at=expires_at, alerted_at=datetime.now(timezone.utc).isoformat()
                ):
                    return
            except Exception as mark_error:
                logger.warning("expiry_status_alert.mark_unavailable exception_class=%s", type(mark_error).__name__)
        detail = (
            "A scheduled expiry could not read or write the request row and returned 500 without raising; the "
            "provider delete may already have run while the row still says live. Check the request and revoke it "
            "from the console if access is still live. "
            f"request={request_id}, provider={cloud_provider}, account={account_id}, stage={stage}, "
            f"cause={exception_class}"
        )
        notified = notify_reconciliation_operators(
            _get_slack_client(), reason="scheduled_expiry_status_write_failed", detail=detail
        )
        if not notified:
            logger.error("cloud_access.revoke.ops_slack_failed provider=%s account_id=%s", cloud_provider, account_id)
    except Exception as alert_error:
        logger.error(
            "cloud_access.revoke.ops_slack_failed provider=%s account_id=%s exception_class=%s",
            cloud_provider,
            account_id,
            type(alert_error).__name__,
        )


def process_provider_revoke(request_id: str, *, deadline_ms: int | None = None, client=None) -> dict:
    """Execute the provider DELETE for ``request_id`` and return its raw result.

    This function owns NO durable state transition: the caller (core.grants.
    revoke, or grant_reconciliation._expire_reconciled_grant) writes the record
    after the provider confirms, exactly as before. This worker is a provider
    proxy, nothing more -- moving the transition here would duplicate the
    fencing logic those two call sites already own.
    """
    request = get_access_request(request_id, consistent=True)
    if request is None:
        raise ValueError(f"no request {request_id}")
    extra = {"deadline_ms": deadline_ms, "request_id": request_id} if is_lane_provider(request.cloud_provider) else {}
    provider = get_provider(request.cloud_provider)
    if extra and client is None:
        # The dispatcher passes no client (its call shape is pinned); a lane removal builds its own. One that
        # cannot be built is None and never stops the removal: it only delivers the alerts.
        try:
            client = _get_slack_client()
        except Exception as error:
            logger.error("provider_revoke.slack_client_failed exception_class=%s", type(error).__name__)
    return lane_end.revoke_with_bookkeeping(
        request.cloud_provider,
        request_id if extra else None,
        lambda: provider.revoke_role(
            request.user_email,
            request.account_id,
            request.permission,
            **_request_snapshot_kwargs(request),
            **extra,
        ),
        client=client,
    )


MANIFEST = EntrypointManifest(
    required_env=(
        "ACCESS_REQUESTS_TABLE",
        "ACCOUNTS_TABLE",
        "ALICLOUD_USERS_TABLE",
        "AUDIT_LOG_TABLE",
        "AWS_USERS_TABLE",
        "AWS_GOV_USERS_TABLE",
        "CONFIG_TABLE",
        "GITHUB_CATALOG_TABLE",
        "GITHUB_ENTITLEMENTS_TABLE",
        # SCIM offboarding sweeps every configured GitHub organization
        # (services/scim_deprovision.py::_github_jit_leases_for).
        "GITHUB_ORGANIZATIONS",
        "GITHUB_REVOKE_QUEUE_URL",
        # The same sweep ends a leaver's temporary team memberships
        # (services/scim_deprovision.py::enqueue_github_team_cleanup).
        "GITHUB_TEAM_ENTITLEMENTS_TABLE",
        "GITHUB_TEAM_REVOKE_QUEUE_URL",
        # Plan 4 Task 5 wired src.core.flags._killed into
        # src.core.kill_switches, so every is_enabled call resolves
        # get_table_name("kill_switches") and Scans this table. Live-path here,
        # not merely import-reachable: this entrypoint's closure reaches
        # services/grant_execution.py and/or security/web_github.py, whose
        # worker/intake gates call is_enabled on a request path. A function that
        # cannot read this table is one whose flags cannot be killed. Already
        # set in this function's HCL.
        "KILL_SWITCHES_TABLE",
        "MAIN_LAMBDA_ALIAS_ARN",
        "ROLE_POLICIES_TABLE",
        "SANDBOX_EVENTS_QUEUE_ARN",
        # Oracle Cloud de-provision markers (services/lane_request_store.py). Set in this function's HCL with a
        # ConditionCheckItem grant (a PutItem grant on revoke). Listed here because the store is reached from the
        # worker, reconciliation and SCIM de-provision paths (Tasks 7 and 10), so the derivation will find it.
        "DEPROVISION_MARKERS_TABLE",
        # Google Cloud access-list baselines (services/lane_baseline.py), read and deleted by gcp_end.
        "LANE_BASELINES_TABLE",
        # Oracle Cloud identity-domain users cache (services/providers/oci_identity.py). The walker does not follow the
        # package import of services.providers, so the read is invisible to the derivation; declared here so readiness
        # checks it.
        "OCI_USERS_TABLE",
        "SANDBOX_LEASES_TABLE",
        # The work-queue consumer routes a record by its eventSourceARN (dispatch.handle_work_record).
        "SANDBOX_WORK_QUEUE_ARN",
        "SANDBOX_WORK_QUEUE_ENABLED",
        "SANDBOX_WORK_QUEUE_URL",
        "SCHEDULE_GROUP",
        "SCHEDULER_ROLE_ARN",
        "SCIM_GROUPS_TABLE",
        "SCIM_USERS_TABLE",
        "SLACK_GATEWAY_FUNCTION_NAME",
        "SLACK_USERS_TABLE",
        "SSM_ALICLOUD_ACCESS_KEY_ID",
        "SSM_ALICLOUD_ACCESS_KEY_SECRET",
        "SSM_ALICLOUD_DIRECTORY_ID",
        "SSM_AWS_GOV_ACCESS_KEY_ID",
        "SSM_AWS_GOV_SECRET_ACCESS_KEY",
        "SSM_ISB_EXTERNAL_ID",
        "SSM_TENCENT_SECRET_ID",
        "SSM_TENCENT_SECRET_KEY",
        "SSM_TENCENT_ZONE_ID",
        "TENCENT_USERS_TABLE",
        "TOKEN_FAMILY_TOMBSTONES_TABLE",
    ),
    required_protected_docs=(),
    # slack.account_search_projection gates the sync publisher's writes, which
    # run in this function's sync_accounts action.
    flags_read=(
        "provider.aws_gov",
        "provider.oci",
        "provider.gcp",
        "provider.azure_primary",
        "provider.azure_dev",
        "provider.azure_research",
        "revoke.expiry_verify_close",
        "revoke.expiry_retry",
        "revoke.tencent_absent_codes",
        "revoke.alicloud_exact_absent_codes",
        "revoke.aws_confirm_deletion",
        "slack.account_search_projection",
        # Gates the sync_accounts action's Tencent/Alicloud role catalog stage.
        "sync.provider_role_catalogs",
        "revoke.expiry_sweep",
        "revoke.expiry_sweep_auto_revoke",
        "revoke.coverage_truncation_holds",
        # Gates the sync_accounts action's expired agent_session close.
        "agent_sessions.close_expired",
    ),
)


def _close_expired_agent_sessions(context) -> None:
    """LIFE-7: close expired agent_session rows after the sync. Never raises, so it cannot fail the sync run."""
    try:
        if not is_enabled(AGENT_SESSION_CLOSE_FLAG):
            return
        remaining = getattr(context, "get_remaining_time_in_millis", None)
        if callable(remaining) and remaining() < 30000:
            return
        result = agent_session_expiry.close_expired_agent_sessions(now=datetime.now(timezone.utc))
        logger.info(
            "agent_session.close_run scanned=%d closed=%d truncated=%s",
            result["scanned"],
            result["closed"],
            result["truncated"],
        )
    except Exception as error:
        logger.warning("agent_session.close_failed exception_class=%s", type(error).__name__)


def _enqueue_operator_resolve(event: dict) -> dict:
    """Validate an operator's resolve command, re-read the lease and ENQUEUE it on ``group_for_lease``; nothing else.

    Never runs the resolution inline (that would be a second writer beside the lease's group), and with the work
    queue disabled it refuses rather than falling back to anything.
    """
    try:
        payload = lifecycle.operator_resolve_payload(event)
    except ValueError as error:
        return {"statusCode": 400, "body": str(error)}
    lease = sandbox_lease_store.get_lease(payload["lease_id"])
    if lease is None:
        return {"statusCode": 404, "body": "no such lease"}
    if lease.get("status") != "provisioning":
        return {"statusCode": 409, "body": f"the lease is {lease.get('status')}, not provisioning"}
    if payload["outcome"] == "adopt" and lease.get("isb_lease_id"):
        return {"statusCode": 409, "body": "the lease is already linked to an ISB lease"}
    enqueue = work_hook.enqueuer()
    if enqueue is None or not work_hook.queue_enabled():
        return {"statusCode": 503, "body": "the sandbox work queue is disabled"}
    group = work_hook.group_for_lease(lease)
    try:
        enqueue(work_hook.OPERATOR_RESOLVE_ACTION, payload, group=group)
    except work_hook.QueueDisabled:
        return {"statusCode": 503, "body": "the sandbox work queue is disabled"}
    except Transient:
        return {"statusCode": 503, "body": "could not enqueue; retry"}
    logger.info(
        "Operator resolve queued (lease_id=%s, outcome=%s, group=%s)", payload["lease_id"], payload["outcome"], group
    )
    return {"statusCode": 200, "body": "queued", "group": group}


def _consume_work_records(records: list) -> dict:
    """Run the SQS records of the sandbox work queue and the ISB events queue (batch size 1 each).

    A record is one queue's ONLY by its ``eventSourceARN``: never by an action named in its body, so work and
    events can never be mistaken for one another (Plan 2 rulings 10 and P11). Work records run through
    ``dispatch.handle_work_record``; the events queue's records go to ``events.handle_event_batch``, which only
    reads identifiers and enqueues. A record from any other source (including an events record while
    ``SANDBOX_EVENTS_QUEUE_ARN`` is unset) is logged and reported as a failure item, never run. Only ``Transient``
    escapes the work handler, and then the record is reported for redelivery; everything else it has already
    alerted on and acked. This path never reads ``SANDBOX_WORK_QUEUE_ENABLED``: the mapping is the switch.
    """
    work_queue_arn = os.environ["SANDBOX_WORK_QUEUE_ARN"]
    # .get(): unset must never match a record that has no eventSourceARN (None == None).
    events_queue_arn = os.environ.get("SANDBOX_EVENTS_QUEUE_ARN")
    failures = []
    event_records = []
    client = None
    for record in records:
        message_id = record.get("messageId")
        source = record.get("eventSourceARN")
        if events_queue_arn and source == events_queue_arn:
            event_records.append(record)
            continue
        if source != work_queue_arn:
            logger.error(
                "Refusing an SQS record from an unexpected event source (message_id=%s, source=%s)",
                message_id,
                source,
            )
            failures.append({"itemIdentifier": message_id})
            continue
        if client is None:
            client = _get_slack_client()
        try:
            dispatch.handle_work_record(record, client=client)
        except Transient as error:
            logger.warning(
                "Sandbox work will be redelivered (message_id=%s, exception_class=%s)",
                message_id,
                type(error).__name__,
            )
            failures.append({"itemIdentifier": message_id})
    if event_records:
        if client is None:
            client = _get_slack_client()
        failures.extend(events.handle_event_batch(event_records, client=client))
    return {"batchItemFailures": failures}


def _lane_deadline_ms(context) -> int | None:
    """The lane's write deadline: this invoke's remaining time less the lane's 2 s margin.

    None (a bounded default downstream) when the context carries no clock.
    """
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    return int(time.time() * 1000) + remaining() - 2000 if callable(remaining) else None


def _verify_for_sweep(row) -> bool | None:
    """Independent AWS assignment check for the sweep. None means it could not be established."""
    if not row.provider_principal_id or not row.provider_permission_id:
        return None
    try:
        if get_provider_entry(row.cloud_provider).family != "aws":
            return None
        if not verification_enabled(row.cloud_provider):
            return None
        verdict = (
            get_provider(row.cloud_provider)
            .verify_role_assignment(
                account_id=row.account_id,
                provider_principal_id=row.provider_principal_id,
                provider_permission_id=row.provider_permission_id,
            )
            .get("verified")
        )
    except Exception as error:
        logger.warning(
            "cloud_access.grant_invariant.verify_unavailable provider=%s exception_class=%s",
            row.cloud_provider,
            type(error).__name__,
        )
        return None
    return verdict if isinstance(verdict, bool) else None


def _verify_guarded(row) -> bool | None:
    # One raising row must not abort the tick; a raise maps to "could not establish".
    try:
        return _verify_for_sweep(row)
    except Exception as error:
        logger.warning(
            "cloud_access.grant_invariant.verify_raised request_id=%s exception_class=%s",
            row.request_id,
            type(error).__name__,
        )
        return None


def _coverage_guarded(**kwargs) -> Coverage:
    try:
        return classify_coverage(**kwargs)
    except Exception as error:
        logger.warning(
            "cloud_access.grant_invariant.coverage_unavailable request_id=%s exception_class=%s",
            kwargs.get("request_id"),
            type(error).__name__,
        )
        return Coverage("unknown", None)


def _sweep_deps(now: datetime, context, *, auto: bool = False) -> SweepDeps:
    # transient_identical_sibling is not wrapped: a raising sibling probe is already
    # a skip inside detect_expired_but_present, which is the fail-safe direction.
    deps = SweepDeps(
        now=now,
        load=load_rows,
        schedule_exists=revocation_schedule_exists,
        verify=_verify_guarded,
        coverage=_coverage_guarded,
        sibling=transient_identical_sibling,
        mark_alerted=mark_invariant_alerted,
        notify=lambda detail: notify_reconciliation_operators(
            _get_slack_client(), reason="grant_invariant_violation", detail=detail
        ),
        claim_redrive=claim_sweep_redrive,
        run_expiry=lambda event: run_scheduled_expiry(event, context, origin="sweep"),
        remaining_ms=context.get_remaining_time_in_millis,
        auto_enabled=auto,
    )
    # Without the auto flag act stays the default alert-only no-op.
    return replace(deps, act=lambda findings: auto_expire(findings, deps)) if auto else deps


def lambda_handler(event: dict, context) -> dict:
    """Invoked by EventBridge Scheduler to revoke time-limited access or sync accounts, and by the sandbox
    work queue's and the ISB events queue's event source mappings (``Records``)."""
    # An SQS batch has no ``action`` and no ``request_id``: it is routed before anything reads either.
    if event.get("Records"):
        return _consume_work_records(event["Records"])
    action = event.get("action")
    # A work action is only ever a queue record. Naming one in a direct invoke would run sandbox work outside
    # its message group, the second writer the queue exists to prevent.
    if action in dispatch.WORK_ACTIONS:
        logger.error("Refusing a direct invoke of the sandbox work action %s", action)
        return {"statusCode": 400, "body": "work actions are queue-only"}
    if action == READINESS_ACTION:
        from src.services.providers.partition_probe import grant_path_probes

        return readiness(MANIFEST, informational=grant_path_probes())
    # The saturation drill's hold call (no request_id): one bounded call to a lane, no cloud write.
    if action == lane_hold_drill.DRILL_ACTION:
        return lane_hold_drill.process_lane_hold_drill(event, remaining_ms=context.get_remaining_time_in_millis())
    if action == "sync_accounts":
        # sync_slack_users() runs first and never raises, so a provider-sync
        # explosion below can never skip it. sync_accounts_for_all_providers()
        # is independently fail-safe per provider, so this call order gives
        # each side genuine isolation from the other's failures.
        sync_slack_users()
        sync_accounts_for_all_providers(remaining_ms=getattr(context, "get_remaining_time_in_millis", None))
        _close_expired_agent_sessions(context)
        return {"statusCode": 200}

    # Phase 6 Task 12. Placed HERE, immediately after sync_accounts and before
    # the unconditional event["request_id"] read below: a de-provision payload
    # carries no request_id, so a branch any later would KeyError before it was
    # ever reached.
    #
    # Only ValueError is swallowed. It is the worker's signal for a payload that
    # can never be processed (no user_scim_id, unknown reason), and Lambda would
    # otherwise retry that poison payload on a schedule until it aged out. Every
    # other exception propagates so a genuinely transient failure IS retried --
    # this is an offboarding sweep, and silently dropping one leaves a departed
    # user's access live.
    if action == SCIM_DEPROVISION_ACTION:
        try:
            return process_scim_deprovision(
                event,
                client=_get_slack_client(),
                followup_target_arn=_retry_target_arn(context),
                # The revoke Lambda cannot invoke itself: an Oracle revoke goes straight to the lane.
                in_revoke_worker=True,
                deadline_ms=_lane_deadline_ms(context),
            )
        except ValueError as error:
            logger.error(
                "%s stage=malformed_event reason=invalid_event; Dropping a malformed SCIM de-provision event "
                "(exception_class=%s)",
                DEPROVISION_LOST_EVENT,
                type(error).__name__,
                extra=ALARM_TOKEN_EXTRA,
            )
            return {"statusCode": 400, "body": "invalid deprovision event"}

    # Lane de-provision second pass: its payload is {action, provider, email, deprovisioned_at}, no request_id, so it
    # is routed before the unconditional reads below. A malformed payload is dropped (it can never succeed); any
    # other exception propagates so the schedule's delivery retries it.
    if action == lane_deprovision.SECOND_PASS_ACTION:
        deadline_ms = int(time.time() * 1000) + context.get_remaining_time_in_millis() - 2000
        try:
            return {
                "statusCode": 200,
                "result": lane_deprovision.process_lane_deprovision_second_pass(
                    event,
                    client=_get_slack_client(),
                    followup_target_arn=_retry_target_arn(context),
                    deadline_ms=deadline_ms,
                    in_revoke_worker=True,
                ),
            }
        except ValueError as error:
            logger.error("Dropping a malformed lane second pass event (exception_class=%s)", type(error).__name__)
            return {"statusCode": 400, "body": "invalid second pass event"}

    # AWS sandbox convergence pass. Here for the same reason as scim_deprovision: its payload has no
    # request_id. Exceptions propagate so a failed pass fails the invoke loudly; the next one retries.
    if action == SANDBOX_IDLE_CHECK_ACTION:
        return {"statusCode": 200, "result": run_convergence(client=_get_slack_client())}

    # Lane follow-up remove (spec 5.1a). Its payload carries the provider and ids, not user_email or role_name, so it is
    # routed before the unconditional reads below. The deadline is the invoke's own remaining time less the lane's
    # 2 s margin. The handler never raises: a one-shot schedule would retry, and a follow-up is never retried.
    if action == lane_cleanup.FOLLOWUP_ACTION:
        deadline_ms = int(time.time() * 1000) + context.get_remaining_time_in_millis() - 2000
        # A Slack client that cannot be built must not stop the remove: it only delivers the alerts.
        try:
            followup_client = _get_slack_client()
        except Exception as error:
            logger.error("lane_followup.slack_client_failed exception_class=%s", type(error).__name__)
            followup_client = None
        try:
            outcome = lane_cleanup.process_lane_followup_remove(event, client=followup_client, deadline_ms=deadline_ms)
        except Exception as error:
            logger.error("lane_followup.handler_failed exception_class=%s", type(error).__name__)
            outcome = {"result": "failed"}
        return {"statusCode": 200, "result": outcome}

    # Lane drift report (alert-only). Its payload is {action, provider}, no request_id; an absent provider runs every
    # catalog lane. It never raises: a schedule would retry, and the next run is ten minutes away. The report sends
    # no lane write, only list_members reads.
    if action == lane_drift.DRIFT_ACTION:
        try:
            drift_client = _get_slack_client()
        except Exception as error:
            logger.error("lane_drift.slack_client_failed exception_class=%s", type(error).__name__)
            drift_client = None
        provider_id = event.get("provider")
        try:
            if isinstance(provider_id, str) and provider_id:
                outcome = lane_drift.run_drift_report(
                    client=drift_client, now=datetime.now(timezone.utc), provider_id=provider_id
                )
            else:
                outcome = {"lanes": lane_drift.run_all_lanes(client=drift_client, now=datetime.now(timezone.utc))}
        except Exception as error:
            logger.error("lane_drift.handler_failed exception_class=%s", type(error).__name__)
            outcome = {"complete": False, "not_running": True}
            for failed_id in (
                [provider_id] if isinstance(provider_id, str) and provider_id else lane_drift.lane_provider_ids()
            ):
                lane_drift.log_not_running(failed_id)
        return {"statusCode": 200, "result": outcome}

    # Grant-invariant sweep (alert-only, dark behind revoke.expiry_sweep). Its payload is {action}, no request_id.
    if action == SWEEP_ACTION:
        # Both are read every tick, with no short-circuit; the re-drive needs both.
        sweep_on, auto_on = is_enabled(EXPIRY_SWEEP_FLAG), is_enabled(EXPIRY_SWEEP_AUTO_FLAG)
        if not sweep_on:
            logger.info("cloud_access.grant_invariant.sweep_disabled")
            return {"statusCode": 200, "body": "disabled"}
        report = run_sweep(_sweep_deps(datetime.now(timezone.utc), context, auto=sweep_on and auto_on))
        return {"statusCode": 200, "body": "ok", **report.counts()}

    # Before the unconditional event["request_id"] read below: this payload has none.
    if action == CONTINUOUS_HOLD_ACTION:
        # A Slack client that cannot be built only costs the delivery; the scan is read-only and still logs.
        try:
            hold_client = _get_slack_client()
        except Exception as error:
            logger.error("continuous_hold.slack_client_failed exception_class=%s", type(error).__name__)
            hold_client = None
        result = continuous_hold.run_continuous_hold_report(now=datetime.now(timezone.utc), client=hold_client)
        return {"statusCode": 200, "body": json.dumps(result)}

    # Before the unconditional event["request_id"] read below: this payload has none.
    if action == SANDBOX_OPERATOR_RESOLVE_ENQUEUE_ACTION:
        return _enqueue_operator_resolve(event)

    # Task 8: the agent_session owner-confirmation timeout. Placed here, same
    # as scim_deprovision above -- this payload carries only {"action": ...,
    # "request_id": ...}, no account_id, so a branch any later would KeyError
    # on the unconditional event["account_id"] read below.
    #
    # Function-local imports: src.core.agent_grants for the same cold-start
    # reason as the grant.expired audit.emit import further down, and
    # src.handlers.agent_confirmation because this Lambda otherwise has no
    # reason to import src.handlers at all -- both are real callers only on
    # this one action.
    if action == "agent_confirmation_timeout":
        from src.core.agent_grants import timeout_owner_confirmation
        from src.handlers.agent_confirmation import render_owner_confirmation_timeout

        agent_request_id = event["request_id"]
        request = get_access_request(agent_request_id, consistent=True)
        # False means the owner's click already won the race (or the row was
        # never a pending agent_session request at all) -- re-rendering here
        # would overwrite a genuine approved/denied outcome with a wrong
        # "expired" state, so skip the re-render entirely in that case.
        timed_out = timeout_owner_confirmation(agent_request_id)
        if timed_out and request is not None:
            try:
                render_owner_confirmation_timeout(request)
            except Exception as error:
                logger.warning(
                    "Failed to re-render agent owner-confirmation timeout (exception_class=%s)",
                    type(error).__name__,
                )
        return {"statusCode": 200}

    if action == "provider_revoke":
        provider_revoke_request_id = event.get("request_id")
        if not isinstance(provider_revoke_request_id, str) or not provider_revoke_request_id.strip():
            logger.error("provider_revoke.bad_request missing request_id")
            return {"statusCode": 400, "error_code": "bad_request"}
        try:
            return {
                "statusCode": 200,
                "result": process_provider_revoke(provider_revoke_request_id, deadline_ms=event.get("deadline_ms")),
            }
        except ValueError:
            logger.error("provider_revoke.not_found request_id=%s", provider_revoke_request_id)
            return {"statusCode": 404, "error_code": "not_found"}
        except Exception as error:
            logger.error(
                "provider_revoke.provider_error request_id=%s exception_class=%s",
                provider_revoke_request_id,
                type(error).__name__,
            )
            return {"statusCode": 500, "error_code": "provider_error"}

    return run_scheduled_expiry(event, context, origin="schedule")


def run_scheduled_expiry(
    event: dict, context, *, origin: Literal["schedule", "sweep"] = "schedule", reread: bool = False
) -> dict:
    """The scheduled-expiry revoke path; ``origin="sweep"`` is the sweep's re-drive of the same path.

    A sweep re-drive never restarts the retry ladder and never sends the per-attempt failure alert (the sweep's own
    events replace them), and it never acts on a row whose coverage is unknown.

    ``reread`` is this function's own second pass, taken when a create call started after it decided there was
    nothing to remove.
    """
    if origin not in ("schedule", "sweep"):
        raise NotImplementedError(f"origin={origin!r}")
    is_sweep = origin == "sweep"
    request_id = event["request_id"]
    account_id = event["account_id"]
    user_email = event["user_email"]
    role_name = event["role_name"]
    cloud_provider = event.get("cloud_provider", "tencent")
    duration_hours = event.get("duration_hours", "N/A")
    schedule_name = event.get("schedule_name")
    expires_at = event.get("expires_at")
    retry_attempt = event.get("attempt")
    retry_enabled = is_enabled(EXPIRY_RETRY_FLAG)

    # Identifiers, deliberately WITHOUT user_email: a failed revoke has to be
    # attributable in CloudWatch, but PII does not belong there (the SCIM
    # wirelog PII caveat is an open trim item, not a precedent). request_id is
    # already logged this way by core.grants' manual-revocation path.
    logger.info(
        "Executing scheduled access revocation (provider=%s, account_id=%s, role=%s)",
        cloud_provider,
        account_id,
        role_name,
    )

    # Read before and after the provider call. The provider revoke remains fail-safe:
    # an unavailable or stale request row must not prevent access removal.
    request_before = None
    request_read_error = None
    try:
        request_before = get_access_request(request_id, consistent=True)
    except Exception as error:
        request_read_error = error
        logger.warning(
            "Pre-revocation request read failed (exception_class=%s)",
            type(error).__name__,
        )

    alert_identity = {
        "request_id": request_id,
        "user_email": user_email,
        "account_id": account_id,
        "role_name": role_name,
        "cloud_provider": cloud_provider,
        "expires_at": expires_at,
    }
    if retry_attempt is not None:
        if isinstance(retry_attempt, bool) or not isinstance(retry_attempt, int) or retry_attempt not in {1, 2, 3}:
            _alert_expiry_delete_failed(**alert_identity)
            return {"statusCode": 500, "body": "revocation failed"}
        if not retry_enabled:
            _alert_expiry_delete_failed(**alert_identity)
            return {"statusCode": 500, "body": "revocation failed"}
        if request_read_error is not None:
            _alert_expiry_delete_failed(**alert_identity, exception_class=type(request_read_error).__name__)
            return {"statusCode": 500, "body": "revocation failed"}
        # Same predicate the first fire uses before scheduling this retry (_retry_would_exit_stale).
        if not (
            isinstance(schedule_name, str) and schedule_name and isinstance(expires_at, str) and expires_at
        ) or _retry_would_exit_stale(request_before, schedule_name, expires_at):
            return {"statusCode": 200, "body": "stale"}
    if retry_attempt is not None and not reread:  # the first pass already spent this attempt
        try:
            claim = claim_expiry_attempt(request_id, schedule_name=schedule_name, expires_at=expires_at)
        except Exception as error:
            logger.warning("expiry_retry.claim_failed exception_class=%s", type(error).__name__)
            _alert_expiry_delete_failed(**alert_identity, exception_class=type(error).__name__)
            return {"statusCode": 500, "body": "revocation failed"}
        if claim.outcome == "stale":
            return {"statusCode": 200, "body": "stale"}
        if claim.outcome == "exhausted":
            _alert_expiry_delete_failed(**alert_identity, retries_exhausted=True)
            return {"statusCode": 500, "body": "revocation failed"}

    def schedule_expiry_retry(attempt, result=None):
        arn = _retry_target_arn(context)
        if (
            not retry_enabled
            or not isinstance(schedule_name, str)
            or not schedule_name
            or not isinstance(expires_at, str)
            or not expires_at
            or arn is None
        ):
            reason = "legacy_event" if not schedule_name or not expires_at else "unqualified_target"
            logger.warning("expiry_retry.not_scheduled reason=%s", reason)
            return False
        payload = {k: v for k, v in event.items() if k != DELETION_REQUEST_ID_KEY}
        if isinstance(result, dict) and result.get("error_code") == DELETION_PENDING:
            pending_id = result.get("operation_id")
            if isinstance(pending_id, str) and _DELETION_REQUEST_ID.fullmatch(pending_id):
                payload[DELETION_REQUEST_ID_KEY] = pending_id
        payload["attempt"] = attempt
        try:
            create_one_shot_schedule(
                name=expiry_retry_schedule_name(request_id, attempt),
                delay_seconds=EXPIRY_RETRY_DELAYS_SECONDS[attempt - 1],
                target_arn=arn,
                scheduler_role_arn=os.environ["SCHEDULER_ROLE_ARN"],
                payload=payload,
                caller="expiry_retry",
            )
        except Exception as error:
            logger.warning(
                "expiry_retry.schedule_failed exception_class=%s error_code=%s",
                type(error).__name__,
                _safe_exception_error_code(error),
            )
            return False
        logger.error(
            "%s attempt=%s provider=%s account_id=%s error_code=%s",
            EXPIRY_RETRY_SCHEDULED_EVENT,
            attempt,
            cloud_provider,
            account_id,
            _safe_error_code(result),
        )
        return True

    def sweep_redrive_failed(*, error_code=None, exception_class=None):
        logger.error(
            "%s provider=%s account_id=%s error_code=%s exception_class=%s",
            SWEEP_REDRIVE_FAILED_EVENT,
            cloud_provider,
            account_id,
            error_code,
            exception_class,
        )
        _record_expiry_failed(
            request_id=request_id,
            cloud_provider=cloud_provider,
            account_id=account_id,
            role_name=role_name,
            expires_at=expires_at,
            trigger="sweep_expiry",
            error_code=error_code,
            exception_class=exception_class,
        )
        return {"statusCode": 500, "body": "revocation failed"}

    if is_sweep:
        snapshot = _provider_snapshot_kwargs(event, request_before)
        try:
            coverage = classify_coverage(
                request_id=request_id,
                user_email=user_email,
                account_id=account_id,
                permission=role_name,
                cloud_provider=cloud_provider,
                expires_at=expires_at,
                provider_principal_id=snapshot.get("provider_principal_id"),
                provider_permission_id=snapshot.get("provider_permission_id"),
            )
        except Exception as error:
            return sweep_redrive_failed(exception_class=type(error).__name__)
        if coverage.kind == "unknown":
            logger.warning(
                "sweep.coverage_unknown provider=%s account_id=%s; no action taken", cloud_provider, account_id
            )
            return {"statusCode": 200, "body": "coverage_unknown"}
        sweep_covering = coverage.covering if coverage.kind == "covered" else None

    try:
        covering = (
            sweep_covering
            if is_sweep
            else _covering_grant(
                event,
                request_before,
                request_id=request_id,
                user_email=user_email,
                account_id=account_id,
                role_name=role_name,
                cloud_provider=cloud_provider,
                fail_closed=retry_attempt is not None,
                hold_on_truncation=is_enabled(COVERAGE_TRUNCATION_HOLDS_FLAG),
            )
        )
    except CoverageTruncated:
        # Only reached with the flag ON. The walk cannot prove no later grant needs this assignment, so
        # the delete is held: first fire schedules the retry ladder, otherwise it pages. Never silent.
        logger.error(
            "%s provider=%s account_id=%s attempt=%s",
            COVERAGE_HOLD_EVENT,
            cloud_provider,
            account_id,
            retry_attempt if retry_attempt is not None else 0,
        )
        # A stale-fenced fire would only schedule a retry that exits "stale" with no delete and no page.
        if (
            retry_attempt is None
            and not _retry_would_exit_stale(request_before, schedule_name, expires_at)
            and schedule_expiry_retry(1)
        ):
            return {"statusCode": 202, "body": "retry_scheduled"}
        _alert_expiry_delete_failed(**alert_identity, exception_class="CoverageTruncated")
        return {"statusCode": 500, "body": "revocation failed"}
    except Exception as error:
        if retry_attempt is None:
            logger.error(
                "Coverage check failed; revoking as before (request_id=%s, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            covering = None
        else:
            logger.warning("expiry_retry.coverage_probe_failed exception_class=%s", type(error).__name__)
            _alert_expiry_delete_failed(**alert_identity, exception_class=type(error).__name__)
            return {"statusCode": 500, "body": "revocation failed"}
    # A `failed` shared-membership row that kept its revoke schedule fires it once with no retry
    # attempt. That is live with the keep-schedule flag OFF too: OCI lane rows, reclaimed rows that
    # failed before the grant, and stale sandbox rows all keep their schedule. An identical grant
    # still in flight may have just created the assignment this fire would delete (I3). This guard
    # defers ONLY on a positively found live sibling; every other outcome deletes, as before it.
    # A stale-fenced fire never defers: its retry would exit "stale" silently, so it takes the stale path.
    first_fire_guard = (
        retry_attempt is None
        and _kept_schedule_failed_row(request_before)
        and not _event_is_stale(request_before, schedule_name, expires_at)
    )
    if (retry_attempt is not None or first_fire_guard) and covering is None:
        try:
            sibling = transient_identical_sibling(request_before)
        except Exception as error:
            logger.warning("expiry_retry.sibling_probe_failed exception_class=%s", type(error).__name__)
            if not first_fire_guard:
                _alert_expiry_delete_failed(**alert_identity, exception_class=type(error).__name__)
                return {"statusCode": 500, "body": "revocation failed"}
            logger.warning("kept_schedule.sibling_probe_failed; revoking as before")
            sibling = None
        if sibling is not None:
            if first_fire_guard:
                if schedule_expiry_retry(1):
                    return {"statusCode": 202, "body": "retry_scheduled"}
                logger.warning("kept_schedule.sibling_defer_unavailable; revoking as before")
            else:
                if retry_attempt < 3 and schedule_expiry_retry(retry_attempt + 1):
                    return {"statusCode": 202, "body": "retry_scheduled"}
                _alert_expiry_delete_failed(**alert_identity, retries_exhausted=retry_attempt >= 3)
                return {"statusCode": 500, "body": "revocation failed"}
    # A pool-account row's removal is a message on its account's group: this Lambda is not that group's
    # single writer. Placed after the coverage and sibling probes, so a row a current-lease row still
    # covers keeps today's local-expiry path.
    queued_for_pool = False
    has_event_fence = bool(
        isinstance(schedule_name, str) and schedule_name and isinstance(expires_at, str) and expires_at
    )
    if covering is None:
        try:
            if _queue_pool_row_retire(
                cloud_provider,
                account_id,
                request_id,
                duration_hours,
                stale_event=_event_is_stale(request_before, schedule_name, expires_at),
                schedule_name=schedule_name if has_event_fence else None,
                expires_at=expires_at if has_event_fence else None,
            ):
                logger.info("Queued the expiry of a sandbox pool grant (account_id=%s)", account_id)
                if request_before is None or request_before.status != "grant_pending":
                    return {"statusCode": 200, "body": "revoke_queued"}
                # A grant still being made keeps its reconciliation step below (it marks the expiry due and
                # queues the reconciliation); the queued retire defers on the row until the grant settles.
                queued_for_pool = True
        except _PoolCheckUnreadable as error:
            if is_sweep:
                return sweep_redrive_failed(exception_class=type(error).__name__)
            raise  # marked and alerted already (R5-20); the schedule retries
        except (Transient, RuntimeError) as error:
            if is_sweep:
                return sweep_redrive_failed(exception_class=type(error).__name__)
            _alert_queue_failure_once(request_id, account_id, error)
            # The failure is returned to the scheduler (the invocation fails) so the one-shot schedule retries.
            # Never an inline delete: that would be a second writer. Convergence closes the account at lease end.
            raise
    provider_revoke = None
    # A grant refused or stopped before its create call owns no assignment: one found now is someone else's.
    if (
        request_before is not None
        and request_before.status in ("processing", "failed")
        and request_before.direct_assignment_check == DIRECT_ASSIGNMENT_REQUIRED
    ):
        logger.info("Skipped the provider revoke: nothing was granted (request_id=%s)", request_id)
        provider_revoke = "nothing_granted"
    elif covering is None and not queued_for_pool:
        # Issue #46: a failed delete is alerted. When the bounded retry flag
        # is on, the fenced schedule happens above; this branch alerts after
        # retries are unavailable, fail to schedule, or reach their budget.
        try:
            provider = get_provider(cloud_provider)
        except Exception as error:
            if is_sweep:
                return sweep_redrive_failed(exception_class=type(error).__name__)
            _alert_expiry_delete_failed(**alert_identity, exception_class=type(error).__name__)
            return {"statusCode": 500, "body": "revocation failed"}
        result = None
        delete_error = None
        recheck_id = event.get(DELETION_REQUEST_ID_KEY)
        recheck_status = None
        if (
            retry_attempt is not None
            and isinstance(recheck_id, str)
            and _DELETION_REQUEST_ID.fullmatch(recheck_id)
            and get_provider_entry(cloud_provider).family == "aws"
            and is_enabled(AWS_CONFIRM_DELETION_FLAG)
        ):
            try:
                recheck_status = provider.poll_assignment_deletion(recheck_id, timeout_seconds=0)
            except Exception as error:
                logger.warning("expiry_retry.deletion_recheck_failed exception_class=%s", type(error).__name__)
            if recheck_status == "SUCCEEDED":
                # The id came from the event: AWS's SUCCEEDED proves nothing about THIS grant until the
                # assignment itself is seen absent. Anything but an exact False falls through to the delete.
                try:
                    snapshot = _provider_snapshot_kwargs(event, request_before)
                    verification = provider.verify_role_assignment(
                        account_id=account_id,
                        provider_principal_id=snapshot.get("provider_principal_id"),
                        provider_permission_id=snapshot.get("provider_permission_id"),
                        client=provider._get_confirm_sso_admin_client(),
                    )
                except Exception as error:
                    logger.warning("expiry_retry.deletion_recheck_failed exception_class=%s", type(error).__name__)
                    verification = None
                if verification == {"verified": False}:
                    result = {"success": True, "error": None}
                    provider_revoke = "deletion_confirmed"
            elif recheck_status == "IN_PROGRESS":
                result = {"success": False, "error": None, "error_code": DELETION_PENDING, "operation_id": recheck_id}
        try:
            expiry_client = None
            if is_lane_provider(cloud_provider):
                try:
                    expiry_client = _get_slack_client()
                except Exception as error:
                    logger.error("expiry.slack_client_failed exception_class=%s", type(error).__name__)
            if result is None:
                result = lane_end.revoke_with_bookkeeping(
                    cloud_provider,
                    request_id if is_lane_provider(cloud_provider) else None,
                    lambda: provider.revoke_role(
                        user_email,
                        account_id,
                        role_name,
                        **_provider_snapshot_kwargs(event, request_before),
                        **({"request_id": request_id} if is_lane_provider(cloud_provider) else {}),
                    ),
                    client=expiry_client,
                )
        except Exception as error:
            delete_error = error
        if delete_error is not None or not isinstance(result, dict) or result.get("success") is not True:
            reason = _absent_after_failed_delete(
                provider=provider,
                cloud_provider=cloud_provider,
                account_id=account_id,
                event=event,
                request_before=request_before,
                result=result,
            )
            if reason is None:
                if is_sweep:
                    return sweep_redrive_failed(
                        error_code=_safe_error_code(result),
                        exception_class=type(delete_error).__name__ if delete_error is not None else None,
                    )
                # A retry of a stale or closed fire would exit "stale" with no delete and no page: page now.
                if (
                    retry_attempt is None
                    and retry_enabled
                    and not _retry_would_exit_stale(request_before, schedule_name, expires_at)
                    and schedule_expiry_retry(1, result)
                ):
                    return {"statusCode": 202, "body": "retry_scheduled"}
                if retry_attempt is not None and retry_attempt < 3 and schedule_expiry_retry(retry_attempt + 1, result):
                    return {"statusCode": 202, "body": "retry_scheduled"}
                if delete_error is not None:
                    _alert_expiry_delete_failed(
                        **alert_identity,
                        exception_class=type(delete_error).__name__,
                        retries_exhausted=retry_attempt == 3,
                    )
                else:
                    logger.error("Scheduled access revocation failed")
                    _alert_expiry_delete_failed(
                        **alert_identity, error_code=_safe_error_code(result), retries_exhausted=retry_attempt == 3
                    )
                return {"statusCode": 500, "body": "revocation failed"}
            provider_revoke = reason
            logger.info(
                "%s provider=%s account_id=%s reason=%s error_code=%s",
                EXPIRY_DELETE_RESOLVED_EVENT,
                cloud_provider,
                account_id,
                reason,
                _safe_error_code(result),
            )
    elif covering is not None:
        # The covering row's own schedule deletes the assignment at ITS expiry.
        logger.info(
            "Skipped the provider revoke: a later grant still covers this assignment "
            "(request_id=%s, covering_request_id=%s, provider=%s, account_id=%s)",
            request_id,
            covering.request_id,
            cloud_provider,
            account_id,
        )

    has_new_fence = isinstance(schedule_name, str) and schedule_name and isinstance(expires_at, str) and expires_at
    is_legacy_event = schedule_name is None and expires_at is None
    if not has_new_fence and not is_legacy_event:
        logger.warning("Scheduled revocation event is missing fencing metadata")
        return {"statusCode": 200, "body": "stale"}

    try:
        request = get_access_request(request_id, consistent=True)
    except Exception as error:
        _alert_expiry_status_write_failed(
            stage="post_revoke_read",
            request_id=request_id,
            account_id=account_id,
            cloud_provider=cloud_provider,
            expires_at=expires_at,
            error=error,
        )
        return {"statusCode": 500, "body": "status update failed"}

    if queued_for_pool and request is not None and request.status != "grant_pending":
        # The row settled between the first read and this one (X2). The provider delete was skipped because it
        # was grant_pending, so writing ``expired`` below would end the record with access still live: the
        # queued retire sees the settled row and removes it. Never expire a pool row locally without a delete.
        logger.info("A queued sandbox expiry met a row that has since settled (account_id=%s)", account_id)
        return {"statusCode": 200, "body": "revoke_queued"}

    if is_legacy_event:
        legacy_fence = _legacy_schedule_fence(
            request,
            request_id=request_id,
            account_id=account_id,
            user_email=user_email,
            role_name=role_name,
            cloud_provider=cloud_provider,
        )
        if legacy_fence is None:
            logger.info("Skipped unfenced legacy scheduled expiry write")
            return {"statusCode": 200, "body": "stale"}
        schedule_name, expires_at = legacy_fence
        if request.scheduler_name is None:
            try:
                name_ensured = ensure_legacy_schedule_name(
                    request_id,
                    scheduler_arn=request.scheduler_arn,
                    schedule_name=schedule_name,
                    expires_at=expires_at,
                )
            except Exception as error:
                logger.error(
                    "Legacy schedule fence write was ambiguous (exception_class=%s)",
                    type(error).__name__,
                )
                try:
                    current = get_access_request(request_id, consistent=True)
                except Exception:
                    current = None
                name_ensured = bool(
                    current is not None
                    and current.scheduler_arn == request.scheduler_arn
                    and current.scheduler_name == schedule_name
                    and current.expires_at == expires_at
                )
                if name_ensured:
                    request = current
            if not name_ensured:
                return {"statusCode": 200, "body": "stale"}
            request.scheduler_name = schedule_name

    if request is not None and request.status == "grant_pending":
        if not _matches_schedule(request, schedule_name, expires_at):
            logger.info("Skipped stale scheduled expiry write")
            return {"statusCode": 200, "body": "stale"}
        try:
            marked_due = mark_grant_expiry_due(
                request_id,
                schedule_name=schedule_name,
                expires_at=expires_at,
            )
        except Exception as error:
            _alert_expiry_status_write_failed(
                stage="pending_mark",
                request_id=request_id,
                account_id=account_id,
                cloud_provider=cloud_provider,
                expires_at=expires_at,
                error=error,
            )
            return {"statusCode": 500, "body": "status update failed"}

        # Re-read after the conditional write so the queued event carries the
        # generation that is current at enqueue time.
        try:
            request = get_access_request(request_id, consistent=True)
        except Exception as error:
            _alert_expiry_status_write_failed(
                stage="pending_reread",
                request_id=request_id,
                account_id=account_id,
                cloud_provider=cloud_provider,
                expires_at=expires_at,
                error=error,
            )
            return {"statusCode": 500, "body": "status update failed"}

        if (
            marked_due
            and _matches_schedule(request, schedule_name, expires_at)
            and request.status == "grant_pending"
            and request.grant_expiry_due_at
            and isinstance(request.reconciliation_generation, int)
            and not isinstance(request.reconciliation_generation, bool)
            and request.reconciliation_generation >= 0
        ):
            try:
                enqueue_grant_reconciliation(
                    request_id,
                    expected_generation=request.reconciliation_generation,
                )
            except Exception as error:
                logger.error(
                    "Could not queue pending expiry reconciliation (exception_class=%s)",
                    type(error).__name__,
                )
                _notify_enqueue_failure()
            return {"statusCode": 202, "body": "pending_reconciliation"}

        if not _matches_schedule(request, schedule_name, expires_at):
            logger.info("Skipped stale scheduled expiry write")
            return {"statusCode": 200, "body": "stale"}

    nothing_granted = provider_revoke == "nothing_granted"
    try:
        expired = expire_request_for_matching_schedule(
            request_id,
            schedule_name=schedule_name,
            expires_at=expires_at,
            **({"require_direct_assignment_check": True} if nothing_granted else {}),
        )
    except Exception as error:
        _alert_expiry_status_write_failed(
            stage="expire_write",
            request_id=request_id,
            account_id=account_id,
            cloud_provider=cloud_provider,
            expires_at=expires_at,
            error=error,
        )
        return {"statusCode": 500, "body": "status update failed"}
    if not expired:
        if nothing_granted and not reread:
            # A reclaimed attempt may have started its create call since the row was read: decide again.
            return run_scheduled_expiry(event, context, origin=origin, reread=True)
        logger.info("Skipped stale scheduled expiry write")
        return {"statusCode": 200, "body": "stale"}
    logger.info("Marked matching request as expired")

    # Function-local import mirrors the layering exception already used for
    # core.grants in grant_reconciliation._expire_reconciled_grant: importing
    # src.core at module scope here would pull the whole core package into this
    # Lambda's cold start. This is one of exactly two grant.expired sites -- the
    # other is the reconciliation path -- and both are deliberately separate
    # from emit_access_ended, which revoke shares.
    try:
        from src.core import audit

        details = {
            "account_id": account_id,
            "role": role_name,
            "trigger": "sweep_expiry" if is_sweep else "scheduled_expiry",
            "duration_hours": duration_hours,
        }
        if covering is not None:
            details["provider_revoke"] = "skipped_covered"
            details["covered_by_request_id"] = covering.request_id
        elif provider_revoke is not None:
            details["provider_revoke"] = provider_revoke
        audit.emit(
            "grant.expired",
            audit.SYSTEM_ACTOR,
            "system",
            provider=cloud_provider,
            request_id=request_id,
            details=details,
        )
    except Exception:  # pragma: no cover - emit already swallows
        logger.warning("Audit emission raised unexpectedly for grant.expired")

    # Notify user via Slack DM (non-fatal if this fails)
    try:
        if request and covering is None:
            emit_access_ended(
                _get_slack_client(),
                request,
                role_name=role_name,
                account_id=account_id,
                cloud_provider=cloud_provider,
                reason=f"expired after {duration_hours} hours",
            )
        elif covering is not None:
            logger.info(
                "Expiry DM suppressed: access continues under a covering grant (request_id=%s, covering_request_id=%s)",
                request_id,
                covering.request_id,
            )
    except Exception as error:
        logger.warning(
            "Failed to send expiry notification (exception_class=%s)",
            type(error).__name__,
        )

    # Paired with the "Executing" line above. Without a terminal line, a run
    # that died partway looks identical to one that finished: START/END/REPORT
    # are emitted either way, and the billed duration does not say which.
    logger.info(
        "Completed scheduled access revocation (provider=%s, account_id=%s)",
        cloud_provider,
        account_id,
    )
    return {"statusCode": 200, "body": "ok" if covering is None else "covered"}
