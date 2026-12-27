"""Whether another live grant still needs the cloud assignment an expiry is about to delete.

Two request rows can own ONE provider assignment -- an AWS Identity Center
account assignment, a Tencent role assignment, an Alicloud access assignment
is one object per (requester, provider, account, permission set), however many
rows granted it. A fresh request while a grant is live and a human approving
a stale duplicate both produce that (core.requests.pending_request_for_account
blocks on ``pending`` only, deliberately). Without this check the EARLIER row's expiry
deletes access a LATER ``approved`` row still covers.

Callers are the two EXPIRY sites only (src/app_revoke.py's scheduled path and
grant_reconciliation._expire_reconciled_grant). Explicit removals --
core.grants.revoke (admin/API/MCP/Slack) and SCIM de-provision -- still
delete regardless and never call this.

On an AWS sandbox POOL account a candidate covers only if it also OWNS the assignment: a row of the
account's current, active lease with its own future deadline (``ownership.owns_assignment``, spec H2). A row of
an older lease never protects a pair the next lease's holder is about to use, and an unreadable lease means
no coverage (the expiry deletes as before).

For ``find_covering_grant``, cost is one bounded walk of the ``approved``
partition of the existing ``by_status`` GSI plus one consistent GetItem per
matching candidate. No retries. Anything short of PROOF answers ``None``,
which its caller treats as "delete, exactly as before"; an exception
propagates and that caller deletes.
"""

import logging
from datetime import datetime, timedelta, timezone

from src.core import sandbox_gate
from src.core.provider_catalog import shares_membership
from src.core.sandbox import work_hook
from src.core.sandbox.ownership import owns_assignment
from src.models.request import AccessRequest
from src.services import sandbox_lease_store
from src.services.dynamo import get_access_request, query_requests_by_status, query_requests_by_status_created_after

logger = logging.getLogger(__name__)

#: granted/finalizing are transient and grant_pending/processing can end
#: ``failed`` with the schedule cleared -- only ``approved`` is proof that a
#: schedule will delete this assignment later.
COVERING_STATUS = "approved"

#: Rows created earlier than this are not looked at. A coverer that old would
#: need a 30-day grant or a 30-day-pending approval; missing one only means
#: deleting as before. Keeps every walk off the never-expiring permanent-role
#: rows that accumulate in the ``approved`` partition.
COVERAGE_LOOKBACK = timedelta(days=30)
COVERAGE_PAGE_SIZE = 100
COVERAGE_MAX_PAGES = 10

TRANSIENT_SIBLING_STATUSES = ("processing", "grant_pending", "granted", "finalizing")
TRANSIENT_SIBLING_PAGE_SIZE = 100
TRANSIENT_SIBLING_MAX_PAGES = 10


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_instant(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _snapshot(principal_id, permission_id) -> tuple[str, str] | None:
    if isinstance(principal_id, str) and principal_id and isinstance(permission_id, str) and permission_id:
        return principal_id, permission_id
    return None


def _email(value) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _has_own_schedule(candidate: AccessRequest) -> bool:
    expected = f"revoke-{candidate.request_id}"
    arn = candidate.scheduler_arn
    return (
        isinstance(arn, str)
        and bool(arn)
        and arn.rsplit("/", 1)[-1] == expected
        and candidate.scheduler_name in (None, expected)
    )


def _covers(candidate, *, request_id, email, account_id, permission, cloud_provider, snapshot, threshold) -> bool:
    if candidate is None or candidate.request_id == request_id:
        return False
    if candidate.status != COVERING_STATUS or candidate.grant_kind == "agent_session":
        return False
    if (
        candidate.cloud_provider != cloud_provider
        or (candidate.account_id or "").strip() != account_id
        or candidate.permission != permission
        or _email(candidate.user_email) != email
    ):
        return False
    if _snapshot(candidate.provider_principal_id, candidate.provider_permission_id) != snapshot:
        return False
    if not _has_own_schedule(candidate):
        return False
    expiry = _parse_instant(candidate.expires_at)
    return expiry is not None and expiry > threshold


def _pool_lease_for_coverage(cloud_provider: str, account_id: str) -> tuple[bool, dict | None]:
    """``(is_pool, current_lease)``. A lease read error is ``(True, None)``: no candidate can own anything.

    A failed POOL check propagates (this module's contract: an exception makes the caller delete as before).
    With the work queue DISABLED the accounts table is not read at all (ruling R5-22): that is Plan 1 byte for
    byte for every normal account, even under a throttle, and nothing is queued or owned without the queue.
    """
    if cloud_provider != sandbox_gate.SANDBOX_GATED_PROVIDER or not work_hook.queue_enabled():
        return False, None
    if not sandbox_gate.is_sandbox_pool_account(account_id):
        return False, None
    try:
        return True, sandbox_lease_store.current_lease_for_account(account_id)
    except Exception as error:
        logger.warning(
            "grant_coverage.pool_lease_unreadable account_id=%s exception_class=%s -- no coverage",
            account_id,
            type(error).__name__,
        )
        return True, None


def find_covering_grant(
    *,
    request_id: str,
    user_email: str,
    account_id: str,
    permission: str,
    cloud_provider: str,
    expires_at: str | None,
    provider_principal_id: str | None = None,
    provider_permission_id: str | None = None,
) -> AccessRequest | None:
    """The ``approved`` row that still needs this assignment after ``expires_at``, or ``None``.

    A hit from the (eventually consistent) GSI is acted on only after a
    strongly consistent GetItem re-proves it: a stale positive would skip a
    delete, a stale negative merely deletes as before.
    """
    if not shares_membership(cloud_provider):
        return None
    email = _email(user_email)
    account = account_id.strip() if isinstance(account_id, str) else ""
    if not email or not account or not permission or not cloud_provider:
        return None

    now = _utc_now()
    own_expiry = _parse_instant(expires_at)
    criteria = {
        "request_id": request_id,
        "email": email,
        "account_id": account,
        "permission": permission,
        "cloud_provider": cloud_provider,
        "snapshot": _snapshot(provider_principal_id, provider_permission_id),
        "threshold": max(now, own_expiry) if own_expiry is not None else now,
    }
    created_after = (now - COVERAGE_LOOKBACK).isoformat()
    is_pool, lease = _pool_lease_for_coverage(cloud_provider, account)

    start_key = None
    for _ in range(COVERAGE_MAX_PAGES):
        page, start_key = query_requests_by_status_created_after(
            COVERING_STATUS,
            created_after,
            limit=COVERAGE_PAGE_SIZE,
            start_key=start_key,
        )
        for candidate in page:
            if not _covers(candidate, **criteria):
                continue
            confirmed = get_access_request(candidate.request_id, consistent=True)
            if _covers(confirmed, **criteria) and (not is_pool or owns_assignment(confirmed, lease, now)):
                return confirmed
            logger.info(
                "grant_coverage.candidate_contradicted request_id=%s candidate_request_id=%s",
                request_id,
                candidate.request_id,
            )
        if start_key is None:
            return None
    logger.warning(
        "grant_coverage.walk_truncated request_id=%s pages=%d -- deleting as before",
        request_id,
        COVERAGE_MAX_PAGES,
    )
    return None


def transient_identical_sibling(request: AccessRequest) -> AccessRequest | None:
    """Return an identical request still moving through grant creation, if found.

    A processing sibling counts whenever its lease is live, regardless of its
    age, because expiry must not race an active grant attempt. Exceptions
    propagate; the caller MUST skip the delete when this probe raises.
    """
    from src.core.approvals import processing_lease_is_live

    if not shares_membership(request.cloud_provider):
        return None
    email = request.user_email.strip().casefold() if isinstance(request.user_email, str) else ""
    account = request.account_id.strip() if isinstance(request.account_id, str) else ""
    if not email or not account:
        return None

    for status in TRANSIENT_SIBLING_STATUSES:
        start_key = None
        for _ in range(TRANSIENT_SIBLING_MAX_PAGES):
            page, start_key = query_requests_by_status(
                status,
                limit=TRANSIENT_SIBLING_PAGE_SIZE,
                start_key=start_key,
            )
            for candidate in page:
                if candidate.request_id == request.request_id or candidate.status != status:
                    continue
                if status == "processing" and not processing_lease_is_live(candidate):
                    continue
                candidate_email = (
                    candidate.user_email.strip().casefold() if isinstance(candidate.user_email, str) else ""
                )
                candidate_account = candidate.account_id.strip() if isinstance(candidate.account_id, str) else ""
                if (
                    candidate_email == email
                    and candidate.cloud_provider == request.cloud_provider
                    and candidate_account == account
                    and candidate.permission == request.permission
                ):
                    return candidate
            if start_key is None:
                break
        else:
            logger.warning(
                "Conflict sibling lookup stopped after %d pages of %s",
                TRANSIENT_SIBLING_MAX_PAGES,
                status,
            )
    return None
