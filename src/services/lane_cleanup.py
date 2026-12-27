"""Lane cleanup after an explicit revoke (spec 5.1a, "Cancellation, cleanup and the drift report").

An explicit revoke writes the end-intent mark first (``lane_request_store.mark_lane_end_requested``). A group add the
lane started before the mark may still land after the remove, so when the mark's image shows an add window that
ends after the mark, one follow-up remove is scheduled for ``lane_add_until + followup_delay_seconds``. It re-checks,
at send time, that nobody else still holds the same membership, and never retries: a failed follow-up alerts, and the
drift report is the backstop. An expiry schedules no follow-up, because the stamp refuses inside its 5-minute margin
and the add window is shorter than that margin.

Import shape (F-IMP): the proxy is reached only through ``get_provider``; nothing here imports ``lane_proxy`` or
``oci_identity``.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import time
from datetime import datetime, timezone

from src.core.grant_coverage import COVERAGE_LOOKBACK, COVERAGE_MAX_PAGES, COVERAGE_PAGE_SIZE
from src.core.provider_catalog import shares_membership
from src.core.lanes import (
    LANE_LIVE_STATUSES,
    is_lane_provider,
    lane_a_display_name,
    lane_alert_names,
    lane_display_name,
    lane_timing,
)
from src.models.request import AccessRequest
from src.services import lane_end
from src.services.dynamo import get_access_request, query_requests_by_status_created_after
from src.services.ops_notify import notify_operators
from src.services.providers import get_provider
from src.services.scheduler import create_one_shot_schedule

logger = logging.getLogger(__name__)

FOLLOWUP_ACTION = "lane_followup_remove"


class HolderWalkIncomplete(Exception):
    """The live-holder walk was truncated or a read failed, so "nobody else holds it" is not proven."""


SCHEDULE_NAME_LIMIT = 64


def followup_schedule_name(provider_id: str, request_id: str) -> str:
    """``<provider>-followup-<request id>``; when that exceeds Scheduler's 64 characters the provider id is cut and the
    request id is replaced by a digest of ``<provider>:<request id>`` (deterministic, still unique per request)."""
    name = f"{provider_id}-followup-{request_id}"
    if len(name) <= SCHEDULE_NAME_LIMIT:
        return name
    digest = hashlib.sha256(f"{provider_id}:{request_id}".encode("utf-8")).hexdigest()[:16]
    return f"{provider_id[: SCHEDULE_NAME_LIMIT - len('-followup-') - len(digest)]}-followup-{digest}"


def _parse(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _nonempty(value) -> bool:
    return isinstance(value, str) and bool(value)


def schedule_followup_remove(request: AccessRequest, *, target_arn: str, now: datetime | None = None) -> None:
    """Schedule the one-shot follow-up at ``lane_add_until + followup_delay_seconds``.

    ``request`` is the end-intent mark's returned image. The payload carries the snapshot ids so the remove never
    depends on a fresh identity lookup. An existing schedule name is an idempotent no-op (the helper's
    ``ConflictException`` handling). Raises ``ValueError`` for a row that cannot be scheduled; the caller alerts.
    """
    if not _nonempty(target_arn):
        raise ValueError("target_arn must be a non-empty string")
    if not (_nonempty(request.provider_principal_id) and _nonempty(request.provider_permission_id)):
        raise ValueError("the row carries no provider identity snapshot")
    add_until = _parse(request.lane_add_until)
    if add_until is None:
        raise ValueError("the row carries no add window")
    moment = now if now is not None else datetime.now(timezone.utc)
    fire_in = (add_until - moment).total_seconds() + lane_timing(request.cloud_provider).followup_delay_seconds
    create_one_shot_schedule(
        name=followup_schedule_name(request.cloud_provider, request.request_id),
        delay_seconds=max(1, math.ceil(fire_in)),
        target_arn=target_arn,
        scheduler_role_arn=os.environ["SCHEDULER_ROLE_ARN"],
        payload={
            "action": FOLLOWUP_ACTION,
            "request_id": request.request_id,
            "provider": request.cloud_provider,
            "cloud_provider": request.cloud_provider,
            "account_id": request.account_id,
            "provider_principal_id": request.provider_principal_id,
            "provider_permission_id": request.provider_permission_id,
        },
        caller="lane_followup",
    )


def iter_lane_live_rows(
    provider_id: str,
    *,
    created_after: str,
    max_pages: int | None = None,
    deadline_ms: int | None = None,
) -> tuple[list[AccessRequest], bool]:
    """Every row of lane ``provider_id`` in a ``LANE_LIVE_STATUSES`` partition created after ``created_after``.

    Bounded: at most ``max_pages`` pages per status and, when given, an absolute ``deadline_ms`` (epoch ms). The
    second element is False when the walk was truncated, hit the deadline or a read failed; the rows read so far are
    still returned. The index is eventually consistent, so a caller that acts on a row re-proves it with a
    consistent read. Shared by the follow-up, the sweep and the drift report.
    """
    pages = COVERAGE_MAX_PAGES if max_pages is None else max_pages
    rows: list[AccessRequest] = []
    for status in LANE_LIVE_STATUSES:
        start_key = None
        for _ in range(pages):
            if deadline_ms is not None and time.time() * 1000 >= deadline_ms:
                return rows, False
            try:
                page, start_key = query_requests_by_status_created_after(
                    status, created_after, limit=COVERAGE_PAGE_SIZE, start_key=start_key
                )
            except Exception as error:
                logger.error("lane_live_walk.read_failed exception_class=%s", type(error).__name__)
                return rows, False
            rows.extend(row for row in page if row.cloud_provider == provider_id)
            if start_key is None:
                break
        else:
            return rows, False
    return rows, True


def _is_live_holder(row: AccessRequest, now: datetime) -> bool:
    if row.status not in LANE_LIVE_STATUSES or row.lane_end_requested_at:
        return False
    expires_at = _parse(row.expires_at)
    return expires_at is not None and expires_at > now


def live_membership_holders(
    provider_id: str, *, account_id: str, principal_id: str, permission_id: str, excluding: str, now: datetime
) -> list[AccessRequest]:
    """The other live rows of the lane that hold this membership (same tenancy, user id and group id).

    Candidates come from the status index and each is re-proved by a consistent read: still a live status,
    ``expires_at > now`` and no end-intent mark. A truncated walk or any read error raises
    ``HolderWalkIncomplete``: "no holder" must never be concluded from a partial read.
    """
    rows, complete = iter_lane_live_rows(provider_id, created_after=(now - COVERAGE_LOOKBACK).isoformat())
    holders = []
    for row in rows:
        if (
            row.request_id == excluding
            or row.account_id != account_id
            or row.provider_principal_id != principal_id
            or row.provider_permission_id != permission_id
        ):
            continue
        try:
            current = get_access_request(row.request_id, consistent=True)
        except Exception as error:
            raise HolderWalkIncomplete("consistent read failed") from error
        if current is not None and _is_live_holder(current, now):
            holders.append(current)
    if not complete:
        raise HolderWalkIncomplete("holder walk truncated")
    return holders


def _alert(client, reason: str, detail: str, provider_id: str | None = None) -> None:
    try:
        notify_operators(client, reason=reason, detail=detail, lane_names=lane_alert_names(provider_id))
    except Exception as error:
        logger.error("lane_followup.alert_failed reason=%s exception_class=%s", reason, type(error).__name__)


def process_lane_followup_remove(event: dict, *, client, deadline_ms: int) -> dict:
    """The follow-up remove, at ``lane_add_until + followup_delay_seconds``. Never raises (spec: no retry).

    ``skipped_holder`` when another live row holds the membership, ``skipped_incomplete`` (alerted) when that could
    not be proven, ``removed`` on success and ``failed`` (alerted) otherwise.
    """
    provider_id = event.get("provider") if isinstance(event, dict) else None
    request_id = event.get("request_id") if isinstance(event, dict) else None
    account_id = event.get("account_id") if isinstance(event, dict) else None
    principal_id = event.get("provider_principal_id") if isinstance(event, dict) else None
    permission_id = event.get("provider_permission_id") if isinstance(event, dict) else None
    known_lane = _nonempty(provider_id) and is_lane_provider(provider_id)
    if not known_lane or not all(_nonempty(value) for value in (request_id, account_id, principal_id, permission_id)):
        # A payload without a lane is never guessed to be Oracle's: it is refused, naming the lane only when valid.
        logger.error("lane_followup.bad_payload")
        _alert(
            client,
            "lane_followup_failed",
            f"{lane_a_display_name(provider_id) if known_lane else 'A lane'} follow-up remove arrived with an "
            "incomplete payload and was not run.",
            provider_id if known_lane else None,
        )
        return {"result": "failed"}
    name = lane_display_name(provider_id)
    try:
        # A lane whose grants are separate cloud objects has no shared membership for a twin to hold.
        holders = (
            live_membership_holders(
                provider_id,
                account_id=account_id,
                principal_id=principal_id,
                permission_id=permission_id,
                excluding=request_id,
                now=datetime.now(timezone.utc),
            )
            if shares_membership(provider_id)
            else []
        )
    except HolderWalkIncomplete:
        logger.error("lane_followup.walk_incomplete request_id=%s", request_id)
        _alert(
            client,
            "lane_followup_skipped",
            f"The {name} follow-up remove for request {request_id} could not prove that nobody else holds the "
            "membership, so it was skipped. Check the group membership; the drift report is the backstop.",
            provider_id,
        )
        return {"result": "skipped_incomplete"}
    except Exception as error:
        logger.error("lane_followup.holder_check_failed exception_class=%s", type(error).__name__)
        _alert(
            client,
            "lane_followup_skipped",
            f"The {name} follow-up remove for request {request_id} could not check for other holders and was "
            "skipped. Check the group membership.",
            provider_id,
        )
        return {"result": "skipped_incomplete"}
    if holders:
        logger.info("lane_followup.skipped_holder request_id=%s", request_id)
        return {"result": "skipped_holder"}
    try:
        provider = get_provider(provider_id)
        result = lane_end.revoke_with_bookkeeping(
            provider_id,
            request_id,
            lambda: provider.revoke_role(
                "",
                account_id,
                "",
                provider_principal_id=principal_id,
                provider_permission_id=permission_id,
                deadline_ms=deadline_ms,
                request_id=request_id,
            ),
            client=client,
        )
        removed = isinstance(result, dict) and result.get("success") is True
    except Exception as error:
        logger.error("lane_followup.remove_raised exception_class=%s", type(error).__name__)
        removed = False
    if removed:
        return {"result": "removed"}
    logger.error("lane_followup.remove_failed request_id=%s", request_id)
    _alert(
        client,
        "lane_followup_failed",
        f"The {name} follow-up remove for request {request_id} failed and is not retried. Check the group "
        "membership and remove the user by hand if it is still there.",
        provider_id,
    )
    return {"result": "failed"}
