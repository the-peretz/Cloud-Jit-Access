"""Lane part of a SCIM offboarding (spec 5.1a, "De-provision marker and second pass").

An offboarding writes the de-provision marker first (``lane_request_store.put_deprovision_marker``), so a row stamped
or confirmed after it cannot reach ``granted``. The first pass can still miss a row that was ``processing`` or only
just ``approved``, so a delayed second pass (``second_pass_delay_seconds`` later) walks every live partition once
more and revokes whatever the first pass missed. Each revoke writes the end-intent mark, and its conditional status
write makes the row terminal.

Import shape (F-IMP): the proxy is reached only through ``get_provider`` (inside ``core.grants``); nothing here
imports ``lane_proxy`` or ``oci_identity``.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from collections.abc import Callable
from datetime import datetime, timezone

from src.core.errors import InvalidState, NotFound
from src.core.grant_coverage import COVERAGE_LOOKBACK
from src.core.github_requests import is_github_provider
from src.core.grants import revoke
from src.core.lanes import is_lane_provider, lane_alert_names, lane_display_name, lane_provider_ids, lane_timing
from src.core.oci import marker_key
from src.core.processing_lease import PROCESSING_LEASE_SECONDS, processing_lease_is_live
from src.core.provider_catalog import get as get_catalog_entry, permission_config_key
from src.core.scim_store import current_ownership, earlier_ownership
from src.services import dynamo, lane_cleanup
from src.services.deprovision_identity import DEPROVISION_ACTOR, DEPROVISION_ACTOR_TYPE, DEPROVISION_SOURCE
from src.services.lane_cleanup import SCHEDULE_NAME_LIMIT
from src.services.ops_notify import notify_operators, post_ops_text
from src.services.scheduler import create_one_shot_schedule

logger = logging.getLogger(__name__)

SECOND_PASS_ACTION = "lane_deprovision_second_pass"


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def second_pass_schedule_name(provider_id: str, email: str, deprovisioned_at: str) -> str:
    """``<provider>-second-pass-<32 hex of sha256(marker_key)>-<epoch>``: no email in it, and 59 characters for
    ``oci``. Scheduler allows 64: when a longer provider id would exceed it, the provider id is cut and the digest
    is 16 hex of ``<provider>:<marker_key>`` (deterministic, unique per user, provider and epoch)."""
    marker = marker_key(email)
    epoch = int(_parse(deprovisioned_at).timestamp())
    digest = hashlib.sha256(marker.encode("utf-8")).hexdigest()[:32]
    name = f"{provider_id}-second-pass-{digest}-{epoch}"
    if len(name) <= SCHEDULE_NAME_LIMIT:
        return name
    digest = hashlib.sha256(f"{provider_id}:{marker}".encode("utf-8")).hexdigest()[:16]
    room = SCHEDULE_NAME_LIMIT - len("-second-pass-") - len(digest) - 1 - len(str(epoch))
    return f"{provider_id[:room]}-second-pass-{digest}-{epoch}"


def schedule_lane_second_pass(
    provider_id: str, email: str, deprovisioned_at: str, *, target_arn: str, ownership: dict | None = None
) -> None:
    """One-shot schedule firing ``second_pass_delay_seconds`` from now. Raises on failure; the caller alerts."""
    if not isinstance(target_arn, str) or not target_arn:
        raise ValueError("target_arn must be a non-empty string")
    create_one_shot_schedule(
        name=second_pass_schedule_name(provider_id, email, deprovisioned_at),
        delay_seconds=lane_timing(provider_id).second_pass_delay_seconds,
        target_arn=target_arn,
        scheduler_role_arn=os.environ["SCHEDULER_ROLE_ARN"],
        payload={
            "action": SECOND_PASS_ACTION,
            "provider": provider_id,
            "email": email,
            "deprovisioned_at": deprovisioned_at,
            **(ownership or {}),
        },
        caller="lane_second_pass",
    )


def _alert(client, reason: str, detail: str, provider_id: str | None = None) -> None:
    try:
        notify_operators(client, reason=reason, detail=detail, lane_names=lane_alert_names(provider_id))
    except Exception as error:
        logger.error("lane_second_pass.alert_failed reason=%s exception_class=%s", reason, type(error).__name__)


def _alert_deprovision_failure(client) -> None:
    """Best-effort operator alert for a failed second-pass revoke. Never raises (same text as scim_deprovision's)."""
    try:
        notify_operators(client, reason="scim_deprovision_failed")
    except Exception as error:
        logger.error(
            "Could not alert operators about a failed de-provision revoke (exception_class=%s)",
            type(error).__name__,
        )


def report_left_for_review(client, user_scim_id: str, items: list[str]) -> None:
    """One alert naming what an offboarding left alone because it may be somebody else's. Never raises."""
    named = ", ".join(dict.fromkeys(items))
    logger.error("scim.offboarding.left_for_review user_scim_id=%s items=%s", user_scim_id, named)
    try:
        post_ops_text(
            client,
            f"Offboarding of directory user {user_scim_id} left the following alone, because the address is or was "
            f"also another user's, or the time does not show whose it is. Check each by hand: {named}.",
        )
    except Exception as error:
        logger.error("Could not alert operators (exception_class=%s)", type(error).__name__)


def make_revocable(row) -> bool:
    """Whether a ``processing`` row can be revoked now, moving it to ``granted`` where the revoke path needs that.

    A lane row is revocable as it is. Any other provider's row is left while its approval still holds the lease:
    that approval's own write is refused by the de-provision marker. Once the lease has lapsed the provider's
    answer was lost, and the access may exist.
    """
    if is_lane_provider(row.cloud_provider):
        return True
    if processing_lease_is_live(row, now=datetime.now(timezone.utc)):
        return False
    return dynamo.transition_request_status(row.request_id, expected_statuses=("processing",), status="granted")


def schedule_processing_pass(user_scim_id: str, payload: dict, *, target_arn: str | None) -> None:
    """One delayed look at the departed user's ``processing`` rows, after their leases have lapsed. Raises."""
    target = target_arn or os.environ.get("REVOKE_LAMBDA_ARN", "")
    if not target:
        # Only outside the revoke Lambda, which always has its own ARN to hand.
        logger.warning("No target for the delayed de-provision pass; not scheduled")
        return
    digest = hashlib.sha256(user_scim_id.encode("utf-8")).hexdigest()[:24]
    epoch = int(_parse(payload["processing_pass_before"]).timestamp())
    create_one_shot_schedule(
        name=f"scim-processing-pass-{digest}-{epoch}",
        delay_seconds=PROCESSING_LEASE_SECONDS + 60,
        target_arn=target,
        scheduler_role_arn=os.environ["SCHEDULER_ROLE_ARN"],
        payload=payload,
        caller="scim_processing_pass",
    )


def sweep_processing_rows(email: str, *, sweep_one: Callable, max_pages: int) -> bool:
    """Offboarding reaches rows still in ``processing``: the provider may already have an add in flight.

    The human-grant walk covers ``grant_pending``; ``processing`` is outside ``ACTIVE_GRANT_STATUSES``. ``sweep_one``
    revokes one row and isolates its own failures. True when the walk could not finish (a read failed or the page
    bound was hit); a row the index has not shown yet is caught by the second pass.
    """
    wanted = email.strip().casefold()
    start_key = None
    for _ in range(max_pages):
        try:
            rows, start_key = dynamo.list_requests_by_status("processing", start_key=start_key)
        except Exception as error:
            logger.error("De-provision processing-row listing failed (exception_class=%s)", type(error).__name__)
            return True
        for row in rows:
            if (row.user_email or "").strip().casefold() != wanted:
                continue
            # Agent sessions have their own walk, and GitHub access its own cleanup.
            if row.grant_kind != "agent_session" and not is_github_provider(row.cloud_provider):
                sweep_one(row)
        if start_key is None:
            return False
    logger.error("De-provision processing walk hit its page bound with a live cursor")
    return True


def schedule_second_pass_if_configured(
    email: str, deprovisioned_at: str, *, client, target_arn: str | None, ownership: dict | None = None
) -> None:
    """Schedule one delayed second pass per configured lane. A failure alerts and never raises.

    ``ownership`` (``user_scim_id``, ``previous_emails``) marks ``email`` as an earlier address, so the pass
    applies the same ownership periods as the first one. With ``held_since`` it is the current address,
    which somebody else held before.
    """
    for provider_id in lane_provider_ids():
        try:
            if not dynamo.get_config_value(permission_config_key(get_catalog_entry(provider_id))):
                continue
            schedule_lane_second_pass(
                provider_id,
                email,
                deprovisioned_at,
                target_arn=target_arn or os.environ.get("REVOKE_LAMBDA_ARN", ""),
                ownership=ownership,
            )
        except Exception as error:
            logger.error("lane_second_pass.schedule_failed exception_class=%s", type(error).__name__)
            _alert(
                client,
                "lane_second_pass_failed",
                f"The second {lane_display_name(provider_id)} de-provision pass could not be scheduled for an "
                "offboarded user.",
                provider_id,
            )


def process_lane_deprovision_second_pass(
    event: dict,
    *,
    client,
    followup_target_arn: str | None = None,
    deadline_ms: int | None = None,
    in_revoke_worker: bool = False,
) -> dict:
    """Revoke every live row of the event's lane for the departed user that the first pass can have missed.

    Raises ``ValueError`` for a payload that can never be processed (the revoke Lambda drops it). Rows created at or
    after ``deprovisioned_at`` belong to a re-provisioned user and are left alone. Returns
    ``{"revoked", "skipped", "failed", "truncated"}``.
    """
    provider_id = event.get("provider") if isinstance(event, dict) else None
    email = event.get("email") if isinstance(event, dict) else None
    deprovisioned_at = event.get("deprovisioned_at") if isinstance(event, dict) else None
    if not isinstance(provider_id, str) or not is_lane_provider(provider_id):
        # Never guess a lane: a payload that names none (or a non-lane provider) is refused with an alert.
        _alert(
            client,
            "lane_second_pass_failed",
            "A lane de-provision second pass arrived with no valid lane in its payload and was not run. "
            "Check the offboarded user's lane requests.",
        )
        raise ValueError("invalid lane second pass event")
    if not isinstance(email, str) or not email.strip() or not isinstance(deprovisioned_at, str):
        raise ValueError("invalid lane second pass event")
    try:
        created_after = (_parse(deprovisioned_at) - COVERAGE_LOOKBACK).isoformat()
    except ValueError as error:
        raise ValueError("invalid lane second pass event") from error

    result = {"revoked": 0, "skipped": 0, "failed": 0, "truncated": False}
    wanted = email.strip().casefold()
    history = None
    if "held_since" in event:
        history = current_ownership(
            event.get("user_scim_id"), email, event.get("previous_emails"), lambda: event["held_since"]
        )
    elif "previous_emails" in event:
        histories = earlier_ownership(event.get("user_scim_id"), None, event.get("previous_emails"))
        history = next((found for found in histories if found.address == email.strip().lower()), None)
        if history is None:
            raise ValueError("invalid lane second pass event")
    unclear: list[str] = []
    rows, complete = lane_cleanup.iter_lane_live_rows(provider_id, created_after=created_after, deadline_ms=deadline_ms)
    if not complete:
        result["truncated"] = True
        _alert(
            client,
            "lane_second_pass_incomplete",
            f"The {lane_display_name(provider_id)} de-provision second pass could not read every live row, so a row "
            f"may be unrevoked. Check the departed user's {lane_display_name(provider_id)} requests.",
            provider_id,
        )
    for row in rows:
        if (row.user_email or "").strip().casefold() != wanted or not (row.created_at or "") < deprovisioned_at:
            continue
        if history is not None:
            covered = history.covers(row.created_at)
            if covered is not True:
                if covered is None:
                    unclear.append(f"request {row.request_id}")
                continue
        try:
            revoke(
                row.request_id,
                DEPROVISION_ACTOR,
                DEPROVISION_SOURCE,
                client=client,
                reason="access de-provisioned in the identity provider (second pass)",
                actor_type=DEPROVISION_ACTOR_TYPE,
                followup_target_arn=followup_target_arn,
                in_revoke_worker=in_revoke_worker,
                deadline_ms=deadline_ms,
            )
        except (NotFound, InvalidState):
            result["skipped"] += 1
        except Exception as error:
            result["failed"] += 1
            logger.error(
                "lane_second_pass.revoke_failed request_id=%s exception_class=%s", row.request_id, type(error).__name__
            )
            _alert_deprovision_failure(client)
        else:
            result["revoked"] += 1
    if unclear:
        report_left_for_review(client, event.get("user_scim_id"), unclear)
    logger.info(
        "lane_second_pass.finished revoked=%d skipped=%d failed=%d truncated=%s at=%d",
        result["revoked"],
        result["skipped"],
        result["failed"],
        result["truncated"],
        int(time.time()),
    )
    return result
