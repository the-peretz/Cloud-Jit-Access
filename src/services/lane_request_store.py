"""Request-row writes that fence Oracle Cloud's group add (spec 5.1a, "Cancellation, cleanup and the drift report").

Oracle applies a group add asynchronously, after the caller may have given up, so the request row has to say what
the add may still do and who may end it:

* The **add-window stamp** (``lane_add_until``) is written before every add. It is one ``TransactWriteItems``: a
  conditional ``Update`` of the request row plus a ``ConditionCheck`` on the de-provision marker. A stale claimant, a
  row inside the pre-expiry margin, an end-intent mark or a newer marker all refuse it.
* The **end-intent mark** (``lane_end_requested_at``) is the linearisation point of an explicit revoke: once it is
  written every later stamp fails, and every earlier stamp's ``lane_add_until`` is in the image it returns.
* Both ``-> granted`` transitions check the mark and the marker and write ``lane_add_confirmed_at``.

This is a NEW module on purpose: ``services/dynamo.py`` is in every GitHub JIT import closure and must not gain a
read of the markers table. It imports ``dynamo``; nothing under ``core/oci.py`` or ``github_jit`` imports it.

A transaction refusal (``TransactionCanceledException`` whose reasons are all ``ConditionalCheckFailed`` or none) maps
to ``False`` like today's ``ConditionalCheckFailedException``. Any other error (``TransactionConflict``, throttling,
a network fault) propagates: the write is ambiguous and must never be read as success.
"""

from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

import boto3
from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError

from src.config import get_table_name
from src.core.errors import FinalWriteUnavailable, OffboardedSinceApproval
from src.core.lanes import lane_timing
from src.core.oci import marker_key
from src.models.request import AccessRequest
from src.services import dynamo

STAMPED = "stamped"
STALE = "stale"
ENDED = "ended"
MARGIN = "margin"
EXPIRY_DUE = "expiry_due"
NO_EXPIRY = "no_expiry"

MODE_CREATE = "create"
MODE_REENSURE = "reensure"
_MODE_STATUS = {MODE_CREATE: "processing", MODE_REENSURE: "grant_pending"}

_MARKER_CONDITION = "attribute_not_exists(email) OR deprovisioned_at < :created_at"
_NOT_ENDED = "attribute_not_exists(lane_end_requested_at)"
_CONDITION_FAILED = "ConditionalCheckFailed"

#: A final write which DynamoDB did not adjudicate is tried again: these say nothing about the condition.
_CONTENDED_REASONS = frozenset({"TransactionConflict", "ThrottlingError", "ProvisionedThroughputExceeded"})
_CONTENDED_ERRORS = frozenset({"ThrottlingException", "ProvisionedThroughputExceededException", "RequestLimitExceeded"})
_FINAL_WRITE_ATTEMPTS = 5
_FINAL_WRITE_BACKOFF_SECONDS = 0.05

_client = None
_serializer = TypeSerializer()


def _get_client():
    """The low-level client: ``transact_write_items`` exists only there (see ``security/store.py``)."""
    global _client
    if _client is None:
        _client = boto3.client("dynamodb")
    return _client


def reset_client() -> None:
    global _client
    _client = None


def _wire(values: dict) -> dict:
    return {name: _serializer.serialize(value) for name, value in values.items()}


def _require_text(**fields) -> None:
    for name, value in fields.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")


def _require_generation(generation) -> None:
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise ValueError("reconciliation_generation must be a positive integer")


def _utc(moment: datetime) -> datetime:
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    return moment.astimezone(timezone.utc)


def _utc_isoformat(text: str, name: str) -> str:
    """``text`` as a UTC ``+00:00`` isoformat: these values are compared as strings, so the shape must be uniform."""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as error:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def _error_code(error: Exception) -> str | None:
    if not isinstance(error, ClientError):
        return None
    return error.response.get("Error", {}).get("Code")


def is_condition_refusal(error: Exception) -> bool:
    """Whether ``error`` is a clean, adjudicated refusal of a conditional write.

    ``ConditionalCheckFailedException`` is. A ``TransactionCanceledException`` is when at least one reason is
    ``ConditionalCheckFailed`` and every other reason is ``None`` (the item that did not fail). A
    ``TransactionConflict`` (or any other code) anywhere means DynamoDB did not adjudicate the condition, and an
    empty reason list proves nothing, so both stay on the ambiguous-write path (``dynamo.py`` raises there).
    """
    code = _error_code(error)
    if code == "ConditionalCheckFailedException":
        return True
    if code != "TransactionCanceledException":
        return False
    reasons = error.response.get("CancellationReasons") or []
    codes = [reason.get("Code") for reason in reasons]
    return bool(codes) and _CONDITION_FAILED in codes and all(c in (_CONDITION_FAILED, "None", None) for c in codes)


def _is_contention(error: ClientError) -> bool:
    code = _error_code(error)
    if code in _CONTENDED_ERRORS:
        return True
    if code != "TransactionCanceledException":
        return False
    codes = {reason.get("Code") for reason in error.response.get("CancellationReasons") or []}
    return bool(codes & _CONTENDED_REASONS) and codes <= _CONTENDED_REASONS | {"None", None}


def _write_final(transaction: list[dict]) -> None:
    """``transact_write_items`` for a write that records a grant, with a bounded, jittered retry on contention."""
    for attempt in range(_FINAL_WRITE_ATTEMPTS):
        try:
            _get_client().transact_write_items(TransactItems=transaction)
            return
        except ClientError as error:
            if not _is_contention(error):
                raise
            if attempt == _FINAL_WRITE_ATTEMPTS - 1:
                raise FinalWriteUnavailable("the grant could not be recorded") from error
            time.sleep(random.uniform(0, _FINAL_WRITE_BACKOFF_SECONDS * 2**attempt))


def _marker_item_refused(error: Exception) -> bool:
    """The marker ConditionCheck is always the second transact item, so its reason is index 1."""
    reasons = error.response.get("CancellationReasons") or []
    return len(reasons) > 1 and reasons[1].get("Code") == _CONDITION_FAILED


def _request_key(request_id: str) -> dict:
    return {"request_id": {"S": request_id}}


def _request_update(request_id: str, *, update: str, condition: str, values: dict) -> dict:
    return {
        "Update": {
            "TableName": get_table_name("access_requests"),
            "Key": _request_key(request_id),
            "UpdateExpression": update,
            "ConditionExpression": condition,
            "ExpressionAttributeNames": {"#status": "status"},
            "ExpressionAttributeValues": _wire(values),
        }
    }


def _marker_check(user_email: str, request_created_at: str) -> dict:
    return {
        "ConditionCheck": {
            "TableName": get_table_name("deprovision_markers"),
            "Key": {"email": {"S": marker_key(user_email)}},
            "ConditionExpression": _MARKER_CONDITION,
            "ExpressionAttributeValues": _wire({":created_at": request_created_at}),
        }
    }


def update_request_unless_offboarded(request_id: str, **update) -> bool:
    """``UpdateItem`` on one request row, refused when its requester was offboarded after the approval started.

    ``services.grant_writes`` builds the write. ``update`` holds ``update_item``'s expression arguments. False when the row's own condition fails. Raises
    :class:`OffboardedSinceApproval` when only the de-provision marker refuses. The current approval attempt
    started at ``approval_started_at``; a row without it uses ``grant_started_at``, then ``created_at``.
    """
    row = dynamo.get_access_request(request_id, consistent=True)
    if row is None:
        return False
    started = None
    for value in (row.approval_started_at, row.grant_started_at, row.created_at):
        try:
            started = _utc_isoformat(value, "approval start")
            break
        except ValueError:
            continue
    item = {
        "TableName": get_table_name("access_requests"),
        "Key": _request_key(request_id),
        **update,
        "ExpressionAttributeValues": _wire(update["ExpressionAttributeValues"]),
    }
    transaction = [{"Update": item}]
    if started is not None and marker_key(row.user_email or ""):
        transaction.append(_marker_check(row.user_email, started))
    try:
        _write_final(transaction)
        return True
    except ClientError as error:
        if not is_condition_refusal(error):
            raise
        reasons = error.response.get("CancellationReasons") or []
        if _marker_item_refused(error) and reasons[0].get("Code") != _CONDITION_FAILED:
            raise OffboardedSinceApproval(f"{request_id}: the requester was offboarded") from error
        return False


def classify_stamp_refusal(
    current: AccessRequest | None,
    *,
    mode: str,
    marker_refused: bool,
    attempt_id: str | None = None,
    reconciliation_generation: int | None = None,
    reconciliation_owner: str | None = None,
    operation_id: str | None = None,
) -> str:
    """Why a stamp was refused, from a consistent re-read of the row. Pure; the order is the spec's."""
    if current is None or current.status != _MODE_STATUS[mode]:
        return STALE
    if attempt_id is not None and current.processing_attempt_id != attempt_id:
        return STALE
    if reconciliation_generation is not None and current.reconciliation_generation != reconciliation_generation:
        return STALE
    if reconciliation_owner is not None and current.reconciliation_owner != reconciliation_owner:
        return STALE
    if operation_id is not None and current.provider_operation_id != operation_id:
        return STALE
    if current.grant_expiry_due_at:
        return EXPIRY_DUE
    if not current.expires_at:
        return NO_EXPIRY
    if current.lane_end_requested_at or marker_refused:
        return ENDED
    return MARGIN


def _stamp(request: AccessRequest, *, mode: str, fence: str, fence_values: dict, now: datetime, **identity) -> str:
    _require_text(request_id=request.request_id, user_email=request.user_email, created_at=request.created_at)
    now = _utc(now)
    timing = lane_timing(request.cloud_provider)
    until = (now + timedelta(seconds=timing.add_window_seconds)).isoformat()
    margin = (now + timedelta(seconds=timing.stamp_margin_seconds)).isoformat()
    values = {":until": until, ":t": margin, **fence_values}
    update = _request_update(
        request.request_id,
        update="SET lane_add_until = :until",
        condition=f"{fence} AND {_NOT_ENDED} AND expires_at > :t",
        values=values,
    )
    try:
        _get_client().transact_write_items(
            TransactItems=[update, _marker_check(request.user_email, request.created_at)]
        )
        return STAMPED
    except ClientError as error:
        if not is_condition_refusal(error):
            raise
        current = dynamo.get_access_request(request.request_id, consistent=True)
        return classify_stamp_refusal(current, mode=mode, marker_refused=_marker_item_refused(error), **identity)


def stamp_add_window_for_create(request: AccessRequest, *, attempt_id: str, now: datetime) -> str:
    """Stamp ``lane_add_until`` before the first add; the attempt fence keeps a stale claimant (600 s reclaim) out."""
    _require_text(attempt_id=attempt_id)
    return _stamp(
        request,
        mode=MODE_CREATE,
        fence="#status = :processing AND processing_attempt_id = :attempt",
        fence_values={":processing": "processing", ":attempt": attempt_id},
        now=now,
        attempt_id=attempt_id,
    )


def stamp_add_window_for_reensure(
    request: AccessRequest,
    *,
    reconciliation_generation: int,
    reconciliation_owner: str,
    operation_id: str,
    now: datetime,
) -> str:
    """Stamp before a re-ensure add; the claimed generation, owner and operation id are the claim fence."""
    _require_generation(reconciliation_generation)
    _require_text(reconciliation_owner=reconciliation_owner, operation_id=operation_id)
    return _stamp(
        request,
        mode=MODE_REENSURE,
        fence=(
            "#status = :grant_pending AND reconciliation_generation = :gen"
            " AND reconciliation_owner = :owner AND provider_operation_id = :op"
        ),
        fence_values={
            ":grant_pending": "grant_pending",
            ":gen": reconciliation_generation,
            ":owner": reconciliation_owner,
            ":op": operation_id,
        },
        now=now,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
        operation_id=operation_id,
    )


def _transact_granted(
    request_id: str,
    parts,
    *,
    user_email: str,
    request_created_at: str,
    confirmed_at: str,
    email_unverified: bool = False,
    lane_member: str | None = None,
) -> bool:
    values = {**parts.values, ":confirmed": confirmed_at}
    record = "lane_add_confirmed_at = :confirmed"
    if lane_member:
        values[":lane_member"] = lane_member
        record += ", lane_member = :lane_member"
    if email_unverified:
        values[":lane_unverified"] = True
        record += ", lane_email_unverified = :lane_unverified"
    # The builder's SET/REMOVE and condition are the plain transition's; this adds only the fence and the record.
    update = _request_update(
        request_id,
        update=parts.render(record),
        condition=f"{parts.condition} AND {_NOT_ENDED}",
        values=values,
    )
    try:
        _write_final([update, _marker_check(user_email, request_created_at)])
        return True
    except ClientError as error:
        if is_condition_refusal(error):
            return False
        raise


def transition_lane_processing_to_granted(
    request_id: str,
    *,
    attempt_id: str,
    user_email: str,
    request_created_at: str,
    confirmed_at: str,
    email_unverified: bool = False,
    lane_member: str | None = None,
) -> bool:
    """``processing -> granted`` for OCI: ``transition_processing_request`` plus the end-intent and marker fences."""
    _require_text(
        request_id=request_id,
        attempt_id=attempt_id,
        user_email=user_email,
        request_created_at=request_created_at,
        confirmed_at=confirmed_at,
    )
    parts = dynamo._provider_transition_parts(
        expected_status="processing",
        attempt_id=attempt_id,
        status="granted",
        now=dynamo._utc_now().isoformat(),
    )
    return _transact_granted(
        request_id,
        parts,
        user_email=user_email,
        request_created_at=request_created_at,
        confirmed_at=confirmed_at,
        email_unverified=email_unverified,
        lane_member=lane_member,
    )


def transition_lane_grant_pending_to_granted(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    user_email: str,
    request_created_at: str,
    confirmed_at: str,
    email_unverified: bool = False,
    lane_member: str | None = None,
) -> bool:
    """``grant_pending -> granted`` for OCI: ``transition_grant_pending_request`` plus the end-intent and marker fences."""
    _require_text(
        request_id=request_id,
        attempt_id=attempt_id,
        operation_id=operation_id,
        reconciliation_owner=reconciliation_owner,
        user_email=user_email,
        request_created_at=request_created_at,
        confirmed_at=confirmed_at,
    )
    _require_generation(reconciliation_generation)
    parts = dynamo._provider_transition_parts(
        expected_status="grant_pending",
        attempt_id=attempt_id,
        status="granted",
        now=dynamo._utc_now().isoformat(),
        expected_operation_id=operation_id,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
    )
    return _transact_granted(
        request_id,
        parts,
        user_email=user_email,
        request_created_at=request_created_at,
        confirmed_at=confirmed_at,
        email_unverified=email_unverified,
        lane_member=lane_member,
    )


def mark_lane_end_requested(
    request_id: str, *, requested_at: str, expected_statuses: tuple[str, ...]
) -> AccessRequest | None:
    """Write the end-intent mark, idempotently; the returned image carries ``lane_add_until``.

    ``if_not_exists`` makes a retried revoke (after a failed remove) succeed and still return the FIRST mark.
    None when the row is no longer in ``expected_statuses`` (the caller re-reads). Same shape as
    ``dynamo.mark_retire_requested``, but it returns the new item: ``lane_add_until`` must be read from this image,
    never after the commit, because revocation clears it.
    """
    _require_text(request_id=request_id, requested_at=requested_at)
    if not expected_statuses:
        raise ValueError("expected_statuses must not be empty")
    values = {":at": requested_at}
    tokens = []
    for index, expected in enumerate(expected_statuses):
        token = f":expected_{index}"
        tokens.append(token)
        values[token] = expected
    try:
        response = (
            dynamo._get_dynamodb()
            .Table(get_table_name("access_requests"))
            .update_item(
                Key={"request_id": request_id},
                UpdateExpression="SET lane_end_requested_at = if_not_exists(lane_end_requested_at, :at)",
                ConditionExpression=f"#status IN ({', '.join(tokens)})",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        )
    except ClientError as error:
        if _error_code(error) == "ConditionalCheckFailedException":
            return None
        raise
    return AccessRequest.from_item(response["Attributes"])


def mark_lane_remove_sent(request_id: str, *, sent_at: str) -> bool:
    """Record the first removal sent for a row; True only for the caller that wrote it (a later call is False)."""
    _require_text(request_id=request_id, sent_at=sent_at)
    try:
        dynamo._get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET lane_remove_sent_at = :t",
            ConditionExpression="attribute_exists(request_id) AND attribute_not_exists(lane_remove_sent_at)",
            ExpressionAttributeValues={":t": sent_at},
        )
        return True
    except ClientError as error:
        if _error_code(error) == "ConditionalCheckFailedException":
            return False
        raise


def record_lane_end_outcome(request_id: str, *, outcome: str) -> None:
    """Store the lane's removal outcome (``removed`` or ``absent``) on the row as a record."""
    _require_text(request_id=request_id, outcome=outcome)
    dynamo._get_dynamodb().Table(get_table_name("access_requests")).update_item(
        Key={"request_id": request_id},
        UpdateExpression="SET lane_end_outcome = :o",
        ConditionExpression="attribute_exists(request_id)",
        ExpressionAttributeValues={":o": outcome},
    )


def claim_lane_alert(request_id: str, *, alerted_at: str) -> bool:
    """Claim the once-only OCI alert for a row; True for the first caller only.

    Not ``dynamo.claim_row_alert``: that writes an unmodeled ``alert_<kind>_at``, which a whole-row
    ``save_access_request`` silently drops and which no revocation clears. ``lane_alerted_at`` is a modeled field that
    ``REVOCATION_CLEARED_ATTRIBUTES`` clears (spec 5.1a), so a row that ends and is re-granted can alert again.
    """
    _require_text(request_id=request_id, alerted_at=alerted_at)
    try:
        dynamo._get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET lane_alerted_at = :at",
            ConditionExpression="attribute_exists(request_id) AND attribute_not_exists(lane_alerted_at)",
            ExpressionAttributeValues={":at": alerted_at},
        )
        return True
    except ClientError as error:
        if _error_code(error) == "ConditionalCheckFailedException":
            return False
        raise


def release_lane_alert(request_id: str, *, alerted_at: str) -> bool:
    """Undo a :func:`claim_lane_alert` whose alert was never delivered; True when the claim was removed.

    Conditional on the value this caller wrote, so a different, later claim is never cleared.
    """
    _require_text(request_id=request_id, alerted_at=alerted_at)
    try:
        dynamo._get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="REMOVE lane_alerted_at",
            ConditionExpression="attribute_exists(request_id) AND lane_alerted_at = :at",
            ExpressionAttributeValues={":at": alerted_at},
        )
        return True
    except ClientError as error:
        if _error_code(error) == "ConditionalCheckFailedException":
            return False
        raise


def adopt_lapsed_lane_row(request: AccessRequest, *, operation_id: str, stale_before: str) -> bool:
    """Move a lapsed ``processing`` row to ``grant_pending`` so reconciliation can finish or clean it up.

    The move is ``_transition_provider_request``'s ``processing -> grant_pending`` (same SET/REMOVE), conditional
    on the lease having lapsed and on the safety metadata (schedule, expiry, grant start) a cleanup needs.
    """
    _require_text(
        request_id=request.request_id,
        attempt_id=request.processing_attempt_id,
        operation_id=operation_id,
        stale_before=stale_before,
    )
    parts = dynamo._provider_transition_parts(
        expected_status="processing",
        attempt_id=request.processing_attempt_id,
        status="grant_pending",
        now=dynamo._utc_now().isoformat(),
        operation_id=operation_id,
    )
    condition = (
        f"{parts.condition} AND processing_started_at <= :stale_before AND attribute_exists(scheduler_arn)"
        " AND attribute_exists(expires_at) AND attribute_exists(grant_started_at)"
    )
    try:
        dynamo._get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request.request_id},
            UpdateExpression=parts.update_expression,
            ConditionExpression=condition,
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={**parts.values, ":stale_before": stale_before},
        )
        return True
    except ClientError as error:
        if _error_code(error) == "ConditionalCheckFailedException":
            return False
        raise


def put_deprovision_marker(email: str, *, deprovisioned_at: str, only_forward: bool = False) -> None:
    """Overwriting PutItem of the de-provision marker, keyed by the casefolded email.

    ``deprovisioned_at`` is normalised to a UTC ``+00:00`` isoformat: the stamp and transition compare it with the
    request's ``created_at`` as a string, so an offset or ``Z`` form would silently mis-order. With
    ``only_forward`` (a marker dated in the past) a later marker is kept.
    """
    _require_text(email=email, deprovisioned_at=deprovisioned_at)
    key = marker_key(email)
    if not key:
        raise ValueError("email must not be blank")
    at = _utc_isoformat(deprovisioned_at, "deprovisioned_at")
    condition = {}
    if only_forward:
        condition = {
            "ConditionExpression": "attribute_not_exists(email) OR deprovisioned_at < :at",
            "ExpressionAttributeValues": {":at": at},
        }
    try:
        dynamo._get_dynamodb().Table(get_table_name("deprovision_markers")).put_item(
            Item={"email": key, "deprovisioned_at": at}, **condition
        )
    except ClientError as error:
        if _error_code(error) != "ConditionalCheckFailedException":
            raise
