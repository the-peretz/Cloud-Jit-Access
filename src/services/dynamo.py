import json
import logging
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Literal, NamedTuple, Optional, Sequence
import boto3
from boto3.dynamodb.conditions import Attr, Key
from boto3.dynamodb.types import TypeDeserializer
from botocore.exceptions import ClientError
from src.config import get_table_name
from src.models.request import AccessRequest
from src.security.deadline import Deadline, ack_client_config, attempt_fits

logger = logging.getLogger(__name__)
_dynamodb = None
# Bounded resource for the Slack interaction path (ack_client_config). Kept
# separate from _dynamodb so durable and background callers keep their timeouts.
_interaction_dynamodb = None

EXPIRY_RETRY_BUDGET = 3
# Statuses a scheduled expiry (and its retry) treats as already closed. Shared with app_revoke's retry fence.
EXPIRY_CLOSED_STATUSES = frozenset({"expired", "revoked"})


class ExpiryAttempt(NamedTuple):
    outcome: Literal["claimed", "stale", "exhausted"]
    attempts: int | None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


# Set only by ``default_resource_override``: lets a 3 s ack path route the
# default-resource readers (ruleset, SCIM, accounts) through a bounded resource.
_default_resource_override: ContextVar = ContextVar("default_dynamodb_resource_override", default=None)


@contextmanager
def default_resource_override(resource):
    token = _default_resource_override.set(resource)
    try:
        yield
    finally:
        _default_resource_override.reset(token)


def _get_dynamodb():
    global _dynamodb
    override = _default_resource_override.get()
    if override is not None:
        return override
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def get_interaction_dynamodb():
    global _interaction_dynamodb
    if _interaction_dynamodb is None:
        _interaction_dynamodb = boto3.resource("dynamodb", config=ack_client_config())
    return _interaction_dynamodb


def prime_dynamodb() -> None:
    """Build both resources now, at provisioned-concurrency init. Builds only:
    no network call happens here."""
    _get_dynamodb()
    get_interaction_dynamodb()


def reset_dynamodb():
    global _dynamodb, _interaction_dynamodb
    _dynamodb = None
    _interaction_dynamodb = None


ACCOUNT_SEARCH_PAGE_LIMIT = 100


def _normalized_account_search(search) -> str | None:
    if isinstance(search, str) and search:
        return search.casefold()
    return None


def _account_row_matches(item: dict, normalized_search: str) -> bool:
    return (isinstance(item.get("account_name"), str) and normalized_search in item["account_name"].casefold()) or (
        isinstance(item.get("account_id"), str) and normalized_search in item["account_id"].casefold()
    )


@dataclass
class AccountSearchProgress:
    pages: int = 0
    evaluated: int = 0
    exhausted: bool = False


def iter_provider_account_matches(
    cloud_provider: str,
    search: str = None,
    *,
    deadline: Optional[Deadline] = None,
    progress: Optional[AccountSearchProgress] = None,
):
    """Yield the rows of ONE provider that match ``search``, page by page.

    The suggestion path's streaming counterpart to ``get_accounts_by_provider``
    (which keeps walking the whole catalogue for its other callers). Each page
    is a bounded query of ``ACCOUNT_SEARCH_PAGE_LIMIT`` evaluated records on the
    interaction resource. The gate runs before EVERY query: when the deadline
    cannot fit one bounded attempt, iteration ends and ``progress.exhausted`` is
    set. A page with no matches but a cursor does not end the search. Without a
    deadline, time is unbounded and the caller's own cap is the only stop.
    """
    progress = progress if progress is not None else AccountSearchProgress()
    table = get_interaction_dynamodb().Table(get_table_name("accounts"))
    normalized_search = _normalized_account_search(search)
    kwargs = {
        "IndexName": "cloud_provider-index",
        "KeyConditionExpression": Key("cloud_provider").eq(cloud_provider),
        "Limit": ACCOUNT_SEARCH_PAGE_LIMIT,
    }
    while True:
        if deadline is not None and not attempt_fits(deadline):
            progress.exhausted = True
            return
        response = table.query(**kwargs)
        items = response.get("Items", [])
        progress.pages += 1
        progress.evaluated += len(items)
        for item in items:
            if normalized_search is None or _account_row_matches(item, normalized_search):
                yield item
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return
        kwargs["ExclusiveStartKey"] = last_key


def get_accounts_by_provider(cloud_provider: str, search: str = None) -> list:
    table = _get_dynamodb().Table(get_table_name("accounts"))
    items = []
    kwargs = {
        "IndexName": "cloud_provider-index",
        "KeyConditionExpression": Key("cloud_provider").eq(cloud_provider),
    }
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    normalized_search = _normalized_account_search(search)
    if normalized_search is not None:
        items = [item for item in items if _account_row_matches(item, normalized_search)]
    return items


def replace_provider_accounts(cloud_provider: str, rows: list) -> int:
    """Replace every account row for ONE provider with ``rows``.

    SCOPED TO THE PROVIDER, and that scoping is load-bearing: the table also
    holds the aws/alicloud/tencent accounts the rest of the platform serves,
    so a whole-table replace would delete them. Queries the
    ``cloud_provider-index`` for the current set, writes the new rows, then
    deletes the leftovers -- so a repository that is archived, loses
    writability or leaves the organization stops being offered.

    ``account_id`` is the table's ONLY key (no sort key), so a row here whose
    ``account_id`` happens to equal some OTHER provider's existing row would,
    with a plain ``put_item``, silently overwrite that row in place --
    rewriting its ``cloud_provider`` to this one. This is not theoretical:
    AWS account ids are 12 digits and Alicloud 16, but Tencent APPIDs are 10
    digits, the same width as a GitHub numeric repository id. The put is
    therefore CONDITIONED to only ever create a fresh row or overwrite a row
    this same provider already owns; a collision with a foreign-owned row is
    logged and that one row is skipped -- never allowed to abort the rest of
    the batch, so one bad id cannot leave the projection half-written.
    """
    table = _get_dynamodb().Table(get_table_name("accounts"))
    existing = {item["account_id"] for item in get_accounts_by_provider(cloud_provider)}
    written = 0
    for row in rows:
        try:
            table.put_item(
                Item={**row, "cloud_provider": cloud_provider},
                ConditionExpression="attribute_not_exists(account_id) OR cloud_provider = :provider",
                ExpressionAttributeValues={":provider": cloud_provider},
            )
            written += 1
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            owner = table.get_item(Key={"account_id": str(row["account_id"])})
            owning_provider = owner.get("Item", {}).get("cloud_provider", "unknown")
            logger.error(
                "cross-provider account_id collision: skipping projected row "
                "(account_id=%s, projecting_provider=%s, owning_provider=%s)",
                row["account_id"],
                cloud_provider,
                owning_provider,
            )
    for stale in existing - {str(row["account_id"]) for row in rows}:
        table.delete_item(Key={"account_id": stale})
    return written


def get_account(account_id: str, *, consistent: bool = False, dynamodb_resource=None) -> Optional[dict]:
    resource = dynamodb_resource if dynamodb_resource is not None else _get_dynamodb()
    table = resource.Table(get_table_name("accounts"))
    kwargs = {"Key": {"account_id": account_id}}
    if consistent:
        kwargs["ConsistentRead"] = True
    return table.get_item(**kwargs).get("Item")


def save_access_request(request: AccessRequest) -> None:
    # WHOLE-ROW put_item: it writes exactly what ``request`` holds. Because
    # ``to_item`` drops None, saving an in-memory object that predates a
    # coordinate write DELETES approval_message_channel/_ts from the row (and
    # with them the headless reconciler's ability to advance the approval
    # message). That is why those two fields are written by the targeted
    # ``update_approval_message_coordinates`` and never round-tripped through
    # here -- the same hazard that makes the fenced transition helpers targeted.
    _get_dynamodb().Table(get_table_name("access_requests")).put_item(Item=request.to_item())


def get_access_request(request_id: str, *, consistent: bool = False, dynamodb_resource=None) -> Optional[AccessRequest]:
    kwargs = {"Key": {"request_id": request_id}}
    if consistent:
        kwargs["ConsistentRead"] = True
    resource = dynamodb_resource if dynamodb_resource is not None else _get_dynamodb()
    item = resource.Table(get_table_name("access_requests")).get_item(**kwargs).get("Item")
    return AccessRequest.from_item(item) if item else None


# --- Agent-session DM slot (Task 6: src/core/agent_grants.py) --------------
#
# One outstanding owner-confirmation DM per owner email, enforced with a
# conditional PutItem/DeleteItem pair on a row that lives in the SAME table
# as every AccessRequest (``access_requests``) but is NOT an AccessRequest:
# its key is ``request_id=f"agent-slot#{email}"`` and it carries no
# ``status`` attribute at all. Both GSIs on this table (``status-index`` and
# ``by_status``, see infrastructure/terraform/dynamodb.tf) are hash-keyed on
# ``status``, and DynamoDB never projects an item into a GSI whose key
# attribute the item does not carry -- so a slot row is structurally
# invisible to every status-keyed listing (``list_requests_by_status``,
# ``query_requests_by_status``) without any filtering on this module's part.
# It is reachable only by the exact key its owner claimed it under.
def _agent_dm_slot_key(email: str) -> str:
    """Casefold the owner email into the slot row's key.

    ``create_agent_request``'s dedupe walk casefolds ``user_email`` before
    comparing, so the slot MUST use the same normalization -- otherwise
    ``Dev@Acme.Example`` and ``dev@acme.example`` would claim two different
    slots for what is really one owner, defeating the single-outstanding-DM
    cap the slot exists to enforce.
    """
    return f"agent-slot#{email.strip().casefold() if isinstance(email, str) else email}"


def get_agent_dm_slot(email: str) -> Optional[dict]:
    """Read the owner-confirmation slot row for ``email``, or ``None`` if unclaimed.

    Returns the raw ``{"held_by": ..., "claimed_at": ...}`` shape (not an
    ``AccessRequest`` -- the slot row is deliberately not a request row; see
    ``claim_agent_dm_slot``'s docstring on why it has no ``status``
    attribute). Added so ``core.agent_grants`` can self-heal a slot left
    behind by a request whose owner-confirmation timeout schedule failed to
    create: a losing ``claim_agent_dm_slot`` call reads this to decide
    whether the current holder is stale enough to time out and retry.
    """
    item = (
        _get_dynamodb()
        .Table(get_table_name("access_requests"))
        .get_item(Key={"request_id": _agent_dm_slot_key(email)}, ConsistentRead=True)
        .get("Item")
    )
    if item is None:
        return None
    return {"held_by": item.get("held_by"), "claimed_at": item.get("claimed_at")}


def delete_agent_dm_slot_if_orphaned(email: str, held_by: str) -> bool:
    """Delete the slot row IFF it is still held by ``held_by``.

    A narrower cousin of ``release_agent_dm_slot`` with the same
    ``held_by``-conditioned delete, used only for the orphan case: the
    holder's own request row is missing entirely, so there is no request to
    route through ``timeout_owner_confirmation`` -- the normal release path.
    Returns ``True`` when this call actually deleted the row, ``False`` on a
    conditional-check failure (already gone, or held by someone else by the
    time this ran) -- never raises for that expected losing-race outcome.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).delete_item(
            Key={"request_id": _agent_dm_slot_key(email)},
            ConditionExpression="held_by = :held_by",
            ExpressionAttributeValues={":held_by": held_by},
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def claim_agent_dm_slot(email: str, request_id: str) -> bool:
    """Claim the single outstanding owner-confirmation slot for ``email``.

    ``True`` on a fresh claim; ``False`` when a slot is already held (the
    caller's ``PolicyViolation`` on the second concurrent request from the
    same owner) -- never raises for the expected losing-race outcome, mirror
    of every other conditional helper in this module.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).put_item(
            Item={
                "request_id": _agent_dm_slot_key(email),
                "held_by": request_id,
                "claimed_at": _utc_now().isoformat(),
            },
            ConditionExpression="attribute_not_exists(request_id)",
        )
        return True
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise


def release_agent_dm_slot(email: str, request_id: str) -> None:
    """Release the owner-confirmation slot, idempotently.

    Conditioned on ``held_by == request_id`` so a stale/late release from a
    request that lost a race (and therefore never actually held the slot)
    cannot delete the winner's live claim. A conditional-check failure --
    already released, held by someone else, or never claimed -- is swallowed:
    every call site in ``core.agent_grants`` releases on every terminal
    transition, including replays, and release must be safe to call more
    than once.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).delete_item(
            Key={"request_id": _agent_dm_slot_key(email)},
            ConditionExpression="held_by = :request_id",
            ExpressionAttributeValues={":request_id": request_id},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise


_SUBMISSION_IMMUTABLE_FIELDS = (
    "submission_identity",
    "slack_user_id",
    "account_id",
    "cloud_provider",
    "permission",
    "justification",
)

SUBMISSION_REDRIVE_PAGE_SIZE = 25
SUBMISSION_REDRIVE_MAX_PAGES = 6
SUBMISSION_REDRIVE_MAX_ITEMS = 150
SUBMISSION_REDRIVE_CURSOR_KEY = "submission_redrive_cursor"
SUBMISSION_REDRIVE_DELIVERY_STATUSES = ("pending", "delivering", "initializing")
SUBMISSION_REDRIVE_MAX_PAGES_PER_STATUS = SUBMISSION_REDRIVE_MAX_PAGES // len(SUBMISSION_REDRIVE_DELIVERY_STATUSES)
SUBMISSION_REDRIVE_MAX_ITEMS_PER_STATUS = SUBMISSION_REDRIVE_MAX_ITEMS // len(SUBMISSION_REDRIVE_DELIVERY_STATUSES)
GRANT_RECONCILIATION_REDRIVE_PAGE_SIZE = 25
GRANT_RECONCILIATION_REDRIVE_MAX_PAGES = 4
GRANT_RECONCILIATION_REDRIVE_MAX_ITEMS = 100
GRANT_RECONCILIATION_REDRIVE_CURSOR_KEY = "grant_reconciliation_redrive_cursor"


def _submission_payload_matches(
    stored: AccessRequest,
    expected: AccessRequest,
) -> bool:
    fields = _SUBMISSION_IMMUTABLE_FIELDS
    if expected.requester_address and stored.requester_address == expected.requester_address:
        # A request named by address: the address says who asked, and the Slack account found for it can change
        # between a failed submission and its retry.
        fields = tuple(field_name for field_name in fields if field_name != "slack_user_id")
    return stored.request_id == expected.request_id and all(
        getattr(stored, field_name) == getattr(expected, field_name) for field_name in fields
    )


def _read_request_after_write_error(
    request_id: str,
    write_error: Exception,
    *,
    dynamodb_resource=None,
    may_reconcile=None,
) -> Optional[AccessRequest]:
    # A reconcile read the caller's budget does not admit is never started:
    # the original write error is what the caller sees.
    if may_reconcile is not None and not may_reconcile():
        raise write_error
    try:
        return get_access_request(request_id, consistent=True, dynamodb_resource=dynamodb_resource)
    except Exception:
        raise write_error


def _is_conditional_failure(error: Exception) -> bool:
    return (
        isinstance(error, ClientError)
        and error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"
    )


def create_or_get_submission_request(
    request: AccessRequest,
    *,
    dynamodb_resource=None,
    may_reconcile=None,
) -> tuple[AccessRequest, bool]:
    """Create a deterministic submission once, reconciling ambiguous puts.

    ``dynamodb_resource`` bounds both the put and the reconcile read (the Slack
    interaction path passes its bounded resource). ``may_reconcile`` gates the
    reconcile read on the caller's budget; when it refuses, the write error
    propagates unreconciled.
    """
    if not isinstance(request.request_id, str) or not request.request_id:
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(request.submission_identity, str) or not request.submission_identity:
        raise ValueError("submission_identity must be a non-empty string")

    resource = dynamodb_resource if dynamodb_resource is not None else _get_dynamodb()
    try:
        resource.Table(get_table_name("access_requests")).put_item(
            Item=request.to_item(),
            ConditionExpression="attribute_not_exists(request_id)",
        )
        return request, True
    except Exception as error:
        stored = _read_request_after_write_error(
            request.request_id,
            error,
            dynamodb_resource=dynamodb_resource,
            may_reconcile=may_reconcile,
        )
        if stored is not None:
            if not _submission_payload_matches(stored, request):
                raise ValueError("existing request does not match immutable submission payload") from error
            return stored, False
        if _is_conditional_failure(error):
            raise RuntimeError("conditional submission conflict could not be reconciled") from error
        raise


def _validate_provisional_submission(request: AccessRequest) -> None:
    if not isinstance(request, AccessRequest):
        raise ValueError("provisional submission is invalid")
    for field_name in ("request_id", *_SUBMISSION_IMMUTABLE_FIELDS):
        value = getattr(request, field_name)
        if not isinstance(value, str) or not value:
            raise ValueError("provisional submission is invalid")
    if (
        not isinstance(request.status, str)
        or not request.status
        or request.submission_delivery_status != "initializing"
    ):
        raise ValueError("provisional submission status is invalid")


def _submission_transition_condition(request: AccessRequest) -> tuple[str, dict, dict]:
    names = {
        "#business_status": "status",
        "#request_id": "request_id",
    }
    values = {
        ":business_status": request.status,
        ":initializing": "initializing",
        ":request_id": request.request_id,
    }
    conditions = [
        "#request_id = :request_id",
        "#business_status = :business_status",
        "submission_delivery_status = :initializing",
    ]
    for field_name in _SUBMISSION_IMMUTABLE_FIELDS:
        token = f":immutable_{field_name}"
        name_token = f"#immutable_{field_name}"
        names[name_token] = field_name
        values[token] = getattr(request, field_name)
        conditions.append(f"{name_token} = {token}")
    return " AND ".join(conditions), names, values


def _reconcile_submission_transition(
    expected: AccessRequest,
    write_error: Exception,
) -> AccessRequest:
    stored = _read_request_after_write_error(expected.request_id, write_error)
    if stored is None:
        raise write_error
    if not _submission_payload_matches(stored, expected):
        raise ValueError("stored submission immutable payload does not match") from write_error
    if stored.submission_delivery_status in ("pending", "delivering", "delivered"):
        return stored
    raise write_error


def initialize_submission_request(
    provisional: AccessRequest,
    *,
    user_email: str,
    account_name: str,
    approval_channel: str,
    admin_user_ids: list[str],
    message_kind: str = "approval",
    approval_mode: str = None,
    approved_duration_hours: int = None,
    slack_user_id: str = None,
) -> AccessRequest:
    """Atomically initialize a provisional row into an approval outbox.

    ``slack_user_id`` replaces the provisional one when the requester was matched to a different account.

    ``approval_mode`` and ``approved_duration_hours`` are the DECISION the
    caller (submission_delivery._resolve_submission_snapshot) reached, written
    in the SAME atomic transition as the outbox state. That is deliberate: a
    separate write would leave a window where the outbox says "auto-approved"
    while the row does not yet say what authorized it, and a redrive landing in
    that window would re-decide from scratch against possibly-changed rules.

    Both are optional and, when absent, produce EXACTLY the update expression
    this function has always produced -- so a row written by a caller that does
    not supply them is indistinguishable from a pre-branch row.
    """
    _validate_provisional_submission(provisional)
    for field_name, value in (
        ("user_email", user_email),
        ("account_name", account_name),
        ("approval_channel", approval_channel),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if not isinstance(admin_user_ids, list) or any(
        not isinstance(user_id, str) or not user_id for user_id in admin_user_ids
    ):
        raise ValueError("admin_user_ids must be a list of non-empty strings")
    if message_kind not in ("approval", "auto_approved"):
        raise ValueError("message_kind must be 'approval' or 'auto_approved'")
    if approval_mode is not None and (not isinstance(approval_mode, str) or not approval_mode.strip()):
        raise ValueError("approval_mode must be a non-empty string when provided")
    if approved_duration_hours is not None and (
        isinstance(approved_duration_hours, bool)
        or not isinstance(approved_duration_hours, int)
        or approved_duration_hours < 1
    ):
        raise ValueError("approved_duration_hours must be a positive integer when provided")

    condition, names, values = _submission_transition_condition(provisional)
    initialized = provisional
    if slack_user_id and slack_user_id != provisional.slack_user_id:
        initialized = replace(provisional, slack_user_id=slack_user_id)
    values.update(
        {
            ":user_email": user_email,
            ":account_name": account_name,
            ":approval_channel": approval_channel,
            ":admin_user_ids": admin_user_ids,
            ":message_kind": message_kind,
            ":requester_target": initialized.slack_user_id,
            ":delivery_pending": "pending",
            ":empty": [],
        }
    )
    assignments = [
        "user_email = :user_email",
        "submission_account_name = :account_name",
        "submission_approval_channel = :approval_channel",
        "submission_admin_user_ids = :admin_user_ids",
        "submission_message_kind = :message_kind",
        "submission_requester_target = :requester_target",
        "submission_delivery_status = :delivery_pending",
        "submission_delivered_destinations = :empty",
    ]
    if initialized is not provisional:
        assignments.append("slack_user_id = :slack_user_id")
        values[":slack_user_id"] = initialized.slack_user_id
    if approval_mode is not None:
        assignments.append("approval_mode = :approval_mode")
        values[":approval_mode"] = approval_mode
    if approved_duration_hours is not None:
        assignments.append("approved_duration_hours = :approved_duration_hours")
        values[":approved_duration_hours"] = approved_duration_hours
    try:
        response = (
            _get_dynamodb()
            .Table(get_table_name("access_requests"))
            .update_item(
                Key={"request_id": provisional.request_id},
                UpdateExpression="SET " + ", ".join(assignments),
                ConditionExpression=condition,
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        )
        return AccessRequest.from_item(response["Attributes"])
    except Exception as error:
        return _reconcile_submission_transition(initialized, error)


def reject_submission_request(
    provisional: AccessRequest,
    *,
    reason_code: str,
) -> AccessRequest:
    """Atomically convert a deterministic initialization failure to an outbox."""
    _validate_provisional_submission(provisional)
    if (
        not isinstance(reason_code, str)
        or not reason_code
        or len(reason_code) > 64
        or not reason_code.replace("_", "").isalnum()
    ):
        raise ValueError("reason_code is invalid")
    condition, names, values = _submission_transition_condition(provisional)
    now = _utc_now().isoformat()
    values.update(
        {
            ":rejected": "rejected",
            ":now": now,
            ":rejection": "rejection",
            ":requester_target": provisional.slack_user_id,
            ":reason_code": reason_code,
            ":delivery_pending": "pending",
            ":empty": [],
        }
    )
    try:
        response = (
            _get_dynamodb()
            .Table(get_table_name("access_requests"))
            .update_item(
                Key={"request_id": provisional.request_id},
                UpdateExpression=(
                    "SET #business_status = :rejected, resolved_at = :now, "
                    "status_updated_at = :now, submission_message_kind = :rejection, "
                    "submission_requester_target = :requester_target, "
                    "submission_rejection_reason = :reason_code, "
                    "submission_delivery_status = :delivery_pending, "
                    "submission_delivered_destinations = :empty "
                    "REMOVE submission_account_name, submission_approval_channel, "
                    "submission_admin_user_ids"
                ),
                ConditionExpression=condition,
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        )
        return AccessRequest.from_item(response["Attributes"])
    except Exception as error:
        return _reconcile_submission_transition(provisional, error)


def list_submission_requests_for_redrive(
    *,
    delivery_status: str,
    lease_seconds: int,
    max_pages: int = SUBMISSION_REDRIVE_MAX_PAGES_PER_STATUS,
    max_items: int = SUBMISSION_REDRIVE_MAX_ITEMS_PER_STATUS,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """Return one bounded delivery-status partition of submission outboxes."""
    _validate_submission_delivery_status(delivery_status)
    for field_name, value in (
        ("lease_seconds", lease_seconds),
        ("max_pages", max_pages),
        ("max_items", max_items),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"{field_name} must be a positive integer")
    if start_key is not None:
        _validate_submission_redrive_cursor(delivery_status, start_key)

    stale_before = _utc_now() - timedelta(seconds=lease_seconds)
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    candidates = []
    examined = 0
    pages = 0
    last_key = start_key
    while pages < max_pages and examined < max_items:
        kwargs = {
            "IndexName": "submission-delivery-status-index",
            "KeyConditionExpression": Key("submission_delivery_status").eq(delivery_status),
            "Limit": min(SUBMISSION_REDRIVE_PAGE_SIZE, max_items - examined),
        }
        if last_key is not None:
            kwargs["ExclusiveStartKey"] = last_key
        response = table.query(**kwargs)
        items = response.get("Items", [])
        remaining = max_items - examined
        for item in items[:remaining]:
            examined += 1
            try:
                request = AccessRequest.from_item(item)
                if request.submission_delivery_status != delivery_status:
                    raise ValueError("submission delivery status does not match index")
                if delivery_status in ("pending", "initializing") or _submission_delivery_is_stale(
                    request,
                    stale_before=stale_before,
                ):
                    candidates.append(request)
            except Exception as error:
                logger.warning(
                    "Skipping malformed submission redrive row (partition=%s, exception_class=%s)",
                    delivery_status,
                    type(error).__name__,
                )

        pages += 1
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
    return candidates, last_key


def _validate_submission_delivery_status(delivery_status: str) -> None:
    if delivery_status not in SUBMISSION_REDRIVE_DELIVERY_STATUSES:
        raise ValueError("submission delivery status is invalid")


def _submission_delivery_is_stale(
    request: AccessRequest,
    *,
    stale_before: datetime,
) -> bool:
    started_at = request.submission_delivery_started_at
    if started_at is None:
        return True
    if not isinstance(started_at, str) or not started_at:
        raise ValueError("submission delivery timestamp is invalid")
    parsed_started_at = datetime.fromisoformat(started_at)
    if parsed_started_at.tzinfo is None:
        raise ValueError("submission delivery timestamp is invalid")
    return parsed_started_at <= stale_before


def _validate_submission_redrive_cursor(delivery_status: str, cursor: dict) -> None:
    _validate_submission_delivery_status(delivery_status)
    if not isinstance(cursor, dict) or set(cursor) != {
        "request_id",
        "submission_delivery_status",
    }:
        raise ValueError("submission redrive cursor is invalid")
    if (
        any(
            not isinstance(cursor.get(field), str) or not cursor[field]
            for field in ("request_id", "submission_delivery_status")
        )
        or cursor["submission_delivery_status"] != delivery_status
    ):
        raise ValueError("submission redrive cursor is invalid")


def _submission_redrive_cursor_key(delivery_status: str) -> str:
    _validate_submission_delivery_status(delivery_status)
    return f"{SUBMISSION_REDRIVE_CURSOR_KEY}:{delivery_status}"


def get_submission_redrive_cursor(delivery_status: str) -> Optional[dict]:
    item = (
        _get_dynamodb()
        .Table(get_table_name("config"))
        .get_item(
            Key={"config_key": _submission_redrive_cursor_key(delivery_status)},
            ConsistentRead=True,
        )
        .get("Item")
    )
    if item is None:
        return None
    cursor = item.get("config_value")
    try:
        _validate_submission_redrive_cursor(delivery_status, cursor)
    except ValueError:
        logger.warning(
            "Ignoring invalid stored submission redrive cursor (partition=%s)",
            delivery_status,
        )
        return None
    return cursor


def save_submission_redrive_cursor(
    delivery_status: str,
    cursor: Optional[dict],
) -> None:
    table = _get_dynamodb().Table(get_table_name("config"))
    cursor_key = _submission_redrive_cursor_key(delivery_status)
    if cursor is None:
        table.delete_item(Key={"config_key": cursor_key})
        return
    _validate_submission_redrive_cursor(delivery_status, cursor)
    table.put_item(
        Item={
            "config_key": cursor_key,
            "config_value": cursor,
        }
    )


def _validate_grant_reconciliation_redrive_cursor(cursor: dict) -> None:
    if not isinstance(cursor, dict) or set(cursor) != {"request_id", "status"}:
        raise ValueError("grant reconciliation redrive cursor is invalid")
    if (
        not isinstance(cursor.get("request_id"), str)
        or not cursor["request_id"]
        or cursor.get("status") != "grant_pending"
    ):
        raise ValueError("grant reconciliation redrive cursor is invalid")


def get_grant_reconciliation_redrive_cursor() -> Optional[dict]:
    item = (
        _get_dynamodb()
        .Table(get_table_name("config"))
        .get_item(
            Key={"config_key": GRANT_RECONCILIATION_REDRIVE_CURSOR_KEY},
            ConsistentRead=True,
        )
        .get("Item")
    )
    if item is None:
        return None
    cursor = item.get("config_value")
    try:
        _validate_grant_reconciliation_redrive_cursor(cursor)
    except ValueError:
        logger.warning("Ignoring invalid stored grant reconciliation redrive cursor")
        return None
    return cursor


def save_grant_reconciliation_redrive_cursor(cursor: Optional[dict]) -> None:
    table = _get_dynamodb().Table(get_table_name("config"))
    if cursor is None:
        table.delete_item(Key={"config_key": GRANT_RECONCILIATION_REDRIVE_CURSOR_KEY})
        return
    _validate_grant_reconciliation_redrive_cursor(cursor)
    table.put_item(
        Item={
            "config_key": GRANT_RECONCILIATION_REDRIVE_CURSOR_KEY,
            "config_value": cursor,
        }
    )


def _adoption_cursor_key(provider_id: str) -> str:
    return f"{provider_id}_adoption_cursor"


def get_lane_adoption_cursor(provider_id: str) -> Optional[dict]:
    """The stored ``status-index`` cursor of a lane's adoption walk, or None (start from the beginning)."""
    cursor = get_config_value(_adoption_cursor_key(provider_id), consistent=True)
    if isinstance(cursor, dict) and cursor and all(isinstance(v, str) for v in cursor.values()):
        return cursor
    return None


def save_lane_adoption_cursor(provider_id: str, cursor: Optional[dict]) -> None:
    """Store the adoption cursor; None deletes it, so the next pass starts from the beginning."""
    table = _get_dynamodb().Table(get_table_name("config"))
    if cursor is None:
        table.delete_item(Key={"config_key": _adoption_cursor_key(provider_id)})
        return
    table.put_item(Item={"config_key": _adoption_cursor_key(provider_id), "config_value": cursor})


def _grant_reconciliation_redrive_generation(
    request: AccessRequest,
    *,
    stale_before: datetime,
) -> Optional[int]:
    if (
        request.status != "grant_pending"
        or not request.processing_attempt_id
        or not request.provider_operation_id
        or not isinstance(request.reconciliation_generation, int)
        or isinstance(request.reconciliation_generation, bool)
        or request.reconciliation_generation < 0
    ):
        raise ValueError("grant reconciliation row has invalid fencing metadata")
    if request.reconciliation_alerted_at is not None or request.reconciliation_manual_review_at is not None:
        return None

    owner = request.reconciliation_owner
    claimed_at = request.reconciliation_claimed_at
    if owner is None and claimed_at is None:
        return request.reconciliation_generation
    if not isinstance(owner, str) or not owner or not isinstance(claimed_at, str) or not claimed_at:
        raise ValueError("grant reconciliation row has partial claim metadata")
    try:
        claimed_timestamp = datetime.fromisoformat(claimed_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("grant reconciliation claim timestamp is invalid") from error
    if claimed_timestamp.tzinfo is None or claimed_timestamp.utcoffset() is None:
        raise ValueError("grant reconciliation claim timestamp is invalid")
    if claimed_timestamp.astimezone(timezone.utc) > stale_before:
        return None
    if request.reconciliation_generation < 1:
        raise ValueError("claimed grant reconciliation generation is invalid")
    return request.reconciliation_generation - 1


def list_grant_reconciliations_for_redrive(
    *,
    lease_seconds: int,
    max_pages: int = GRANT_RECONCILIATION_REDRIVE_MAX_PAGES,
    max_items: int = GRANT_RECONCILIATION_REDRIVE_MAX_ITEMS,
    start_key: Optional[dict] = None,
) -> tuple[list[tuple[AccessRequest, int]], Optional[dict]]:
    """Return a bounded, cursor-driven page set of recoverable pending grants."""
    for field_name, value in (
        ("lease_seconds", lease_seconds),
        ("max_pages", max_pages),
        ("max_items", max_items),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"{field_name} must be a positive integer")
    if start_key is not None:
        _validate_grant_reconciliation_redrive_cursor(start_key)

    stale_before = _utc_now() - timedelta(seconds=lease_seconds)
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    candidates = []
    examined = 0
    pages = 0
    last_key = start_key
    while pages < max_pages and examined < max_items:
        kwargs = {
            "IndexName": "status-index",
            "KeyConditionExpression": Key("status").eq("grant_pending"),
            "Limit": min(
                GRANT_RECONCILIATION_REDRIVE_PAGE_SIZE,
                max_items - examined,
            ),
        }
        if last_key is not None:
            kwargs["ExclusiveStartKey"] = last_key
        response = table.query(**kwargs)
        items = response.get("Items", [])
        remaining = max_items - examined
        for item in items[:remaining]:
            examined += 1
            try:
                raw_generation = item.get("reconciliation_generation")
                if (
                    isinstance(raw_generation, bool)
                    or not isinstance(raw_generation, (int, Decimal))
                    or raw_generation < 0
                    or (isinstance(raw_generation, Decimal) and raw_generation != raw_generation.to_integral_value())
                ):
                    raise ValueError("grant reconciliation generation is invalid")
                request = AccessRequest.from_item(item)
                expected_generation = _grant_reconciliation_redrive_generation(
                    request,
                    stale_before=stale_before,
                )
                if expected_generation is not None:
                    candidates.append((request, expected_generation))
            except Exception as error:
                logger.warning(
                    "Skipping malformed grant reconciliation redrive row (exception_class=%s)",
                    type(error).__name__,
                )

        pages += 1
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
    return candidates, last_key


def _validate_delivery_owner_args(
    request_id: str,
    owner_id: str,
) -> None:
    for field_name, value in (("request_id", request_id), ("owner_id", owner_id)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")


def claim_submission_delivery(
    request_id: str,
    *,
    owner_id: str,
    lease_seconds: int,
) -> bool:
    _validate_delivery_owner_args(request_id, owner_id)
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds <= 0:
        raise ValueError("lease_seconds must be a positive integer")

    now = _utc_now()
    now_iso = now.isoformat()
    stale_before = (now - timedelta(seconds=lease_seconds)).isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET submission_delivery_status = :delivering, "
                "submission_delivery_owner = :owner, "
                "submission_delivery_started_at = :now "
                "REMOVE submission_delivery_transition_owner, "
                "submission_delivery_transitioned_at"
            ),
            ConditionExpression=(
                "submission_delivery_status = :pending OR "
                "(submission_delivery_status = :delivering AND "
                "(attribute_not_exists(submission_delivery_started_at) OR "
                "submission_delivery_started_at <= :stale_before))"
            ),
            ExpressionAttributeValues={
                ":pending": "pending",
                ":delivering": "delivering",
                ":owner": owner_id,
                ":now": now_iso,
                ":stale_before": stale_before,
            },
        )
        return True
    except Exception as error:
        stored = _read_request_after_write_error(request_id, error)
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
            and stored.submission_delivery_started_at == now_iso
        ):
            return True
        if _is_conditional_failure(error):
            return False
        if stored is not None and stored.submission_delivery_status in (
            "delivering",
            "delivered",
        ):
            return False
        raise


def renew_submission_delivery(
    request_id: str,
    *,
    owner_id: str,
) -> bool:
    """Refresh an active delivery lease, fenced to its current owner."""
    _validate_delivery_owner_args(request_id, owner_id)
    now_iso = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET submission_delivery_started_at = :now",
            ConditionExpression=("submission_delivery_status = :delivering AND submission_delivery_owner = :owner"),
            ExpressionAttributeValues={
                ":delivering": "delivering",
                ":owner": owner_id,
                ":now": now_iso,
            },
        )
        return True
    except Exception as error:
        stored = _read_request_after_write_error(request_id, error)
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
            and stored.submission_delivery_started_at == now_iso
        ):
            return True
        if _is_conditional_failure(error):
            return False
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
        ):
            raise
        return False


def mark_submission_destination_delivered(
    request_id: str,
    *,
    owner_id: str,
    destination: str,
) -> bool:
    _validate_delivery_owner_args(request_id, owner_id)
    if not isinstance(destination, str) or not destination:
        raise ValueError("destination must be a non-empty string")

    now_iso = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET submission_delivered_destinations = "
                "list_append(if_not_exists(submission_delivered_destinations, :empty), "
                ":destination_list), submission_delivery_started_at = :now"
            ),
            ConditionExpression=(
                "submission_delivery_status = :delivering "
                "AND submission_delivery_owner = :owner "
                "AND (attribute_not_exists(submission_delivered_destinations) "
                "OR NOT contains(submission_delivered_destinations, :destination))"
            ),
            ExpressionAttributeValues={
                ":delivering": "delivering",
                ":owner": owner_id,
                ":empty": [],
                ":destination": destination,
                ":destination_list": [destination],
                ":now": now_iso,
            },
        )
        return True
    except Exception as error:
        stored = _read_request_after_write_error(request_id, error)
        delivered = (stored.submission_delivered_destinations if stored is not None else None) or []
        if (
            destination in delivered
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
            and stored.submission_delivery_started_at == now_iso
        ):
            return True
        if _is_conditional_failure(error):
            return False
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
        ):
            raise
        return False


def release_submission_delivery(
    request_id: str,
    *,
    owner_id: str,
) -> bool:
    _validate_delivery_owner_args(request_id, owner_id)
    now_iso = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET submission_delivery_status = :pending, "
                "submission_delivery_transition_owner = :owner, "
                "submission_delivery_transitioned_at = :now "
                "REMOVE submission_delivery_owner, submission_delivery_started_at"
            ),
            ConditionExpression=("submission_delivery_status = :delivering AND submission_delivery_owner = :owner"),
            ExpressionAttributeValues={
                ":pending": "pending",
                ":delivering": "delivering",
                ":owner": owner_id,
                ":now": now_iso,
            },
        )
        return True
    except Exception as error:
        stored = _read_request_after_write_error(request_id, error)
        if (
            stored is not None
            and stored.submission_delivery_status == "pending"
            and stored.submission_delivery_transition_owner == owner_id
            and stored.submission_delivery_transitioned_at == now_iso
        ):
            return True
        if _is_conditional_failure(error):
            return False
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
        ):
            raise
        return False


def complete_submission_delivery(
    request_id: str,
    *,
    owner_id: str,
    required_destinations: tuple[str, ...],
) -> bool:
    _validate_delivery_owner_args(request_id, owner_id)
    if (
        not isinstance(required_destinations, tuple)
        or not required_destinations
        or any(not isinstance(destination, str) or not destination for destination in required_destinations)
        or len(set(required_destinations)) != len(required_destinations)
    ):
        raise ValueError("required_destinations must be unique non-empty strings")

    now = _utc_now().isoformat()
    values = {
        ":delivering": "delivering",
        ":delivered": "delivered",
        ":owner": owner_id,
        ":now": now,
    }
    required_conditions = []
    for index, destination in enumerate(required_destinations):
        token = f":required_{index}"
        values[token] = destination
        required_conditions.append(f"contains(submission_delivered_destinations, {token})")
    condition = "submission_delivery_status = :delivering AND submission_delivery_owner = :owner AND " + " AND ".join(
        required_conditions
    )

    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET submission_delivery_status = :delivered, "
                "submission_delivered_at = :now, "
                "submission_delivery_transition_owner = :owner, "
                "submission_delivery_transitioned_at = :now "
                "REMOVE submission_delivery_owner, submission_delivery_started_at"
            ),
            ConditionExpression=condition,
            ExpressionAttributeValues=values,
        )
        return True
    except Exception as error:
        stored = _read_request_after_write_error(request_id, error)
        if (
            stored is not None
            and stored.submission_delivery_status == "delivered"
            and stored.submission_delivery_transition_owner == owner_id
            and stored.submission_delivery_transitioned_at == now
            and stored.submission_delivered_at == now
        ):
            return True
        if _is_conditional_failure(error):
            return False
        if (
            stored is not None
            and stored.submission_delivery_status == "delivering"
            and stored.submission_delivery_owner == owner_id
        ):
            raise
        return False


def update_request_status(request_id: str, status: str, approver_id: str = None) -> None:
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    update_expr = "SET #s = :status, resolved_at = :resolved_at"
    expr_values = {":status": status, ":resolved_at": datetime.now(timezone.utc).isoformat()}
    expr_names = {"#s": "status"}
    if approver_id:
        update_expr += ", approver_id = :approver_id"
        expr_values[":approver_id"] = approver_id
    table.update_item(
        Key={"request_id": request_id},
        UpdateExpression=update_expr,
        ExpressionAttributeValues=expr_values,
        ExpressionAttributeNames=expr_names,
    )


def expire_request_for_matching_schedule(
    request_id: str,
    *,
    schedule_name: str,
    expires_at: str,
    require_direct_assignment_check: bool = False,
) -> bool:
    """``require_direct_assignment_check``: expire only while no create call has been made for the request."""
    for field_name, value in (
        ("request_id", request_id),
        ("schedule_name", schedule_name),
        ("expires_at", expires_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if "/" in schedule_name:
        raise ValueError("schedule_name must not contain a path separator")

    now = _utc_now().isoformat()
    unchecked_condition = " AND direct_assignment_check = :required" if require_direct_assignment_check else ""
    unchecked_values = {":required": "required"} if require_direct_assignment_check else {}
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :expired, status_updated_at = :now, resolved_at = :now"
                " REMOVE provider_operation_id, processing_attempt_id, "
                "processing_started_at, reconciliation_generation, "
                "reconciliation_owner, reconciliation_claimed_at, "
                "reconciliation_alerted_at, reconciliation_manual_review_at, "
                "grant_expiry_due_at, scheduler_arn, scheduler_name, expires_at, "
                "finalization_started_at, finalization_attempt_id, "
                "retire_requested_at, retire_requested_by, retire_actor_type, retire_reason, retire_source, "
                "retire_final_status, retire_enqueue_alerted_at, lane_add_until, lane_alerted_at"
            ),
            ConditionExpression=(
                "#status IN (:approved, :processing, :granted, :finalizing) "
                "AND expires_at = :expires_at "
                "AND scheduler_name = :schedule_name" + unchecked_condition
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                **unchecked_values,
                ":expired": "expired",
                ":approved": "approved",
                ":processing": "processing",
                ":granted": "granted",
                ":finalizing": "finalizing",
                ":expires_at": expires_at,
                ":schedule_name": schedule_name,
                ":now": now,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def claim_sweep_redrive(
    request_id: str,
    *,
    schedule_name: str,
    expires_at: str,
    claimed_at: str,
    not_before: str,
) -> bool:
    """Claim one sweep re-drive of an approved row, at most one per interval and fenced to its schedule.

    Independent of ``expiry_attempts``: that is PR1's retry budget and is usually spent by the time the sweep
    looks. A missing row fails the ``#status`` condition and is never created.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET sweep_redrive_at = :now ADD sweep_redrive_count :one",
            ConditionExpression=(
                "#status = :approved AND scheduler_name = :s AND expires_at = :e "
                "AND (attribute_not_exists(sweep_redrive_at) OR sweep_redrive_at < :not_before)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":now": claimed_at,
                ":one": 1,
                ":approved": "approved",
                ":s": schedule_name,
                ":e": expires_at,
                ":not_before": not_before,
            },
        )
        return True
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        return False


def mark_expiry_failed(request_id: str, *, expires_at: str, failed_at: str) -> bool:
    """Record that the expiry for ``expires_at`` failed, once per (row, expiry). False when it was already recorded.

    Also False for a missing row or an ``expires_at`` that is no longer the row's (never creates a row). The marker
    is intentionally left in place when the row later expires: a late expiry keeps its record.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET expiry_failed_at = :now, expiry_failed_for = :e",
            ConditionExpression=(
                "attribute_exists(request_id) AND expires_at = :e "
                "AND (attribute_not_exists(expiry_failed_for) OR expiry_failed_for <> :e)"
            ),
            ExpressionAttributeValues={":now": failed_at, ":e": expires_at},
        )
        return True
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        return False


def mark_expiry_status_alert(request_id: str, *, expires_at: str, alerted_at: str) -> bool:
    """Record that the status-write-failed ops alert went out, once per (row, expiry). False when it already did.

    Its own marker, separate from ``mark_expiry_failed``: spending that one here would suppress the
    grant.expire_failed audit row a later delete failure owes.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET expiry_status_alert_at = :now, expiry_status_alert_for = :e",
            ConditionExpression=(
                "attribute_exists(request_id) AND expires_at = :e "
                "AND (attribute_not_exists(expiry_status_alert_for) OR expiry_status_alert_for <> :e)"
            ),
            ExpressionAttributeValues={":now": alerted_at, ":e": expires_at},
        )
        return True
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        return False


def claim_expiry_attempt(
    request_id: str,
    *,
    schedule_name: str,
    expires_at: str,
    max_attempts: int = EXPIRY_RETRY_BUDGET,
) -> ExpiryAttempt:
    """Atomically spend one retry, fenced to the original scheduled expiry."""
    try:
        response = (
            _get_dynamodb()
            .Table(get_table_name("access_requests"))
            .update_item(
                Key={"request_id": request_id},
                UpdateExpression="ADD expiry_attempts :one",
                ConditionExpression=(
                    "scheduler_name = :s AND expires_at = :e "
                    "AND NOT (#status IN (:closed0, :closed1)) "
                    "AND (attribute_not_exists(expiry_attempts) OR expiry_attempts < :max)"
                ),
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={
                    ":one": 1,
                    ":s": schedule_name,
                    ":e": expires_at,
                    **{f":closed{i}": status for i, status in enumerate(sorted(EXPIRY_CLOSED_STATUSES))},
                    ":max": max_attempts,
                },
                ReturnValues="UPDATED_NEW",
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
        )
        return ExpiryAttempt("claimed", int(response["Attributes"]["expiry_attempts"]))
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        old = error.response.get("Item")
        if old is not None:
            old = {key: TypeDeserializer().deserialize(value) for key, value in old.items()}
        else:
            old = (
                _get_dynamodb()
                .Table(get_table_name("access_requests"))
                .get_item(
                    Key={"request_id": request_id},
                    ConsistentRead=True,
                )
                .get("Item")
            )
        if old is None:
            return ExpiryAttempt("stale", None)
        fence_matches = old.get("scheduler_name") == schedule_name and old.get("expires_at") == expires_at
        open_status = old.get("status") not in EXPIRY_CLOSED_STATUSES
        raw_attempts = old.get("expiry_attempts")
        attempts = int(raw_attempts) if raw_attempts is not None else None
        if fence_matches and open_status and attempts is not None and attempts >= max_attempts:
            return ExpiryAttempt("exhausted", attempts)
        return ExpiryAttempt("stale", attempts)


def list_requests_by_status(
    status: str,
    *,
    limit: int = 100,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """Return one page of requests in ``status`` via the ``status-index`` GSI.

    The cursor is DynamoDB's own ``LastEvaluatedKey``; ``None`` means the page
    exhausted the status. Malformed rows are skipped rather than failing the
    whole page, so one bad row cannot blind the caller to every other grant.

    The skip logs ``request_id`` where the redrive listers log only the
    exception class, because the consequence differs. A row skipped by a
    redrive lister stays pending and the next sweep retries it. Here there is
    no next sweep: a row that fails ``from_item`` while holding an active
    status is a live cloud grant that has become invisible to the operator and
    unrevokable through this engine, so the log must name it.
    """
    if not isinstance(status, str) or not status:
        raise ValueError("status must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    kwargs = {
        "IndexName": "status-index",
        "KeyConditionExpression": Key("status").eq(status),
        "Limit": limit,
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            # The row is malformed by assumption, so identifying it must not
            # itself raise -- fall back to "unknown" rather than lose the page.
            try:
                raw_request_id = item.get("request_id")
                request_id = raw_request_id if isinstance(raw_request_id, str) and raw_request_id else "unknown"
            except Exception:
                request_id = "unknown"
            logger.warning(
                "Skipping malformed request row while listing by status; this "
                "grant is invisible to and unrevokable by this engine "
                "(status=%s, request_id=%s, exception_class=%s)",
                status,
                request_id,
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


def list_requests_by_status_newest_first(
    status: str,
    *,
    limit: int = 100,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """Sibling of :func:`list_requests_by_status`, newest first via ``by_status``.

    Same call signature and malformed-row handling (skip + log ``request_id``,
    never the whole page) as :func:`list_requests_by_status` -- callers that
    fan out over several statuses can swap one for the other unchanged.

    ``list_requests_by_status`` itself is left untouched: it is shared with
    ``grant_reconciliation`` (see its own docstring and
    ``tests/test_terraform_api.py``), which has no ordering requirement and
    must not be disturbed by a UX-only ask. This function exists so
    ``core.grants.list_active_grants`` can return newest-first results for the
    Explorer without adding a GSI -- ``by_status`` already has ``created_at``
    as its range key (``infrastructure/terraform/dynamodb.tf``), and
    ``query_requests_by_status`` already queries it with
    ``ScanIndexForward: False`` for ``routers/requests.py``. This is that same
    query, kept separate so it can carry the request_id-naming log
    ``list_active_grants`` needs (see :func:`list_requests_by_status`'s
    docstring for why: an active-status row that fails to parse here is a live
    grant that becomes invisible to and unrevokable by the manual-revoke
    engine, so the log must name it -- ``_query_request_index`` behind
    ``query_requests_by_status`` only logs the exception class).
    """
    if not isinstance(status, str) or not status:
        raise ValueError("status must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    kwargs = {
        "IndexName": REQUEST_INDEX_BY_STATUS,
        "KeyConditionExpression": Key("status").eq(status),
        "Limit": limit,
        "ScanIndexForward": False,  # newest first
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            try:
                raw_request_id = item.get("request_id")
                request_id = raw_request_id if isinstance(raw_request_id, str) and raw_request_id else "unknown"
            except Exception:
                request_id = "unknown"
            logger.warning(
                "Skipping malformed request row while listing by status "
                "(newest first); this grant is invisible to and unrevokable by "
                "this engine (status=%s, request_id=%s, exception_class=%s)",
                status,
                request_id,
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


#: Attributes cleared when a grant ends definitively. Mirrors the REMOVE set of
#: :func:`expire_request_for_matching_schedule` exactly. Exported so callers that
#: hold an in-memory ``AccessRequest`` can keep it faithful to the persisted row:
#: ``save_access_request`` is a whole-item ``put_item``, so a stale object still
#: carrying these would resurrect scheduling and reconciliation metadata onto a
#: terminal record.
REVOCATION_CLEARED_ATTRIBUTES = (
    "provider_operation_id",
    "processing_attempt_id",
    "processing_started_at",
    "reconciliation_generation",
    "reconciliation_owner",
    "reconciliation_claimed_at",
    "reconciliation_alerted_at",
    "reconciliation_manual_review_at",
    "grant_expiry_due_at",
    "scheduler_arn",
    "scheduler_name",
    "expires_at",
    "finalization_started_at",
    "finalization_attempt_id",
    # The queued-retire intent and its once-only alert marker (core.sandbox.retire): a finished row carries none.
    "retire_requested_at",
    "retire_requested_by",
    "retire_actor_type",
    "retire_reason",
    "retire_source",
    "retire_final_status",
    "retire_enqueue_alerted_at",
    # OCI add-window stamp and once-only alert claim (services.lane_request_store). lane_end_requested_at and
    # lane_add_confirmed_at are deliberately NOT here: they stay on the terminal row as a record.
    "lane_add_until",
    "lane_alerted_at",
)


def revoke_request_for_actor(
    request_id: str,
    *,
    actor: str,
    expected_statuses: tuple[str, ...],
    revoked_at: str,
) -> bool:
    """Conditionally mark a request ``revoked`` on behalf of ``actor``.

    Returns ``False`` when the row is no longer in ``expected_statuses`` --
    a concurrent expiry or revocation won the race. The REMOVE set mirrors
    :func:`expire_request_for_matching_schedule` exactly: once a grant is
    definitively over, no scheduling, processing, or reconciliation metadata
    may survive to drive a later write.
    """
    for field_name, value in (
        ("request_id", request_id),
        ("actor", actor),
        ("revoked_at", revoked_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if not expected_statuses:
        raise ValueError("expected_statuses must not be empty")

    now = _utc_now().isoformat()
    values = {
        ":revoked": "revoked",
        ":actor": actor,
        ":revoked_at": revoked_at,
        ":now": now,
    }
    expected_tokens = []
    for index, expected in enumerate(expected_statuses):
        token = f":expected_{index}"
        expected_tokens.append(token)
        values[token] = expected

    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :revoked, revoked_by = :actor, "
                "revoked_at = :revoked_at, status_updated_at = :now, "
                "resolved_at = :now"
                " REMOVE " + ", ".join(REVOCATION_CLEARED_ATTRIBUTES)
            ),
            ConditionExpression=f"#status IN ({', '.join(expected_tokens)})",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_retire_requested(
    request_id: str,
    *,
    expected_statuses: tuple[str, ...],
    requested_at: str,
    requested_by: str,
    actor_type: str,
    reason: str | None,
    source: str,
    final_status: str,
) -> bool:
    """Durably record that a queued retire met a row that cannot be retired yet.

    Conditional on the row still being in ``expected_statuses`` (False when it moved on, so the caller
    re-reads). The FIRST request wins: every attribute is written with ``if_not_exists``, so a second
    request or a convergence retry never rewrites who asked or why. ``reason`` may be None.
    """
    for field_name, value in (
        ("request_id", request_id),
        ("requested_at", requested_at),
        ("requested_by", requested_by),
        ("actor_type", actor_type),
        ("source", source),
        ("final_status", final_status),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if not expected_statuses:
        raise ValueError("expected_statuses must not be empty")

    values = {
        ":at": requested_at,
        ":by": requested_by,
        ":actor_type": actor_type,
        ":source": source,
        ":final": final_status,
    }
    setters = [
        "retire_requested_at = if_not_exists(retire_requested_at, :at)",
        "retire_requested_by = if_not_exists(retire_requested_by, :by)",
        "retire_actor_type = if_not_exists(retire_actor_type, :actor_type)",
        "retire_source = if_not_exists(retire_source, :source)",
        "retire_final_status = if_not_exists(retire_final_status, :final)",
    ]
    if reason is not None:
        values[":reason"] = reason
        setters.append("retire_reason = if_not_exists(retire_reason, :reason)")
    tokens = []
    for index, expected in enumerate(expected_statuses):
        token = f":expected_{index}"
        tokens.append(token)
        values[token] = expected
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET " + ", ".join(setters),
            ConditionExpression=f"#status IN ({', '.join(tokens)})",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def claim_retire_enqueue_alert(request_id: str, *, alerted_at: str) -> bool:
    """True exactly once per request: the caller that wins sends the "could not queue" ops alert."""
    for field_name, value in (("request_id", request_id), ("alerted_at", alerted_at)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET retire_enqueue_alerted_at = :at",
            ConditionExpression="attribute_exists(request_id) AND attribute_not_exists(retire_enqueue_alerted_at)",
            ExpressionAttributeValues={":at": alerted_at},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def claim_row_alert(
    request_id: str, *, kind: str, now: datetime, window: timedelta | None = timedelta(hours=1)
) -> bool:
    """True when this caller may send the ``kind`` ops alert for the row: none was sent in the last ``window``
    (``window=None``: none was ever sent, a once-only claim of its own kind).

    A per-row, per-kind dedup for alerts a recurring pass would otherwise repeat every 15 minutes (the sandbox
    convergence's stale-row alerts). The claim time is written on the row as ``alert_<kind>_at`` (unmodeled, so a
    whole-row save may drop it: the worst case is one extra alert). ``now`` must be timezone-aware.
    """
    if not isinstance(request_id, str) or not request_id or not kind.isidentifier():
        raise ValueError("request_id and an identifier-shaped kind are required")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    attribute = f"alert_{kind}_at"
    moment = now.astimezone(timezone.utc)
    condition = "attribute_exists(request_id) AND attribute_not_exists(#attribute)"
    values = {":now": moment.isoformat()}
    if window is not None:
        condition = "attribute_exists(request_id) AND (attribute_not_exists(#attribute) OR #attribute < :cutoff)"
        values[":cutoff"] = (moment - window).isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET #attribute = :now",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#attribute": attribute},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def release_row_alert(request_id: str, *, kind: str, claimed_at: datetime) -> bool:
    """Undo a :func:`claim_row_alert` whose alert was never delivered, so the next pass re-alerts.

    Conditional on the claim value this caller wrote (``claimed_at`` is the ``now`` it passed): a concurrent
    claim that succeeded after a different release is never clobbered. True when the claim was removed.
    """
    if not isinstance(request_id, str) or not request_id or not kind.isidentifier():
        raise ValueError("request_id and an identifier-shaped kind are required")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="REMOVE #attribute",
            ConditionExpression="attribute_exists(request_id) AND #attribute = :claimed",
            ExpressionAttributeNames={"#attribute": f"alert_{kind}_at"},
            ExpressionAttributeValues={":claimed": claimed_at.astimezone(timezone.utc).isoformat()},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def ensure_legacy_schedule_name(
    request_id: str,
    *,
    scheduler_arn: str,
    schedule_name: str,
    expires_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("scheduler_arn", scheduler_arn),
        ("schedule_name", schedule_name),
        ("expires_at", expires_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if schedule_name != f"revoke-{request_id}" or "/" in schedule_name:
        raise ValueError("schedule_name must be the deterministic request schedule")
    if scheduler_arn.rsplit("/", 1)[-1] != schedule_name:
        raise ValueError("scheduler_arn must match schedule_name")

    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET scheduler_name = :schedule_name",
            ConditionExpression=(
                "#status IN (:approved, :grant_pending, :granted, :finalizing) "
                "AND scheduler_arn = :scheduler_arn "
                "AND expires_at = :expires_at "
                "AND (attribute_not_exists(scheduler_name) "
                "OR scheduler_name = :schedule_name)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":approved": "approved",
                ":grant_pending": "grant_pending",
                ":granted": "granted",
                ":finalizing": "finalizing",
                ":scheduler_arn": scheduler_arn,
                ":schedule_name": schedule_name,
                ":expires_at": expires_at,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_grant_expiry_due(
    request_id: str,
    *,
    schedule_name: str,
    expires_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("schedule_name", schedule_name),
        ("expires_at", expires_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if "/" in schedule_name:
        raise ValueError("schedule_name must not contain a path separator")

    now = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET grant_expiry_due_at = :now, status_updated_at = :now "
                "REMOVE reconciliation_alerted_at, reconciliation_manual_review_at"
            ),
            ConditionExpression=(
                "#status = :grant_pending "
                "AND scheduler_name = :schedule_name "
                "AND expires_at = :expires_at "
                "AND attribute_exists(reconciliation_generation)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":schedule_name": schedule_name,
                ":expires_at": expires_at,
                ":now": now,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def _hand_off_grant_pending_to_granted(
    request_id: str,
    *,
    extra_condition: str,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    requested_by: str,
    actor_type: str,
    reason: str | None,
    source: str,
    final_status: str,
) -> bool:
    """The fenced ``grant_pending -> granted`` write which carries the retire marker."""
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("reconciliation_owner", reconciliation_owner),
        ("requested_by", requested_by),
        ("actor_type", actor_type),
        ("source", source),
        ("final_status", final_status),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")
    now = _utc_now().isoformat()
    setters = [
        "#status = :granted",
        "status_updated_at = :now",
        "granted_at = if_not_exists(granted_at, :now)",
        "retire_requested_at = if_not_exists(retire_requested_at, :now)",
        "retire_requested_by = if_not_exists(retire_requested_by, :by)",
        "retire_actor_type = if_not_exists(retire_actor_type, :actor_type)",
        "retire_source = if_not_exists(retire_source, :source)",
        "retire_final_status = if_not_exists(retire_final_status, :final)",
    ]
    values = {
        ":granted": "granted",
        ":grant_pending": "grant_pending",
        ":attempt_id": attempt_id,
        ":operation_id": operation_id,
        ":reconciliation_generation": reconciliation_generation,
        ":reconciliation_owner": reconciliation_owner,
        ":now": now,
        ":by": requested_by,
        ":actor_type": actor_type,
        ":source": source,
        ":final": final_status,
    }
    if reason is not None:
        setters.append("retire_reason = if_not_exists(retire_reason, :reason)")
        values[":reason"] = reason
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET " + ", ".join(setters) + " REMOVE resolved_at",
            ConditionExpression=(
                "#status = :grant_pending "
                "AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND reconciliation_owner = :reconciliation_owner" + extra_condition
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def hand_off_due_grant_pending_to_granted(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    requested_by: str,
    actor_type: str,
    reason: str | None,
    source: str,
    final_status: str,
) -> bool:
    """Move a ``grant_pending`` row whose scheduled expiry is already due to ``granted``, under the
    reconciliation fence, so a queued retire can act on it (Plan 2 Task 5a, rulings R5-15 and R5-19).

    The provider confirmed the grant, so ``granted`` is true. The durable retire marker (the R5-12 attributes)
    is written in the SAME conditional update, so the intent exists the instant the row leaves
    ``grant_pending``: a crash before the enqueue still leaves a row that convergence retries from its marker.
    The first request wins (``if_not_exists``: a marker an earlier deferred retire wrote is kept).

    Nothing else changes: ``scheduler_name``, ``expires_at`` and ``grant_expiry_due_at`` stay, which is what
    the retire's schedule-fenced expiry write needs and what makes ``finalize_approval`` refuse the row. The
    normal ``grant_pending -> granted`` transition refuses a row with ``grant_expiry_due_at`` (expiry wins);
    this is the one other writer, and it requires that attribute. False when the fence no longer holds.
    """
    return _hand_off_grant_pending_to_granted(
        request_id,
        extra_condition=(
            " AND attribute_exists(grant_expiry_due_at) "
            "AND attribute_exists(scheduler_name) AND attribute_exists(expires_at)"
        ),
        attempt_id=attempt_id,
        operation_id=operation_id,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
        requested_by=requested_by,
        actor_type=actor_type,
        reason=reason,
        source=source,
        final_status=final_status,
    )


def hand_off_offboarded_grant_pending_to_granted(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    requested_by: str,
    actor_type: str,
    reason: str | None,
    source: str,
    final_status: str,
) -> bool:
    """:func:`hand_off_due_grant_pending_to_granted` for a requester who was offboarded: no expiry has to be due.

    A queued retire cannot act on ``grant_pending``, and the de-provision marker refuses the normal
    ``-> granted`` write. The retire marker written here keeps the row from being finalized.
    """
    return _hand_off_grant_pending_to_granted(
        request_id,
        extra_condition="",
        attempt_id=attempt_id,
        operation_id=operation_id,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
        requested_by=requested_by,
        actor_type=actor_type,
        reason=reason,
        source=source,
        final_status=final_status,
    )


def mark_invariant_alerted(
    request_id: str,
    *,
    kind: str,
    alerted_at: str,
    previous_at: str | None,
    previous_kind: str | None,
) -> bool:
    """Claim the per-(row, kind) alert for one tick. False means another tick won.

    The condition compares against the mark the caller read, so two ticks
    racing on the same row cannot both page. A missing row is False, never an
    upsert.
    """
    for field_name, value in (("request_id", request_id), ("kind", kind), ("alerted_at", alerted_at)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    # The condition mirrors the mark as read, field by field. A half-set mark (one field
    # present) is a real row state, not a caller error: it must not abort the tick.
    names = {"#at": "invariant_alerted_at", "#kind": "invariant_alerted_kind"}
    values = {":at": alerted_at, ":kind": kind}
    clauses = ["attribute_exists(request_id)"]
    if previous_at is None:
        clauses.append("attribute_not_exists(#at)")
    else:
        clauses.append("#at = :prev_at")
        values[":prev_at"] = previous_at
    if previous_kind is None:
        clauses.append("attribute_not_exists(#kind)")
    else:
        clauses.append("#kind = :prev_kind")
        values[":prev_kind"] = previous_kind
    condition = " AND ".join(clauses)
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET #at = :at, #kind = :kind",
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def expire_grant_pending_after_reconciliation(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    schedule_name: str,
    expires_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("reconciliation_owner", reconciliation_owner),
        ("schedule_name", schedule_name),
        ("expires_at", expires_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if "/" in schedule_name:
        raise ValueError("schedule_name must not contain a path separator")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")

    now = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :expired, status_updated_at = :now, resolved_at = :now "
                "REMOVE provider_operation_id, processing_attempt_id, "
                "processing_started_at, reconciliation_generation, "
                "reconciliation_owner, reconciliation_claimed_at, "
                "reconciliation_alerted_at, reconciliation_manual_review_at, "
                "grant_expiry_due_at, scheduler_arn, "
                "scheduler_name, expires_at, "
                "retire_requested_at, retire_requested_by, retire_actor_type, retire_reason, "
                "retire_source, retire_final_status, retire_enqueue_alerted_at, lane_add_until, lane_alerted_at"
            ),
            ConditionExpression=(
                "#status = :grant_pending "
                "AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND reconciliation_owner = :reconciliation_owner "
                "AND scheduler_name = :schedule_name "
                "AND expires_at = :expires_at "
                "AND attribute_exists(grant_expiry_due_at)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":expired": "expired",
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":reconciliation_generation": reconciliation_generation,
                ":reconciliation_owner": reconciliation_owner,
                ":schedule_name": schedule_name,
                ":expires_at": expires_at,
                ":now": now,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


#: The writes which record a grant are checked against the de-provision marker. That check reads a table which this
#: module's importers must not reach, so ``services.grant_writes`` composes them from the builders below.
_RECORDS_A_GRANT = "this write records a grant: use services.grant_writes"


def _request_status_write(
    request_id: str,
    *,
    expected_statuses: tuple[str, ...],
    status: str,
    approver_id: str | None = None,
    resolved: bool = False,
    finalization_attempt_id: str | None = None,
) -> dict:
    """``update_item``'s expression arguments for a request status transition."""
    if not expected_statuses:
        raise ValueError("expected_statuses must not be empty")

    now = _utc_now().isoformat()
    names = {"#status": "status"}
    values = {":status": status, ":updated_at": now}
    setters = ["#status = :status", "status_updated_at = :updated_at"]
    removals = []

    if approver_id is not None:
        setters.append("approver_id = :approver_id")
        values[":approver_id"] = approver_id
    if status == "processing":
        setters.append("processing_started_at = :updated_at")
    elif status == "finalizing":
        setters.append("finalization_started_at = :updated_at")
    elif status == "granted" and set(expected_statuses) == {"processing"}:
        setters.append("granted_at = if_not_exists(granted_at, :updated_at)")

    if resolved:
        setters.append("resolved_at = :updated_at")
    else:
        removals.append("resolved_at")

    expected_tokens = []
    for index, expected in enumerate(expected_statuses):
        token = f":expected_{index}"
        expected_tokens.append(token)
        values[token] = expected

    condition_expression = f"#status IN ({', '.join(expected_tokens)})"
    if finalization_attempt_id is not None:
        if not isinstance(finalization_attempt_id, str) or not finalization_attempt_id:
            raise ValueError("finalization_attempt_id must be a non-empty string")
        values[":finalization_attempt_id"] = finalization_attempt_id
        condition_expression += " AND finalization_attempt_id = :finalization_attempt_id"

    update_expression = "SET " + ", ".join(setters)
    if removals:
        update_expression += " REMOVE " + ", ".join(removals)

    return {
        "UpdateExpression": update_expression,
        "ConditionExpression": condition_expression,
        "ExpressionAttributeValues": values,
        "ExpressionAttributeNames": names,
    }


def transition_request_status(
    request_id: str,
    *,
    expected_statuses: tuple[str, ...],
    status: str,
    approver_id: str | None = None,
    resolved: bool = False,
    finalization_attempt_id: str | None = None,
) -> bool:
    """A plain conditional status transition. ``finalizing -> approved`` is ``services.grant_writes``' to make."""
    if status == "approved" and set(expected_statuses) == {"finalizing"}:
        raise ValueError(_RECORDS_A_GRANT)
    write = _request_status_write(
        request_id,
        expected_statuses=expected_statuses,
        status=status,
        approver_id=approver_id,
        resolved=resolved,
        finalization_attempt_id=finalization_attempt_id,
    )
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(Key={"request_id": request_id}, **write)
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


# --- Agent-session decision transitions (Task 6: src/core/agent_grants.py) -
#
# Both helpers are conditional UpdateItems, same shape as
# transition_request_status above, but each also stamps the agent-specific
# decision fields the generic helper knows nothing about
# (owner_confirmed_by/_at, admin_approver_id/admin_decided_at) -- kept
# SEPARATE from each other and from approver_id/resolved_at deliberately,
# per Task 6's brief: admin_approver_id is distinct from the legacy
# approver_id, which stays None for every agent_session row.


def transition_agent_owner_decision(
    request_id: str,
    *,
    expected_status: str,
    next_status: str,
    owner_confirmed_by: str,
    owner_confirmed_at: str,
    resolved: bool,
    denial_reason: str | None = None,
) -> bool:
    update_expression = (
        "SET #status = :next_status, status_updated_at = :now, "
        "owner_confirmed_by = :owner_confirmed_by, owner_confirmed_at = :owner_confirmed_at, "
        "owner_confirmation_status = :next_status"
    )
    values = {
        ":expected_status": expected_status,
        ":next_status": next_status,
        ":now": _utc_now().isoformat(),
        ":owner_confirmed_by": owner_confirmed_by,
        ":owner_confirmed_at": owner_confirmed_at,
    }
    if resolved:
        update_expression += ", resolved_at = :now"
    if denial_reason is not None:
        update_expression += ", denial_reason = :denial_reason"
        values[":denial_reason"] = denial_reason
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=update_expression,
            ConditionExpression="#status = :expected_status",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def transition_agent_admin_decision(
    request_id: str,
    *,
    expected_status: str,
    next_status: str,
    admin_approver_id: str,
    admin_decided_at: str,
    denial_reason: str | None = None,
) -> bool:
    update_expression = (
        "SET #status = :next_status, status_updated_at = :now, resolved_at = :now, "
        "admin_approver_id = :admin_approver_id, admin_decided_at = :admin_decided_at, "
        "admin_decision_status = :next_status"
    )
    values = {
        ":expected_status": expected_status,
        ":next_status": next_status,
        ":now": _utc_now().isoformat(),
        ":admin_approver_id": admin_approver_id,
        ":admin_decided_at": admin_decided_at,
    }
    if denial_reason is not None:
        update_expression += ", denial_reason = :denial_reason"
        values[":denial_reason"] = denial_reason
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=update_expression,
            ConditionExpression="#status = :expected_status",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def latest_agent_credential_expiry(request_id: str) -> Optional[str]:
    """When the last credential recorded for ``request_id`` in the issuance ledger expires.

    ``None`` when the ledger has no row for it. A read failure or a malformed row raises.
    Read with short timeouts and no SDK retries: a revocation waits on the answer.
    """
    table = get_interaction_dynamodb().Table(get_table_name("agent_issuances"))
    query = {"KeyConditionExpression": Key("request_id").eq(request_id), "ConsistentRead": True}
    latest = None
    while True:
        page = table.query(**query)
        for item in page.get("Items", []):
            expiry = datetime.fromisoformat(item["issued_at"]) + timedelta(seconds=int(item["ttl_seconds"]))
            latest = expiry if latest is None else max(latest, expiry)
        if not page.get("LastEvaluatedKey"):
            return latest.isoformat() if latest else None
        query["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def claim_request_processing(
    request_id: str,
    *,
    approver_id: str,
    attempt_id: str,
    lease_seconds: int,
    approval_started_at: Optional[str] = None,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("approver_id", approver_id),
        ("attempt_id", attempt_id),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds <= 0:
        raise ValueError("lease_seconds must be a positive integer")

    now = _utc_now()
    now_iso = now.isoformat()
    stale_before = (now - timedelta(seconds=lease_seconds)).isoformat()
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    try:
        table.update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :processing, status_updated_at = :now, "
                "processing_started_at = :now, processing_attempt_id = :attempt_id, "
                "approver_id = :approver_id, approval_started_at = :approval_started_at "
                "REMOVE resolved_at, denial_reason, provider_operation_id, grant_started_at, "
                "granted_at, scheduler_arn, scheduler_name, expires_at, "
                "provider_principal_id, provider_permission_id, "
                "reconciliation_generation, reconciliation_owner, "
                "reconciliation_claimed_at, reconciliation_alerted_at, "
                "reconciliation_manual_review_at, grant_expiry_due_at, "
                "superseded_by_request_id, "
                # Oracle Cloud records of the PREVIOUS attempt: a spent once-only alert claim would suppress the
                # new attempt's stuck-pending alert, and a stale confirmation would make drift expect a member early.
                # lane_end_requested_at (the end-intent fence) and lane_add_until (the late-add bound a later
                # end-mark reads) are deliberately kept: clearing either could let an ended request be re-added.
                "lane_alerted_at, lane_add_confirmed_at, "
                # The previous attempt's stored member, first-removal mark and removal outcome.
                "lane_member, lane_end_outcome, lane_remove_sent_at"
            ),
            ConditionExpression=("#status = :pending OR (#status = :failed AND attribute_not_exists(scheduler_arn))"),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":pending": "pending",
                ":failed": "failed",
                ":processing": "processing",
                ":now": now_iso,
                ":attempt_id": attempt_id,
                ":approver_id": approver_id,
                ":approval_started_at": approval_started_at or now_iso,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise

    try:
        table.update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :processing, status_updated_at = :now, "
                "processing_started_at = :now, processing_attempt_id = :attempt_id, "
                "approver_id = :approver_id, approval_started_at = :approval_started_at "
                "REMOVE resolved_at, denial_reason, provider_operation_id, "
                "superseded_by_request_id"
            ),
            ConditionExpression=(
                "#status = :processing AND "
                "(attribute_not_exists(processing_started_at) "
                "OR processing_started_at <= :stale_before)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":processing": "processing",
                ":now": now_iso,
                ":stale_before": stale_before,
                ":attempt_id": attempt_id,
                ":approver_id": approver_id,
                ":approval_started_at": approval_started_at or now_iso,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_direct_assignment_checked(request_id: str, attempt_id: str) -> bool:
    """Record, before the create call, that this attempt passed the existing-assignment check."""
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET direct_assignment_check = :attempt_id",
            ConditionExpression=(
                "#status = :processing AND processing_attempt_id = :attempt_id "
                "AND direct_assignment_check IN (:required, :declined)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":processing": "processing",
                ":attempt_id": attempt_id,
                ":required": "required",
                ":declined": "declined",
            },
        )
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


def release_direct_assignment_check(request_id: str, attempt_id: str, state: str) -> None:
    """Require the check again after ``attempt_id``, which passed it, definitely created nothing.

    ``state`` is ``declined`` after a create call, or the state the attempt started from when it made none.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET direct_assignment_check = :state",
            ConditionExpression="direct_assignment_check = :attempt_id",
            ExpressionAttributeValues={":attempt_id": attempt_id, ":state": state},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise


def stamp_sandbox_lease_id(request_id: str, lease_id: str) -> bool:
    """Bind a request to the sandbox lease it was authorized under (Plan 2, F2).

    Conditional: sets the id when none is recorded and accepts the same id
    again, so the binding can never move to another lease. Returns False when a
    different lease is already recorded or the request does not exist (it never
    creates a row). Any other error raises: callers refuse on it.
    """
    for field_name, value in (("request_id", request_id), ("lease_id", lease_id)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET sandbox_lease_id = :lease",
            ConditionExpression="attribute_exists(request_id) "
            "AND (attribute_not_exists(sandbox_lease_id) OR sandbox_lease_id = :lease)",
            ExpressionAttributeValues={":lease": lease_id},
        )
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


def persist_processing_grant_safety(
    request_id: str,
    *,
    attempt_id: str,
    grant_started_at: str,
    scheduler_arn: str | None = None,
    expires_at: str | None = None,
    provider_principal_id: str | None = None,
    provider_permission_id: str | None = None,
    require_direct_assignment_check: bool = False,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("grant_started_at", grant_started_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    try:
        parsed_grant_start = datetime.fromisoformat(grant_started_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("grant_started_at must be an ISO-8601 timestamp") from error
    if parsed_grant_start.tzinfo is None or parsed_grant_start.utcoffset() is None:
        raise ValueError("grant_started_at must include a timezone")
    grant_started_at = parsed_grant_start.astimezone(timezone.utc).isoformat()
    if (scheduler_arn is None) != (expires_at is None):
        raise ValueError("scheduler_arn and expires_at must be provided together")
    if scheduler_arn is not None and (
        not isinstance(scheduler_arn, str) or not scheduler_arn or not isinstance(expires_at, str) or not expires_at
    ):
        raise ValueError("schedule metadata must contain non-empty strings")
    if (provider_principal_id is None) != (provider_permission_id is None):
        raise ValueError("provider_principal_id and provider_permission_id must be provided together")
    if provider_principal_id is not None and (
        not isinstance(provider_principal_id, str)
        or not provider_principal_id
        or not isinstance(provider_permission_id, str)
        or not provider_permission_id
    ):
        raise ValueError("provider identity snapshot must contain non-empty strings")

    setters = [
        "grant_started_at = :grant_started_at",
        "granted_at = if_not_exists(granted_at, :grant_started_at)",
    ]
    values = {
        ":processing": "processing",
        ":attempt_id": attempt_id,
        ":grant_started_at": grant_started_at,
    }
    condition = (
        "#status = :processing AND processing_attempt_id = :attempt_id "
        "AND (attribute_not_exists(grant_started_at) "
        "OR grant_started_at = :grant_started_at)"
    )
    if require_direct_assignment_check:
        # if_not_exists: a mark left by an attempt that already reached the provider is never reset here.
        setters.append("direct_assignment_check = if_not_exists(direct_assignment_check, :required)")
        values[":required"] = "required"
    if scheduler_arn is not None:
        setters.extend(
            [
                "scheduler_arn = :scheduler_arn",
                "scheduler_name = :scheduler_name",
                "expires_at = :expires_at",
            ]
        )
        values[":scheduler_arn"] = scheduler_arn
        values[":scheduler_name"] = scheduler_arn.rsplit("/", 1)[-1]
        values[":expires_at"] = expires_at
    if provider_principal_id is not None:
        setters.extend(
            [
                "provider_principal_id = :provider_principal_id",
                "provider_permission_id = :provider_permission_id",
            ]
        )
        values[":provider_principal_id"] = provider_principal_id
        values[":provider_permission_id"] = provider_permission_id
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET " + ", ".join(setters),
            ConditionExpression=condition,
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


class _TransitionParts(NamedTuple):
    """The pieces of one fenced provider-request transition, before they are rendered or extended."""

    setters: list
    removals: list
    condition: str
    values: dict

    def render(self, *extra_setters: str) -> str:
        expression = "SET " + ", ".join([*self.setters, *extra_setters])
        if self.removals:
            expression += " REMOVE " + ", ".join(self.removals)
        return expression

    @property
    def update_expression(self) -> str:
        return self.render()


def _provider_transition_parts(
    *,
    expected_status: str,
    attempt_id: str,
    status: str,
    now: str,
    expected_operation_id: str | None = None,
    operation_id: str | None = None,
    grant_started_at: str | None = None,
    scheduler_arn: str | None = None,
    expires_at: str | None = None,
    reconciliation_generation: int | None = None,
    reconciliation_owner: str | None = None,
    clear_schedule: bool = False,
    denial_reason: str | None = None,
) -> _TransitionParts:
    """Pure builder for the SET / REMOVE / condition of a fenced provider-request transition.

    Arguments are already validated by the caller. Shared by ``_provider_transition_write`` and
    ``lane_request_store`` so the OCI ``-> granted`` transactions can never drift from the plain update.
    Names: ``#status`` -> ``status``.
    """
    setters = ["#status = :status", "status_updated_at = :now"]
    removals = []
    values = {
        ":expected_status": expected_status,
        ":attempt_id": attempt_id,
        ":status": status,
        ":now": now,
    }
    condition = "#status = :expected_status AND processing_attempt_id = :attempt_id"
    if expected_operation_id is not None:
        if not isinstance(expected_operation_id, str) or not expected_operation_id:
            raise ValueError("expected_operation_id must be a non-empty string")
        values[":expected_operation_id"] = expected_operation_id
        condition += " AND provider_operation_id = :expected_operation_id"
    if reconciliation_generation is not None:
        values[":reconciliation_generation"] = reconciliation_generation
        values[":reconciliation_owner"] = reconciliation_owner
        condition += (
            " AND reconciliation_generation = :reconciliation_generation"
            " AND reconciliation_owner = :reconciliation_owner"
        )
    if expected_status == "grant_pending" and status == "granted":
        condition += " AND attribute_not_exists(grant_expiry_due_at)"
    if status == "grant_pending":
        setters.append("provider_operation_id = :operation_id")
        values[":operation_id"] = operation_id
        setters.append("reconciliation_generation = :initial_generation")
        values[":initial_generation"] = 0
        if grant_started_at is not None:
            setters.append("grant_started_at = if_not_exists(grant_started_at, :grant_started_at)")
            setters.append("granted_at = if_not_exists(granted_at, :grant_started_at)")
            values[":grant_started_at"] = grant_started_at
        if scheduler_arn is not None:
            setters.extend(
                [
                    "scheduler_arn = if_not_exists(scheduler_arn, :scheduler_arn)",
                    "scheduler_name = if_not_exists(scheduler_name, :scheduler_name)",
                    "expires_at = if_not_exists(expires_at, :expires_at)",
                ]
            )
            values[":scheduler_arn"] = scheduler_arn
            values[":scheduler_name"] = scheduler_arn.rsplit("/", 1)[-1]
            values[":expires_at"] = expires_at
        removals.extend(
            [
                "resolved_at",
                "reconciliation_owner",
                "reconciliation_claimed_at",
                "reconciliation_alerted_at",
                "reconciliation_manual_review_at",
                "grant_expiry_due_at",
            ]
        )
    elif status == "granted":
        setters.append("granted_at = if_not_exists(granted_at, :now)")
        removals.append("resolved_at")
    else:
        setters.append("resolved_at = :now")
        if denial_reason is not None:
            setters.append("denial_reason = :denial_reason")
            values[":denial_reason"] = denial_reason
        removals.append("provider_operation_id")
        if clear_schedule:
            removals.extend(
                [
                    "scheduler_arn",
                    "scheduler_name",
                    "expires_at",
                    "grant_expiry_due_at",
                ]
            )
    return _TransitionParts(setters, removals, condition, values)


def _provider_transition_write(
    request_id: str,
    *,
    expected_status: str,
    attempt_id: str,
    status: str,
    expected_operation_id: str | None = None,
    operation_id: str | None = None,
    grant_started_at: str | None = None,
    scheduler_arn: str | None = None,
    expires_at: str | None = None,
    reconciliation_generation: int | None = None,
    reconciliation_owner: str | None = None,
    clear_schedule: bool = False,
    denial_reason: str | None = None,
) -> dict:
    """Validate a fenced provider-request transition and return ``update_item``'s expression arguments."""
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if status not in {"failed", "grant_pending", "granted"}:
        raise ValueError("status must be failed, grant_pending, or granted")
    if status == "grant_pending" and (not isinstance(operation_id, str) or not operation_id):
        raise ValueError("operation_id is required for grant_pending")
    if grant_started_at is not None:
        try:
            parsed_grant_start = datetime.fromisoformat(grant_started_at.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError("grant_started_at must be an ISO-8601 timestamp") from error
        if parsed_grant_start.tzinfo is None or parsed_grant_start.utcoffset() is None:
            raise ValueError("grant_started_at must include a timezone")
        grant_started_at = parsed_grant_start.astimezone(timezone.utc).isoformat()
    if (scheduler_arn is None) != (expires_at is None):
        raise ValueError("scheduler_arn and expires_at must be provided together")
    if scheduler_arn is not None and (
        not isinstance(scheduler_arn, str) or not scheduler_arn or not isinstance(expires_at, str) or not expires_at
    ):
        raise ValueError("schedule metadata must contain non-empty strings")
    if (reconciliation_generation is None) != (reconciliation_owner is None):
        raise ValueError("reconciliation_generation and reconciliation_owner must be provided together")
    if reconciliation_generation is not None:
        if (
            not isinstance(reconciliation_generation, int)
            or isinstance(reconciliation_generation, bool)
            or reconciliation_generation < 1
        ):
            raise ValueError("reconciliation_generation must be a positive integer")
        if not isinstance(reconciliation_owner, str) or not reconciliation_owner:
            raise ValueError("reconciliation_owner must be a non-empty string")
    if not isinstance(clear_schedule, bool):
        raise ValueError("clear_schedule must be a boolean")
    if clear_schedule and status != "failed":
        raise ValueError("schedule metadata can only be cleared for failed status")

    now = _utc_now().isoformat()
    parts = _provider_transition_parts(
        expected_status=expected_status,
        attempt_id=attempt_id,
        status=status,
        now=now,
        expected_operation_id=expected_operation_id,
        operation_id=operation_id,
        grant_started_at=grant_started_at,
        scheduler_arn=scheduler_arn,
        expires_at=expires_at,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
        clear_schedule=clear_schedule,
        denial_reason=denial_reason,
    )
    return {
        "UpdateExpression": parts.update_expression,
        "ConditionExpression": parts.condition,
        "ExpressionAttributeNames": {"#status": "status"},
        "ExpressionAttributeValues": parts.values,
    }


def _transition_provider_request(request_id: str, *, status: str, **transition) -> bool:
    if status == "granted":
        raise ValueError(_RECORDS_A_GRANT)
    write = _provider_transition_write(request_id, status=status, **transition)
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(Key={"request_id": request_id}, **write)
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def transition_processing_request(
    request_id: str,
    *,
    attempt_id: str,
    status: str,
    operation_id: str | None = None,
    grant_started_at: str | None = None,
    scheduler_arn: str | None = None,
    expires_at: str | None = None,
    clear_schedule: bool = False,
    denial_reason: str | None = None,
) -> bool:
    return _transition_provider_request(
        request_id,
        expected_status="processing",
        attempt_id=attempt_id,
        status=status,
        operation_id=operation_id,
        grant_started_at=grant_started_at,
        scheduler_arn=scheduler_arn,
        expires_at=expires_at,
        clear_schedule=clear_schedule,
        denial_reason=denial_reason,
    )


def transition_grant_pending_request(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    status: str,
    clear_schedule: bool = False,
    denial_reason: str | None = None,
) -> bool:
    return _transition_provider_request(
        request_id,
        expected_status="grant_pending",
        attempt_id=attempt_id,
        status=status,
        expected_operation_id=operation_id,
        reconciliation_generation=reconciliation_generation,
        reconciliation_owner=reconciliation_owner,
        clear_schedule=clear_schedule,
        denial_reason=denial_reason,
    )


def claim_grant_reconciliation(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    expected_generation: int,
    owner_id: str,
    lease_seconds: int,
    claimed_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("owner_id", owner_id),
        ("claimed_at", claimed_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if not isinstance(expected_generation, int) or isinstance(expected_generation, bool) or expected_generation < 0:
        raise ValueError("expected_generation must be a non-negative integer")
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds <= 0:
        raise ValueError("lease_seconds must be a positive integer")
    try:
        claim_timestamp = datetime.fromisoformat(claimed_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("claimed_at must be an ISO-8601 timestamp") from error
    if claim_timestamp.tzinfo is None or claim_timestamp.utcoffset() is None:
        raise ValueError("claimed_at must include a timezone")
    claim_timestamp = claim_timestamp.astimezone(timezone.utc)
    claimed_at = claim_timestamp.isoformat()

    claimed_generation = expected_generation + 1
    stale_before = (claim_timestamp - timedelta(seconds=lease_seconds)).isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET reconciliation_generation = :claimed_generation, "
                "reconciliation_owner = :owner_id, "
                "reconciliation_claimed_at = :claimed_at"
            ),
            ConditionExpression=(
                "#status = :grant_pending AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND (reconciliation_generation = :expected_generation OR "
                "(reconciliation_generation = :claimed_generation "
                "AND reconciliation_claimed_at <= :stale_before)) "
                "AND attribute_not_exists(reconciliation_alerted_at) "
                "AND attribute_not_exists(reconciliation_manual_review_at)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":expected_generation": expected_generation,
                ":claimed_generation": claimed_generation,
                ":owner_id": owner_id,
                ":claimed_at": claimed_at,
                ":stale_before": stale_before,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def release_grant_reconciliation_claim(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    reconciliation_claimed_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("reconciliation_owner", reconciliation_owner),
        ("reconciliation_claimed_at", reconciliation_claimed_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=("REMOVE reconciliation_owner, reconciliation_claimed_at"),
            ConditionExpression=(
                "#status = :grant_pending AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND reconciliation_owner = :reconciliation_owner "
                "AND reconciliation_claimed_at = :reconciliation_claimed_at"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":reconciliation_generation": reconciliation_generation,
                ":reconciliation_owner": reconciliation_owner,
                ":reconciliation_claimed_at": reconciliation_claimed_at,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def restart_grant_reconciliation_after_manual_review(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "REMOVE reconciliation_alerted_at, "
                "reconciliation_manual_review_at, reconciliation_owner, "
                "reconciliation_claimed_at"
            ),
            ConditionExpression=(
                "#status = :grant_pending AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND (attribute_exists(reconciliation_alerted_at) "
                "OR attribute_exists(reconciliation_manual_review_at))"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":reconciliation_generation": reconciliation_generation,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_grant_reconciliation_manual_review(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    reconciliation_claimed_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("reconciliation_owner", reconciliation_owner),
        ("reconciliation_claimed_at", reconciliation_claimed_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")
    now = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET reconciliation_manual_review_at = :now",
            ConditionExpression=(
                "#status = :grant_pending AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND reconciliation_owner = :reconciliation_owner "
                "AND reconciliation_claimed_at = :reconciliation_claimed_at "
                "AND attribute_not_exists(reconciliation_manual_review_at)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":reconciliation_generation": reconciliation_generation,
                ":reconciliation_owner": reconciliation_owner,
                ":reconciliation_claimed_at": reconciliation_claimed_at,
                ":now": now,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_grant_reconciliation_alerted(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    reconciliation_claimed_at: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("operation_id", operation_id),
        ("reconciliation_owner", reconciliation_owner),
        ("reconciliation_claimed_at", reconciliation_claimed_at),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")
    if (
        not isinstance(reconciliation_generation, int)
        or isinstance(reconciliation_generation, bool)
        or reconciliation_generation < 1
    ):
        raise ValueError("reconciliation_generation must be a positive integer")

    now = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET reconciliation_alerted_at = :now",
            ConditionExpression=(
                "#status = :grant_pending AND processing_attempt_id = :attempt_id "
                "AND provider_operation_id = :operation_id "
                "AND reconciliation_generation = :reconciliation_generation "
                "AND reconciliation_owner = :reconciliation_owner "
                "AND reconciliation_claimed_at = :reconciliation_claimed_at "
                "AND attribute_not_exists(reconciliation_alerted_at)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":grant_pending": "grant_pending",
                ":attempt_id": attempt_id,
                ":operation_id": operation_id,
                ":reconciliation_generation": reconciliation_generation,
                ":reconciliation_owner": reconciliation_owner,
                ":reconciliation_claimed_at": reconciliation_claimed_at,
                ":now": now,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def deny_access_request(
    request_id: str,
    *,
    approver_id: str,
    denial_attempt_id: str,
    denial_reason: str,
) -> bool:
    for field_name, value in (
        ("request_id", request_id),
        ("approver_id", approver_id),
        ("denial_attempt_id", denial_attempt_id),
        ("denial_reason", denial_reason),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field_name} must be a non-empty string")

    now = _utc_now().isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :denied, status_updated_at = :now, "
                "resolved_at = :now, approver_id = :approver_id, "
                "denial_attempt_id = :denial_attempt_id, "
                "denial_reason = :denial_reason"
            ),
            ConditionExpression="#status IN (:pending, :failed)",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":denied": "denied",
                ":pending": "pending",
                ":failed": "failed",
                ":now": now,
                ":approver_id": approver_id,
                ":denial_attempt_id": denial_attempt_id,
                ":denial_reason": denial_reason,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


#: Machine-parseable reason on a replaced row. Durable evidence of the
#: relationship even if the request.replaced audit pair is lost (emit() runs
#: after this write and is not crash-safe).
REPLACED_DENIAL_REASON_PREFIX = "replaced_by:"

_ITEM_DESERIALIZER = TypeDeserializer()


def replace_pending_request_row(
    request_id: str, *, replaced_by_request_id: str
) -> tuple[bool, Optional[AccessRequest]]:
    """Deny ``request_id`` because its own requester replaced it with ``replaced_by_request_id``.

    ONE conditional UpdateItem; no retry, no re-read. Fenced on
    ``status = pending`` ONLY (never deny's ``pending OR failed``: a failed row
    is redrivable) AND an automated source AND no agent-session kind AND no
    schedule -- the direction rule is enforced by the store too, not only by
    core.request_replacement.replacement_permitted.

    Returns ``(True, <row after the write>)`` on success (ReturnValues=ALL_NEW,
    so the caller redraws Slack copies from authoritative refs), or
    ``(False, <row that beat us>)`` / ``(False, None)`` when the condition
    fails (ReturnValuesOnConditionCheckFailure=ALL_OLD -- the state at the
    decisive moment, so the caller decides who won without reading again).
    Approve's claim_request_processing is serialized against this on the same
    item: exactly one of the two lands.
    """
    for name, value in (("request_id", request_id), ("replaced_by_request_id", replaced_by_request_id)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
    if request_id == replaced_by_request_id:
        raise ValueError("a request cannot replace itself")

    now = _utc_now().isoformat()
    try:
        response = (
            _get_dynamodb()
            .Table(get_table_name("access_requests"))
            .update_item(
                Key={"request_id": request_id},
                UpdateExpression=(
                    "SET #status = :denied, status_updated_at = :now, resolved_at = :now, "
                    "replaced_by_request_id = :by, denial_reason = :reason"
                ),
                ConditionExpression=(
                    "#status = :pending AND #source IN (:mcp, :api) "
                    "AND attribute_not_exists(grant_kind) AND attribute_not_exists(scheduler_arn)"
                ),
                ExpressionAttributeNames={"#status": "status", "#source": "source"},
                ExpressionAttributeValues={
                    ":denied": "denied",
                    ":pending": "pending",
                    ":mcp": "mcp",
                    ":api": "api",
                    ":now": now,
                    ":by": replaced_by_request_id,
                    ":reason": f"{REPLACED_DENIAL_REASON_PREFIX}{replaced_by_request_id}",
                },
                ReturnValues="ALL_NEW",
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        # The failed-condition item comes back in wire format (the resource
        # layer does not deserialize error shapes).
        item = error.response.get("Item")
        if not item:
            return False, None
        return False, AccessRequest.from_item({k: _ITEM_DESERIALIZER.deserialize(v) for k, v in item.items()})
    return True, AccessRequest.from_item(response["Attributes"])


def claim_request_finalization(
    request_id: str,
    *,
    approver_id: str,
    attempt_id: str,
    lease_seconds: int,
    grant_timestamp_fallback: str,
) -> bool:
    if not isinstance(attempt_id, str) or not attempt_id:
        raise ValueError("attempt_id must be a non-empty string")
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds <= 0:
        raise ValueError("lease_seconds must be a positive integer")
    if not isinstance(grant_timestamp_fallback, str) or not grant_timestamp_fallback:
        raise ValueError("grant_timestamp_fallback must be an ISO-8601 timestamp")
    try:
        fallback_timestamp = datetime.fromisoformat(grant_timestamp_fallback.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("grant_timestamp_fallback must be an ISO-8601 timestamp") from error
    if fallback_timestamp.tzinfo is None or fallback_timestamp.utcoffset() is None:
        raise ValueError("grant_timestamp_fallback must include a timezone")
    grant_timestamp_fallback = fallback_timestamp.astimezone(timezone.utc).isoformat()

    now = _utc_now()
    now_iso = now.isoformat()
    stale_before = (now - timedelta(seconds=lease_seconds)).isoformat()
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=(
                "SET #status = :finalizing, status_updated_at = :now, "
                "granted_at = if_not_exists(granted_at, :grant_timestamp_fallback), "
                "finalization_started_at = :now, "
                "finalization_attempt_id = :attempt_id, approver_id = :approver_id "
                "REMOVE resolved_at"
            ),
            ConditionExpression=(
                "#status = :granted OR "
                "(#status = :finalizing AND "
                "(attribute_not_exists(finalization_started_at) "
                "OR finalization_started_at <= :stale_before))"
            ),
            ExpressionAttributeValues={
                ":granted": "granted",
                ":finalizing": "finalizing",
                ":now": now_iso,
                ":stale_before": stale_before,
                ":attempt_id": attempt_id,
                ":approver_id": approver_id,
                ":grant_timestamp_fallback": grant_timestamp_fallback,
            },
            ExpressionAttributeNames={"#status": "status"},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def update_request_schedule_metadata(
    request_id: str,
    scheduler_arn: str,
    expires_at: str,
    *,
    finalization_attempt_id: str,
) -> bool:
    if not isinstance(finalization_attempt_id, str) or not finalization_attempt_id:
        raise ValueError("finalization_attempt_id must be a non-empty string")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=("SET scheduler_arn = :arn, scheduler_name = :schedule_name, expires_at = :expires_at"),
            ConditionExpression=("#status = :finalizing AND finalization_attempt_id = :finalization_attempt_id"),
            ExpressionAttributeValues={
                ":arn": scheduler_arn,
                ":schedule_name": scheduler_arn.rsplit("/", 1)[-1],
                ":expires_at": expires_at,
                ":finalizing": "finalizing",
                ":finalization_attempt_id": finalization_attempt_id,
            },
            ExpressionAttributeNames={"#status": "status"},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def update_approval_message_coordinates(
    request_id: str,
    *,
    channel_id: str,
    message_ts: str,
) -> bool:
    """Record where the approval message lives, without touching anything else.

    A targeted two-field SET, deliberately NOT one of the fenced
    transition helpers and deliberately NOT a whole-row
    ``save_access_request``: these are display metadata, they race freely with
    the status writes the lifecycle owns, and a stale whole-row put would roll
    a concurrently-written status back to ``grant_pending``.

    The only condition is that the request EXISTS. ``update_item`` on an absent
    key creates the item, so a backfill against a deleted request would
    otherwise leave a keys-only ghost row that later reads cannot hydrate.
    Returns False in that case; every other ``ClientError`` is a real fault and
    propagates.
    """
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(channel_id, str) or not channel_id:
        raise ValueError("channel_id must be a non-empty string")
    if not isinstance(message_ts, str) or not message_ts:
        raise ValueError("message_ts must be a non-empty string")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression=("SET approval_message_channel = :channel, approval_message_ts = :ts"),
            ConditionExpression="attribute_exists(request_id)",
            ExpressionAttributeValues={
                ":channel": channel_id,
                ":ts": message_ts,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


APPROVAL_MESSAGE_REF_KINDS = frozenset({"approval", "auto_approved"})


def append_approval_message_refs(request_id: str, refs: list[dict]) -> bool:
    """Append Slack message refs to the row; display metadata only.

    A targeted ``list_append`` -- same reasoning as
    ``update_approval_message_coordinates``: never a whole-row put, never
    inside a fenced transition, so it can race the lifecycle freely. The
    ``attribute_exists`` condition stops a ghost row for a deleted request.
    """
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(refs, list) or not refs:
        raise ValueError("refs must be a non-empty list")
    for ref in refs:
        if (
            not isinstance(ref, dict)
            or ref.get("kind") not in APPROVAL_MESSAGE_REF_KINDS
            or not all(isinstance(ref.get(k), str) and ref.get(k) for k in ("channel", "ts"))
        ):
            raise ValueError("each ref needs a channel, a ts and a known kind")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET approval_message_refs = list_append(if_not_exists(approval_message_refs, :empty), :refs)",
            ConditionExpression="attribute_exists(request_id)",
            ExpressionAttributeValues={":empty": [], ":refs": [dict(r) for r in refs]},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_request_superseded(request_id: str, *, attempt_id: str, superseded_by_request_id: str) -> bool:
    """Record that this attempt's request duplicates ``superseded_by_request_id``.

    Fenced on the live processing attempt so it can only describe the attempt
    that observed the conflict. Read by core.approvals.auto_approve.
    """
    for name, value in (
        ("request_id", request_id),
        ("attempt_id", attempt_id),
        ("superseded_by_request_id", superseded_by_request_id),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET superseded_by_request_id = :by",
            ConditionExpression="#status = :processing AND processing_attempt_id = :attempt",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":by": superseded_by_request_id,
                ":processing": "processing",
                ":attempt": attempt_id,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def get_config_value(key: str, *, consistent: bool = False, dynamodb_resource=None):
    get_item_kwargs = {"Key": {"config_key": key}}
    if consistent:
        get_item_kwargs["ConsistentRead"] = True
    resource = dynamodb_resource if dynamodb_resource is not None else _get_dynamodb()
    item = resource.Table(get_table_name("config")).get_item(**get_item_kwargs).get("Item")
    if not item:
        return None
    value = item["config_value"]
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def set_config_value(key: str, value) -> None:
    """Write a config value as a native DynamoDB type (Map/List/etc.), not a JSON string."""
    _get_dynamodb().Table(get_table_name("config")).put_item(Item={"config_key": key, "config_value": value})


BATCH_GET_MAX_KEYS = 100
BATCH_GET_MAX_ATTEMPTS = 3


def batch_get_accounts_consistent(account_ids: Sequence[str]) -> tuple[list[dict], list[str]]:
    """Read account base-table rows strongly consistently; the GSI is never touched.

    Returns ``(rows_found, ids_not_found_or_still_unprocessed)``. Duplicates are
    requested once. Non-string ids are passed through so DynamoDB rejects them.
    """
    ids = list(dict.fromkeys(account_ids))
    if not ids:
        return [], []
    table_name = get_table_name("accounts")
    resource = _get_dynamodb()
    rows: list[dict] = []
    missing: list[str] = []
    for start in range(0, len(ids), BATCH_GET_MAX_KEYS):
        chunk = ids[start : start + BATCH_GET_MAX_KEYS]
        found: set = set()
        keys = [{"account_id": account_id} for account_id in chunk]
        for _attempt in range(BATCH_GET_MAX_ATTEMPTS):
            response = resource.batch_get_item(RequestItems={table_name: {"Keys": keys, "ConsistentRead": True}})
            for row in response.get("Responses", {}).get(table_name, []):
                rows.append(row)
                found.add(row.get("account_id"))
            keys = response.get("UnprocessedKeys", {}).get(table_name, {}).get("Keys", [])
            if not keys:
                break
        missing.extend(account_id for account_id in chunk if account_id not in found)
    return rows, missing


def put_config_value_if_newer(config_key: str, value: dict, *, force: bool = False) -> bool:
    """Write a generation-stamped config value unless the stored one is at least as new.

    Returns False when the fence refuses the write. ``force`` writes unconditionally.
    """
    kwargs: dict = {"Item": {"config_key": config_key, "config_value": value}}
    if not force:
        kwargs["ConditionExpression"] = "attribute_not_exists(config_key) OR config_value.generation < :generation"
        kwargs["ExpressionAttributeValues"] = {":generation": value["generation"]}
    try:
        _get_dynamodb().Table(get_table_name("config")).put_item(**kwargs)
    except ClientError as error:
        if _is_conditional_failure(error):
            return False
        raise
    return True


def update_account_available_roles(account_id: str, available_roles: list) -> None:
    """Write an OPEN row's roles. Also drops `available_roles_stash`: a row being written here is no
    longer closed, so whatever it stashed has either just been restored or is superseded."""
    _get_dynamodb().Table(get_table_name("accounts")).update_item(
        Key={"account_id": account_id},
        UpdateExpression="SET available_roles = :roles REMOVE available_roles_stash",
        ExpressionAttributeValues={":roles": available_roles},
    )


def set_pool_account_available_roles(account_id: str, available_roles: list) -> None:
    """Open a LEASED sandbox pool row with the pool roles, leaving `available_roles_stash` untouched.

    Unlike `update_account_available_roles`, this keeps the stash the close wrote: a pool row is
    closed again when the lease ends, and the roles it held before it joined the pool are not ours to drop.
    Refused (``ConditionalCheckFailed``) for a row that is not a pool account.
    """
    _get_dynamodb().Table(get_table_name("accounts")).update_item(
        Key={"account_id": account_id},
        UpdateExpression="SET available_roles = :roles",
        ConditionExpression="attribute_exists(account_id) AND sandbox_pool = :pool",
        ExpressionAttributeValues={":roles": available_roles, ":pool": True},
    )


def close_account_available_roles(account_id: str) -> None:
    """Close a row (empty catalog) without losing the roles it holds.

    The live non-empty `available_roles` is copied to `available_roles_stash` only when no stash
    exists yet, so closing twice keeps the first stash. The copy happens inside the write, from
    the live value, not from a possibly stale GSI read. A row with nothing to stash is just
    emptied. A row deleted concurrently is a no-op.
    """
    table = _get_dynamodb().Table(get_table_name("accounts"))
    try:
        table.update_item(
            Key={"account_id": account_id},
            UpdateExpression="SET available_roles_stash = if_not_exists(available_roles_stash, available_roles), "
            "available_roles = :empty",
            ConditionExpression="attribute_exists(account_id) AND attribute_exists(available_roles) "
            "AND size(available_roles) > :zero",
            ExpressionAttributeValues={":empty": [], ":zero": 0},
        )
        return
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise
    try:
        table.update_item(
            Key={"account_id": account_id},
            UpdateExpression="SET available_roles = :empty",
            ConditionExpression="attribute_exists(account_id) "
            "AND (attribute_not_exists(available_roles) OR size(available_roles) = :zero)",
            ExpressionAttributeValues={":empty": [], ":zero": 0},
        )
    except ClientError as error:
        # Lost a race with a writer that gave the row roles in between; the next sync closes it.
        if not _is_conditional_failure(error):
            raise


def set_account_sandbox_pool(account_id: str, is_pool: bool) -> None:
    """Mark or unmark an account as an AWS sandbox pool account. A row deleted concurrently is a no-op."""
    try:
        _get_dynamodb().Table(get_table_name("accounts")).update_item(
            Key={"account_id": account_id},
            UpdateExpression="SET sandbox_pool = :v",
            ConditionExpression="attribute_exists(account_id)",
            ExpressionAttributeValues={":v": is_pool},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise


def set_account_pool_classification(account_id: str, *, is_pool: bool, checked: bool) -> None:
    """Record an account's sandbox pool classification. ``checked`` is the durable marker that
    classification finished, so a skipped or crashed sync can never leave a row looking classified.
    A row deleted concurrently is a no-op.
    """
    try:
        _get_dynamodb().Table(get_table_name("accounts")).update_item(
            Key={"account_id": account_id},
            UpdateExpression="SET sandbox_pool = :pool, pool_checked = :checked",
            ConditionExpression="attribute_exists(account_id)",
            ExpressionAttributeValues={":pool": is_pool, ":checked": checked},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise


class AccountIdCollision(Exception):
    error_code = "account_id_collision"

    def __init__(self, provider: str, collisions: tuple[tuple[str, str], ...]):
        self.provider = provider
        self.collisions = collisions
        super().__init__(f"{provider}: {len(collisions)} account id collision(s)")


def sync_accounts(cloud_provider: str, fetched_accounts: list) -> dict:
    """Upsert/delete accounts for a provider based on a fresh API fetch.

    Returns a dict with keys: added, updated, deleted.
    If fetched_accounts is empty, skips all deletes (safety guard).
    """
    table = _get_dynamodb().Table(get_table_name("accounts"))
    existing = get_accounts_by_provider(cloud_provider)
    existing_by_id = {a["account_id"]: a for a in existing}

    if not fetched_accounts:
        logger.warning(f"sync_accounts: empty fetch result for {cloud_provider} — skipping to avoid accidental deletes")
        return {"added": 0, "updated": 0, "deleted": 0}

    fetched_ids = {a["account_id"] for a in fetched_accounts}
    added = updated = deleted = 0

    collisions = []
    for account in fetched_accounts:
        account_id = account["account_id"]
        account_name = account["account_name"]
        if account_id in existing_by_id:
            if existing_by_id[account_id].get("account_name") != account_name:
                try:
                    table.update_item(
                        Key={"account_id": account_id},
                        UpdateExpression="SET account_name = :name",
                        ExpressionAttributeValues={":name": account_name, ":p": cloud_provider},
                        ConditionExpression="cloud_provider = :p",
                    )
                    updated += 1
                    continue
                except ClientError as error:
                    if not _is_conditional_failure(error):
                        raise
                    owner = table.get_item(Key={"account_id": account_id}, ConsistentRead=True).get("Item")
                    if not owner or owner.get("cloud_provider") == cloud_provider:
                        continue
                    collisions.append((str(account_id), "update"))
                    logger.error(
                        "sync.account_id_collision provider=%s account_id=%s op=update",
                        cloud_provider,
                        account_id,
                    )
        else:
            try:
                table.put_item(
                    Item={
                        "account_id": account_id,
                        "account_name": account_name,
                        "cloud_provider": cloud_provider,
                    },
                    ConditionExpression="attribute_not_exists(account_id)",
                )
                added += 1
            except ClientError as error:
                if not _is_conditional_failure(error):
                    raise
                owner = table.get_item(Key={"account_id": account_id}, ConsistentRead=True).get("Item")
                if not owner:
                    continue
                if owner and owner.get("cloud_provider") == cloud_provider:
                    continue
                collisions.append((str(account_id), "put"))
                logger.error(
                    "sync.account_id_collision provider=%s account_id=%s op=put",
                    cloud_provider,
                    account_id,
                )

    for account_id in existing_by_id:
        if account_id not in fetched_ids:
            try:
                table.delete_item(
                    Key={"account_id": account_id},
                    ConditionExpression="cloud_provider = :p",
                    ExpressionAttributeValues={":p": cloud_provider},
                )
                deleted += 1
            except ClientError as error:
                if not _is_conditional_failure(error):
                    raise
                owner = table.get_item(Key={"account_id": account_id}, ConsistentRead=True).get("Item")
                if not owner or owner.get("cloud_provider") == cloud_provider:
                    continue
                collisions.append((str(account_id), "delete"))
                logger.error(
                    "sync.account_id_collision provider=%s account_id=%s op=delete",
                    cloud_provider,
                    account_id,
                )

    logger.info(f"sync_accounts [{cloud_provider}]: added={added} updated={updated} deleted={deleted}")
    if collisions:
        raise AccountIdCollision(cloud_provider, tuple(collisions))
    return {"added": added, "updated": updated, "deleted": deleted}


#: Prefixes of the composite Oracle Cloud keys (core.oci.users_cache_key); they stay as written.
_USER_KEY_PREFIXES = ("DEFAULT", "TEST")


def _user_key(value: str) -> str:
    """The users tables' key: the trimmed, lower-case address, after any tenancy prefix."""
    prefix, separator, address = value.partition("#")
    if separator and prefix in _USER_KEY_PREFIXES:
        return prefix + separator + address.strip().lower()
    return value.strip().lower()


def get_user_id(table_name: str, email: str) -> str | None:
    """Look up a cached user_id by email from a users table."""
    table = _get_dynamodb().Table(table_name)
    key = _user_key(email)
    item = table.get_item(Key={"email": key}).get("Item")
    if not item and key != email:
        # A row stored as the provider wrote it, not yet replaced by a sync.
        item = table.get_item(Key={"email": email}).get("Item")
    return item["user_id"] if item else None


def _users_by_email(table_name: str, fetched_users: list) -> dict:
    """{key: user_id}. An address shared by different users is left out and reported."""
    ids: dict[str, set] = {}
    for user in fetched_users:
        key = _user_key(user["email"])
        if key:
            ids.setdefault(key, set()).add(user["user_id"])
    ambiguous = sorted(user_id for found in ids.values() if len(found) > 1 for user_id in found)
    if ambiguous:
        logger.warning(
            "sync_users [%s]: skipped users whose addresses differ only in letter case or spacing (user_ids=%s)",
            table_name,
            ",".join(ambiguous),
        )
    return {key: next(iter(found)) for key, found in ids.items() if len(found) == 1}


def sync_users(table_name: str, fetched_users: list) -> dict:
    """Upsert/delete users in a provider users table based on a fresh API fetch.

    Returns a dict with keys: upserted, deleted.
    - Keys are the trimmed, lower-case address.
    - Writes only rows that are new or whose user_id changed.
    - If fetched_users is empty, skips all writes/deletes (safety guard).
    """
    if not fetched_users:
        logger.warning(f"sync_users: empty fetch result for {table_name} — skipping to avoid accidental deletes")
        return {"upserted": 0, "deleted": 0}

    fetched = _users_by_email(table_name, fetched_users)

    table = _get_dynamodb().Table(table_name)

    existing = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        existing.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key

    existing_by_email = {u["email"]: u["user_id"] for u in existing}
    upserted = deleted = 0

    with table.batch_writer(overwrite_by_pkeys=["email"]) as batch:
        for email, user_id in fetched.items():
            if existing_by_email.get(email) != user_id:
                batch.put_item(Item={"email": email, "user_id": user_id})
                upserted += 1

        for email in existing_by_email:
            if email not in fetched:
                batch.delete_item(Key={"email": email})
                deleted += 1

    logger.info(f"sync_users [{table_name}]: upserted={upserted} deleted={deleted}")
    return {"upserted": upserted, "deleted": deleted}


def _normalize_email(email: str) -> str:
    """Slack emails are case-insensitive; the cache key is the normalized form."""
    if not isinstance(email, str) or not email.strip():
        raise ValueError("email must be a non-empty string")
    return email.strip().lower()


def get_cached_slack_user_id(email: str) -> str | None:
    """Look up a cached Slack user ID by email in the slack_users table.

    Returns None on miss. Raises ValueError for a malformed (blank) email —
    that is not a "miss", it is an invalid argument.
    """
    table = _get_dynamodb().Table(get_table_name("slack_users"))
    item = table.get_item(Key={"email": _normalize_email(email)}).get("Item")
    if not item:
        return None
    slack_user_id = item.get("user_id")
    return slack_user_id if isinstance(slack_user_id, str) and slack_user_id else None


def put_cached_slack_user_id(email: str, slack_user_id: str) -> None:
    """Cache an email -> Slack user ID mapping in the slack_users table (last write wins).

    Stores the ID under ``user_id`` (not ``slack_user_id``) so that
    ``sync_users`` can refresh this table verbatim with no attribute
    translation.
    """
    if not isinstance(slack_user_id, str) or not slack_user_id.strip():
        raise ValueError("slack_user_id must be a non-empty string")
    table = _get_dynamodb().Table(get_table_name("slack_users"))
    table.put_item(
        Item={
            "email": _normalize_email(email),
            "user_id": slack_user_id.strip(),
        }
    )


AUDIT_QUERY_MAX_LIMIT = 200
# Sorts after any ISO-8601 timestamp prefix, so an end-of-range bound includes
# every "<end_ts>#<event_id>" composite sort key for that instant.
_AUDIT_SK_HIGH_SENTINEL = "￿"
# The creation-day window query_audit_events_for_request sweeps around its date
# hint, and how many extra hints (each adds two days) it honours: 6 + 2*5 = 16.
AUDIT_REQUEST_TIMELINE_LOOKBACK_DAYS = 3
AUDIT_REQUEST_TIMELINE_LOOKAHEAD_DAYS = 2
AUDIT_REQUEST_TIMELINE_MAX_EXTRA_HINTS = 5


def put_audit_event(event: dict) -> None:
    """Append one audit row. Raises on failure — callers decide fatality."""
    _get_dynamodb().Table(get_table_name("audit_log")).put_item(Item=event)


def query_audit_events_for_date(
    date: str,
    *,
    start_ts: Optional[str] = None,
    end_ts: Optional[str] = None,
    limit: int = 100,
    start_key: Optional[dict] = None,
    newest_first: bool = False,
) -> tuple[list[dict], Optional[dict]]:
    """One audit partition (a UTC date), ascending by timestamp unless newest_first.

    start_ts/end_ts are bare ISO-8601 timestamps; both bounds are inclusive of
    every event at that instant regardless of event_id.
    """
    if not isinstance(date, str) or not date:
        raise ValueError("date must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")
    effective_limit = min(limit, AUDIT_QUERY_MAX_LIMIT)

    condition = Key("date").eq(date)
    if start_ts and end_ts:
        condition = condition & Key("timestamp").between(start_ts, f"{end_ts}{_AUDIT_SK_HIGH_SENTINEL}")
    elif start_ts:
        condition = condition & Key("timestamp").gte(start_ts)
    elif end_ts:
        condition = condition & Key("timestamp").lte(f"{end_ts}{_AUDIT_SK_HIGH_SENTINEL}")

    kwargs = {
        "KeyConditionExpression": condition,
        "Limit": effective_limit,
        "ScanIndexForward": not newest_first,
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("audit_log")).query(**kwargs)
    return response.get("Items", []), response.get("LastEvaluatedKey")


def query_audit_events_for_request(
    request_id: str,
    *,
    date_hint: Optional[str] = None,
    extra_date_hints: Sequence[str] = (),
    limit: int = 200,
) -> list[dict]:
    """Audit timeline for one request: bounded date fan-out, filtered in-process.

    The audit table is keyed by date, so there is no request_id index. Days read
    are the window around date_hint (the creation day; default: today) plus the
    day and the next day of each parseable extra_date_hints entry (the days the
    request was resolved, granted, expired or revoked, which a long grant puts
    far from creation). Unparseable hints are ignored and at most
    AUDIT_REQUEST_TIMELINE_MAX_EXTRA_HINTS are used, so the fan-out stays
    bounded (16 days) and there are no scans.
    """
    if not isinstance(request_id, str) or not request_id:
        return []
    anchor_raw = date_hint or _utc_now().date().isoformat()
    try:
        anchor = datetime.strptime(anchor_raw[:10], "%Y-%m-%d").date()
    except ValueError:
        anchor = _utc_now().date()

    days: set = set()

    def add_day(base, offset: int) -> None:
        # A date at the calendar's end (9999-12-31) cannot form its neighbours.
        try:
            days.add(base + timedelta(days=offset))
        except OverflowError:
            pass

    for offset in range(
        -AUDIT_REQUEST_TIMELINE_LOOKBACK_DAYS,
        AUDIT_REQUEST_TIMELINE_LOOKAHEAD_DAYS + 1,
    ):
        add_day(anchor, offset)
    used = 0
    for hint in extra_date_hints:
        if used >= AUDIT_REQUEST_TIMELINE_MAX_EXTRA_HINTS:
            break
        try:
            hinted = datetime.strptime(str(hint)[:10], "%Y-%m-%d").date()
        except (ValueError, OverflowError):
            continue
        used += 1
        add_day(hinted, 0)
        add_day(hinted, 1)

    events: list[dict] = []
    for day_date in sorted(days):
        day = day_date.isoformat()
        start_key = None
        while True:
            page, start_key = query_audit_events_for_date(day, limit=AUDIT_QUERY_MAX_LIMIT, start_key=start_key)
            events.extend(e for e in page if e.get("request_id") == request_id)
            if start_key is None or len(events) >= limit:
                break
    events.sort(key=lambda e: e.get("timestamp", ""))
    return events[:limit]


# --- Access-request list index (read API) -----------------------------------
#
# ONE GSI on CloudAccess-AccessRequests: by_status, with created_at as the range
# key so a query returns newest-first without an in-process sort.
REQUEST_INDEX_BY_STATUS = "by_status"

# There is deliberately NO by_requester GSI. The design spec asks for
# ``by_requester (requester_email, created_at)``, but no ``requester_email``
# attribute exists -- AccessRequest persists via asdict(), so the real attribute
# is ``user_email``. Keying a GSI on ``user_email`` is not merely sparse, it is
# poisonous: core.requests.build_provisional writes ``user_email=""`` and
# to_item() filters only None, so the empty string reaches DynamoDB. DynamoDB
# skips indexing an ABSENT attribute but REJECTS a PutItem whose item carries a
# GSI key attribute set to "" -- so creating that index would fail EVERY
# access-request submission in production. Requester scoping is therefore done
# by post-filtering a by_status query in the API layer, which is still a Query
# and never a Scan. See TestRequestListIndexes in tests/test_dynamo.py, which
# pins this DynamoDB behavior.


def _query_request_index(
    index_name: str,
    key_name: str,
    key_value: str,
    *,
    limit: int,
    start_key: Optional[dict],
    range_condition=None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """One page of AccessRequests from a GSI, newest first. Never a scan.

    ``range_condition`` (a ``Key(...)`` condition on the index's range key) is
    ANDed into the key condition so the read is bounded, not post-filtered.

    A blank key value short-circuits: DynamoDB rejects an empty partition key,
    and there is nothing an empty key could legitimately match anyway.
    ``ClientError`` is deliberately NOT caught here -- a caller feeding a
    client-supplied ``start_key`` must translate it into its own 400.
    """
    if not isinstance(key_value, str) or not key_value:
        return [], None
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    key_condition = Key(key_name).eq(key_value)
    if range_condition is not None:
        key_condition = key_condition & range_condition
    kwargs = {
        "IndexName": index_name,
        "KeyConditionExpression": key_condition,
        "Limit": limit,
        "ScanIndexForward": False,  # newest first
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests: list[AccessRequest] = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            # One malformed row must not take down a whole page of a read API.
            logger.warning(
                "Skipping malformed request row in %s (exception_class=%s)",
                index_name,
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


def query_requests_by_status(
    status: str, *, limit: int = 25, start_key: Optional[dict] = None
) -> tuple[list[AccessRequest], Optional[dict]]:
    """Requests in one status, newest first, via the by_status GSI. No scans."""
    return _query_request_index(REQUEST_INDEX_BY_STATUS, "status", status, limit=limit, start_key=start_key)


def query_requests_by_status_between(
    status: str,
    *,
    created_from: Optional[str],
    created_before: Optional[str],
    limit: int = 25,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """Requests in one status inside a ``created_at`` window, newest first.

    ``created_from`` is inclusive and ``created_before`` is the bare
    ``YYYY-MM-DD`` of the day AFTER the last wanted day; no stored ISO
    timestamp equals a bare date, so BETWEEN's inclusive upper bound is exact.
    Either bound may be ``None``, not both.
    """
    if created_from and created_before:
        window = Key("created_at").between(created_from, created_before)
    elif created_from:
        window = Key("created_at").gte(created_from)
    elif created_before:
        window = Key("created_at").lt(created_before)
    else:
        raise ValueError("at least one of created_from / created_before is required")
    return _query_request_index(
        REQUEST_INDEX_BY_STATUS, "status", status, limit=limit, start_key=start_key, range_condition=window
    )


def query_requests_by_status_created_after(
    status: str,
    created_after_iso: str,
    *,
    limit: int = 100,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """One page of requests in ``status`` with ``created_at > created_after_iso``, newest first.

    The ``by_status`` GSI with its range key bounded in the
    KeyConditionExpression, so a caller reads only rows inside the window --
    never a Scan, and never the whole partition. Unlike
    :func:`query_agent_requests_by_status_since` it carries no ``grant_kind``
    filter: the caller decides what to exclude. GSI reads are eventually
    consistent only; a caller that acts on a hit must confirm it with
    :func:`get_access_request` (``consistent=True``).
    """
    if not isinstance(status, str) or not status:
        return [], None
    if not isinstance(created_after_iso, str) or not created_after_iso:
        raise ValueError("created_after_iso must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    kwargs = {
        "IndexName": REQUEST_INDEX_BY_STATUS,
        "KeyConditionExpression": Key("status").eq(status) & Key("created_at").gt(created_after_iso),
        "Limit": limit,
        "ScanIndexForward": False,  # newest first
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests: list[AccessRequest] = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            raw_request_id = item.get("request_id") if isinstance(item, dict) else None
            logger.warning(
                "Skipping malformed request row in %s (status=%s, request_id=%s, exception_class=%s)",
                REQUEST_INDEX_BY_STATUS,
                status,
                raw_request_id if isinstance(raw_request_id, str) and raw_request_id else "unknown",
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


def query_requests_by_status_oldest_first(
    status: str,
    *,
    limit: int = 100,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """One page of requests in ``status``, oldest ``created_at`` first (the ``by_status`` GSI; never a Scan).

    Malformed rows are skipped as :func:`query_requests_by_status_created_after` does. Eventually consistent: a
    caller that acts on a hit must make the write conditional on what it read.
    """
    if not isinstance(status, str) or not status:
        return [], None
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    kwargs = {
        "IndexName": REQUEST_INDEX_BY_STATUS,
        "KeyConditionExpression": Key("status").eq(status),
        "Limit": limit,
        "ScanIndexForward": True,  # oldest first
    }
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests: list[AccessRequest] = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            raw_request_id = item.get("request_id") if isinstance(item, dict) else None
            logger.warning(
                "Skipping malformed request row in %s (status=%s, request_id=%s, exception_class=%s)",
                REQUEST_INDEX_BY_STATUS,
                status,
                raw_request_id if isinstance(raw_request_id, str) and raw_request_id else "unknown",
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


def close_expired_agent_session(request_id: str, *, expires_at: str, closed_at: str) -> bool:
    """Move an ``approved`` agent_session row to ``expired``. False when the row no longer matches.

    The condition pins status, grant kind and the ``expires_at`` the caller read, so a human row, a row that
    already left ``approved`` and a row whose expiry moved are all left alone. Any other error re-raises.
    """
    try:
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET #status = :expired, status_updated_at = :t",
            ConditionExpression="#status = :approved AND grant_kind = :agent AND expires_at = :e",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":expired": "expired",
                ":approved": "approved",
                ":agent": "agent_session",
                ":e": expires_at,
                ":t": closed_at,
            },
        )
        return True
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        return False


#: Every status an ``agent_session`` request can currently occupy. Task 12's
#: rolling per-user limits must count a caller's agent requests regardless of
#: terminal status -- a denied or timed-out request still consumed a DM slot,
#: and a later-revoked ``approved`` row still consumed one at create time.
#: Deliberately excludes ``granted``/``finalizing``/``grant_pending``:
#: those belong to the human-grant reconciliation lifecycle
#: (src/services/grant_reconciliation.py), which agent_session rows never
#: enter in this phase (``vending_generation="none"`` -- see
#: src/core/agent_grants.py's module docstring). If a later phase starts
#: vending real credentials off an agent_session row and routes it through
#: that reconciliation machinery, this tuple must grow to match.
#:
#: Also deliberately excludes ``rejected``: that status belongs to
#: ``core.requests``'s PROVISIONAL-submission initialization-failure path
#: (``reject_submission_request``, Slack/web/API/MCP form-fill rejections
#: before a request is ever fully created), which ``create_agent_request``
#: never routes through -- an agent_session row is only ever persisted via
#: ``save_access_request`` after every validation has already passed.
#: Verified unreachable for agent_session rows, not merely unobserved.
AGENT_REQUEST_COUNTABLE_STATUSES = (
    "pending_owner_confirmation",
    "pending_admin_approval",
    "approved",
    "denied",
    "owner_confirmation_timeout",
    "revoked",
    # An agent_session row reaches ``expired`` only through
    # ``close_expired_agent_session`` (the 6-hourly sync, flag
    # agent_sessions.close_expired), never through reconciliation. Closing a row
    # must not drop it from the rolling limits it already counted toward.
    "expired",
)


def query_agent_requests_by_status_since(
    status: str,
    since_iso: str,
    *,
    requester_email: Optional[str] = None,
    limit: int = 100,
    start_key: Optional[dict] = None,
) -> tuple[list[AccessRequest], Optional[dict]]:
    """One page of requests in ``status`` with ``created_at > since_iso``, newest first.

    Same ``by_status`` GSI as :func:`query_requests_by_status`, but the range
    key (``created_at``) is bounded directly in the ``KeyConditionExpression``
    instead of post-filtered in Python -- so a caller counting "requests in
    the last hour" does not pay for reading every older row in the partition
    first. Still a Query, never a Scan.

    When ``requester_email`` is given, a server-side ``FilterExpression``
    (``grant_kind = "agent_session" AND user_email = requester_email``) is
    attached too. This is a COST REDUCTION, not the authority on identity: a
    ``FilterExpression`` equality is case-SENSITIVE, while callers of this
    module casefold ``user_email`` before comparing (see
    :func:`_walk_countable_agent_requests_since`) -- so "Dev@Acme.Example"
    would not match a filter built from "dev@acme.example". Callers must
    still post-filter with a casefolded compare; this filter only shrinks
    what a page has to carry back over the wire, not what counts as a match.
    DynamoDB also applies ``Limit`` BEFORE ``FilterExpression`` -- a filtered
    page can legitimately come back with zero matching items AND a non-null
    ``LastEvaluatedKey`` (the raw page was full of other users'/other-kind
    rows that all got filtered out). Callers must keep paging on a non-null
    cursor and never treat an empty page as "done" on its own -- the same
    gotcha this codebase already documents for the web console's list APIs.
    Consumed RCUs still reflect every row in the raw (pre-filter) page --
    the filter reduces what crosses the wire and what Python has to inspect,
    not what DynamoDB reads off disk; the page cap is what bounds the walk.
    """
    if not isinstance(status, str) or not status:
        return [], None
    if not isinstance(since_iso, str) or not since_iso:
        raise ValueError("since_iso must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")

    kwargs = {
        "IndexName": REQUEST_INDEX_BY_STATUS,
        "KeyConditionExpression": Key("status").eq(status) & Key("created_at").gt(since_iso),
        "Limit": limit,
        "ScanIndexForward": False,  # newest first
    }
    if isinstance(requester_email, str) and requester_email:
        kwargs["FilterExpression"] = Attr("grant_kind").eq("agent_session") & Attr("user_email").eq(requester_email)
    if start_key is not None:
        kwargs["ExclusiveStartKey"] = start_key

    response = _get_dynamodb().Table(get_table_name("access_requests")).query(**kwargs)
    requests: list[AccessRequest] = []
    for item in response.get("Items", []):
        try:
            requests.append(AccessRequest.from_item(item))
        except Exception as error:
            logger.warning(
                "Skipping malformed request row in %s (exception_class=%s)",
                REQUEST_INDEX_BY_STATUS,
                type(error).__name__,
            )
    return requests, response.get("LastEvaluatedKey")


#: How many pages of each status partition the rolling-limit walk reads
#: before giving up on that status. Mirrors agent_grants._DEDUPE_SCAN_MAX_PAGES
#: -- a safety stop, not an expected limit under the 10/hour and 20/day caps
#: this backs (a caller pinned at the cap has, at most, a few dozen rows per
#: status in any rolling window). Public (not a leading-underscore private
#: name) for two reasons: a forced-truncation test monkeypatches this down
#: instead of seeding hundreds of rows, and ``agent_grants._enforce_rolling_
#: limits`` reads it to put the configured page cap (as ``page_cap`` -- the
#: BUDGET the walk gave up at, not a count of pages actually consumed) into
#: the ``agent.request.rate_limit_degraded`` audit details.
AGENT_REQUEST_COUNT_MAX_PAGES = 10
AGENT_REQUEST_COUNT_PAGE_SIZE = 100


class AgentRequestWalkResult:
    """``matches`` plus whether the walk gave up early on ANY status
    partition (hit ``AGENT_REQUEST_COUNT_MAX_PAGES`` while
    ``LastEvaluatedKey`` was still non-null). ``truncated=True`` means
    ``matches`` is a possibly-incomplete undercount -- the caller must treat
    that as "cannot prove the limit is not exceeded", not as "under the
    limit", and must never silently swallow it.
    """

    __slots__ = ("matches", "truncated")

    def __init__(self, matches: list[AccessRequest], truncated: bool) -> None:
        self.matches = matches
        self.truncated = truncated


def _walk_countable_agent_requests_since(email: str, since_iso: str) -> AgentRequestWalkResult:
    """Every ``agent_session`` row belonging to ``email`` with ``created_at >
    since_iso``, across ``AGENT_REQUEST_COUNTABLE_STATUSES``. Shared walk
    behind :func:`count_agent_requests_since` and
    :func:`nth_oldest_agent_request_created_at_since` so the two never drift.

    Passes ``email`` to :func:`query_agent_requests_by_status_since` as a
    server-side ``FilterExpression`` (cost reduction only -- see that
    function's docstring for why the casefolded Python compare below remains
    the actual authority on identity) and never stops on an empty page while
    a cursor is still live: DynamoDB applies ``Limit`` before
    ``FilterExpression``, so a page can be entirely filtered away and still
    carry a non-null ``LastEvaluatedKey``.
    """
    wanted_email = email.strip().casefold() if isinstance(email, str) else ""
    if not wanted_email:
        return AgentRequestWalkResult([], False)

    matches: list[AccessRequest] = []
    truncated = False
    for status in AGENT_REQUEST_COUNTABLE_STATUSES:
        start_key = None
        pages_read = 0
        while pages_read < AGENT_REQUEST_COUNT_MAX_PAGES:
            page, start_key = query_agent_requests_by_status_since(
                status,
                since_iso,
                requester_email=email if isinstance(email, str) else None,
                limit=AGENT_REQUEST_COUNT_PAGE_SIZE,
                start_key=start_key,
            )
            pages_read += 1
            for candidate in page:
                if candidate.grant_kind != "agent_session":
                    continue
                if (candidate.user_email or "").strip().casefold() != wanted_email:
                    continue
                matches.append(candidate)
            if start_key is None:
                break
        else:
            # Exhausted the page cap with a cursor still live -- this
            # status partition may hold more matching rows this walk never
            # saw. The caller must fail OPEN (never block a request on an
            # undercount it cannot prove is complete) but must also make
            # this observable, not just a log line nobody reads.
            truncated = True
            logger.error(
                "Agent request rolling-limit walk truncated after %d pages of "
                "status=%s (email=%s, since=%s) -- undercount possible, "
                "failing open for this window",
                AGENT_REQUEST_COUNT_MAX_PAGES,
                status,
                wanted_email,
                since_iso,
            )
    return AgentRequestWalkResult(matches, truncated)


def count_agent_requests_since(email: str, since_iso: str) -> tuple[int, bool]:
    """``(count, truncated)`` of ``agent_session`` requests ``email`` created
    since ``since_iso``.

    Counts regardless of terminal status (a denied/timed-out/revoked request
    still consumed a DM slot) -- see ``AGENT_REQUEST_COUNTABLE_STATUSES``.
    Walks that fixed, small set of ``by_status`` partitions, each already
    range-bounded to ``created_at > since_iso`` at the DB level via
    :func:`query_agent_requests_by_status_since`; ``email`` reaches that
    query as BOTH a server-side ``FilterExpression`` (cost reduction) AND
    the authoritative post-filter here (casefolded, since the filter is
    case-sensitive) together with ``grant_kind == "agent_session"`` -- see
    ``_walk_countable_agent_requests_since``'s docstring. Cost is therefore
    proportional to *all* users' agent+human requests created in the window
    across these status partitions (the filter shrinks what crosses the
    wire, not what DynamoDB reads off disk), not to this caller's own rows,
    bounded by ``AGENT_REQUEST_COUNT_MAX_PAGES`` per status.

    ``truncated=True`` means the page cap was hit before a status
    partition's ``LastEvaluatedKey`` went ``None`` -- ``count`` may be an
    undercount. Callers must fail open on that (never refuse a request off
    a count that cannot be proven complete) and must surface it, not merely
    log it -- see ``src.core.agent_grants._enforce_rolling_limits``, which
    emits ``agent.request.rate_limit_degraded`` when this fires.
    """
    result = _walk_countable_agent_requests_since(email, since_iso)
    return len(result.matches), result.truncated


def nth_oldest_agent_request_created_at_since(email: str, since_iso: str, n: int) -> Optional[str]:
    """The ``n``-th oldest ``created_at`` (1-indexed) among ``email``'s
    countable agent requests since ``since_iso``, or ``None`` when fewer
    than ``n`` exist.

    Only meant to be called on the refusal path of a rolling-limit check
    (one extra walk of the same shape as :func:`count_agent_requests_since`,
    paid only when someone is actually over the cap). The caller wants the
    ``(count - limit + 1)``-th oldest row, not the single oldest: THAT is
    the row whose expiry brings the count back under the cap when
    ``count > limit`` (at ``count == limit`` the two coincide -- the
    1st-oldest row is the one that must age out).
    """
    result = _walk_countable_agent_requests_since(email, since_iso)
    created_ats = sorted(m.created_at for m in result.matches if isinstance(m.created_at, str) and m.created_at)
    if not isinstance(n, int) or n < 1 or n > len(created_ats):
        return None
    return created_ats[n - 1]


# --- Phase 5: scoped API keys (src/core/api_keys.py) ---------------------
#
# Raw table operations only. Every function here is the direct-write/scan
# boundary that tests/api/test_api_layering.py's Global Constraint (src/api/
# never writes or scans DynamoDB) polices: src/api/ must never import these
# by name. src/core/api_keys.py is the only caller.


def put_api_key_item(item: dict) -> None:
    """Insert a freshly minted key row. Fails if key_id already exists."""
    _get_dynamodb().Table(get_table_name("api_keys")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(key_id)"
    )


def get_api_key_item(key_id: str, *, table_name: str | None = None) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table((table_name or get_table_name("api_keys")))
        .get_item(Key={"key_id": key_id}, ConsistentRead=True)
        .get("Item")
    )


def scan_api_key_items() -> list[dict]:
    """Every key row, secrets and all. Small table (tens of rows); paginated scan is fine."""
    table = _get_dynamodb().Table(get_table_name("api_keys"))
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def revoke_api_key_item(key_id: str, revoked_at: str) -> bool:
    """Flip revoked=True. Returns False if unknown or already revoked (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("api_keys")).update_item(
            Key={"key_id": key_id},
            UpdateExpression="SET revoked = :true, revoked_at = :now",
            ConditionExpression="attribute_exists(key_id) AND revoked = :false",
            ExpressionAttributeValues={
                ":true": True,
                ":false": False,
                ":now": revoked_at,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def touch_api_key_last_used(key_id: str, *, now_iso: str, cutoff_iso: str) -> bool:
    """Record usage, gated by the ConditionExpression so a hot key writes at
    most once per throttle window instead of once per request."""
    try:
        _get_dynamodb().Table(get_table_name("api_keys")).update_item(
            Key={"key_id": key_id},
            UpdateExpression="SET last_used = :now",
            ConditionExpression=(
                "attribute_exists(key_id) AND (attribute_not_exists(last_used) OR last_used < :cutoff)"
            ),
            ExpressionAttributeValues={":now": now_iso, ":cutoff": cutoff_iso},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def write_api_key_bucket_tokens(
    key_id: str,
    *,
    table_name: str | None = None,
    tokens: Decimal,
    updated_at: Decimal,
    expected_tokens: Optional[Decimal],
    expected_updated_at: Optional[Decimal],
) -> bool:
    """Conditionally write a token bucket's new (tokens, updated_at) state.

    The ConditionExpression is the ONLY thing standing between two racing
    requests and minting an extra token, so it keys on the STORED TOKEN COUNT
    (``expected_tokens``) in addition to the timestamp (``expected_updated_at``).
    A timestamp-only condition is NOT vulnerable to two consumes simply
    SHARING an identical wall-clock instant -- the first writer to land moves
    ``bucket_updated_at`` forward, so the second writer's condition (matching
    the value it originally read) correctly fails regardless of whether the
    two reads happened at the same instant or not. The real hole a
    timestamp-only condition has is an INTERVENING WRITE that happens to
    leave ``bucket_updated_at`` set to exactly the value the loser already
    read -- e.g. a second, independent consume commits its own
    (tokens, updated_at) between this caller's read and write, and that
    commit's timestamp collides with what this caller is still holding as
    "expected". A timestamp-only condition cannot tell that state apart from
    "nothing changed since I read it" and would let the write land anyway,
    double-spending a token. The stored token count strictly decreases on
    every successful consume, so pinning the condition to it as well closes
    exactly that gap: a collided timestamp with a now-stale token count still
    fails the condition. ``expected_tokens``/``expected_updated_at`` being
    ``None`` means "no bucket state yet on this row" (first-ever consume),
    matched via ``attribute_not_exists`` instead.

    Returns True on a successful write, False when the condition failed
    (lost the race or the row no longer matches what was read -- caller
    re-reads and retries once). Raises for any other DynamoDB error.
    """
    values: dict = {":tokens": tokens, ":now": updated_at}
    if expected_tokens is None or expected_updated_at is None:
        condition = "attribute_exists(key_id) AND attribute_not_exists(bucket_updated_at)"
    else:
        condition = "attribute_exists(key_id) AND bucket_tokens = :expected_tokens AND bucket_updated_at = :expected_at"
        values[":expected_tokens"] = expected_tokens
        values[":expected_at"] = expected_updated_at
    try:
        _get_dynamodb().Table((table_name or get_table_name("api_keys"))).update_item(
            Key={"key_id": key_id},
            UpdateExpression="SET bucket_tokens = :tokens, bucket_updated_at = :now",
            ConditionExpression=condition,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


# --- Phase 6: SCIM bearer tokens (src/core/scim_tokens.py) ----------------
#
# Raw table operations only. Mirrors the Phase 5 api_keys shape immediately
# above: every function here is the direct-write/scan boundary that
# tests/api/test_api_layering.py's Global Constraint (src/api/ never writes
# or scans DynamoDB) polices: src/api/ must never import these by name.
# src/core/scim_tokens.py is the only caller.


def put_scim_token_item(item: dict) -> None:
    """Insert a freshly minted token row. Fails if token_id already exists."""
    _get_dynamodb().Table(get_table_name("scim_tokens")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(token_id)"
    )


def get_scim_token_item(token_id: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("scim_tokens"))
        .get_item(Key={"token_id": token_id}, ConsistentRead=True)
        .get("Item")
    )


def scan_scim_token_items() -> list[dict]:
    """Every token row, secrets and all. The table holds at most a handful of rows."""
    table = _get_dynamodb().Table(get_table_name("scim_tokens"))
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def revoke_scim_token_item(token_id: str, revoked_at: str) -> bool:
    """Flip revoked=True. Returns False if unknown or already revoked (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("scim_tokens")).update_item(
            Key={"token_id": token_id},
            UpdateExpression="SET revoked = :true, revoked_at = :now",
            ConditionExpression="attribute_exists(token_id) AND revoked = :false",
            ExpressionAttributeValues={
                ":true": True,
                ":false": False,
                ":now": revoked_at,
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def touch_scim_token_last_used(token_id: str, *, now_iso: str, cutoff_iso: str) -> bool:
    """Record SCIM token usage, at most once per throttle window.

    No ``ReturnValues``: the boundary's IAM grant requires ``NONE``. Uses the
    bounded ack-config client (0.5 s connect + 1.0 s read, one attempt: at
    most ~1.5 s) so a hung write cannot reach the boundary Lambda's 30 s timeout.
    """
    try:
        get_interaction_dynamodb().Table(get_table_name("scim_tokens")).update_item(
            Key={"token_id": token_id},
            UpdateExpression="SET last_used = :now",
            ConditionExpression=(
                "attribute_exists(token_id) AND (attribute_not_exists(last_used) OR last_used < :cutoff)"
            ),
            ExpressionAttributeValues={":now": now_iso, ":cutoff": cutoff_iso},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


# --- Phase 6: SCIM users and groups (src/core/scim_store.py) ---------------
#
# Raw table operations only. Mirrors the Phase 5 api_keys / Phase 6
# scim_tokens shapes above: every function here is the direct-write/scan
# boundary that tests/api/test_api_layering.py's Global Constraint (src/api/
# never writes or scans DynamoDB) polices, so src/api/ must never import these
# by name. src/core/scim_store.py is the only caller.
#
# NOTE ON NAMING: these names are deliberately DISTINCT from the public store
# API in src/api/scim/store.py (set_user_group_ids, add_group_member, ...).
# Every writer discovered here lands in the layering guard's
# ALL_FORBIDDEN_DYNAMO_WRITERS set, which is matched by BARE NAME against
# imports in src/api/ -- so reusing a public name here would make the public
# name unimportable from the API layer.


def put_scim_user_item(item: dict) -> None:
    """Insert a user row. Fails if scim_id already exists."""
    _get_dynamodb().Table(get_table_name("scim_users")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(scim_id)"
    )


SCIM_TOMBSTONE_PREFIX = "tombstone#"


def _scim_tombstone_id(email: str) -> str:
    import hashlib

    return SCIM_TOMBSTONE_PREFIX + hashlib.sha256(email.strip().casefold().encode()).hexdigest()


def get_scim_user_item(scim_id: str) -> Optional[dict]:
    # A tombstone is never a user: it must not be readable, listed or deleted as one.
    if isinstance(scim_id, str) and scim_id.startswith(SCIM_TOMBSTONE_PREFIX):
        return None
    return (
        _get_dynamodb()
        .Table(get_table_name("scim_users"))
        .get_item(Key={"scim_id": scim_id}, ConsistentRead=True)
        .get("Item")
    )


def put_scim_user_tombstone(email: str, deleted_at: str) -> None:
    """Record that the user with this email was deleted through SCIM.

    Keyed by a hash of the email and carrying NO ``email`` attribute, so it is
    absent from the sparse ``email-index`` GSI and never matches a lookup.
    """
    _get_dynamodb().Table(get_table_name("scim_users")).put_item(
        Item={"scim_id": _scim_tombstone_id(email), "deleted_at": deleted_at, "active": False, "tombstone": True}
    )


def get_scim_user_tombstone(email: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("scim_users"))
        .get_item(Key={"scim_id": _scim_tombstone_id(email)}, ConsistentRead=True)
        .get("Item")
    )


def query_scim_user_item_by_email(email: str) -> Optional[dict]:
    """Look the user up on the ``email-index`` GSI.

    A Query, never a Scan -- the index exists precisely so this stays O(1) as
    the directory grows. No ConsistentRead: strongly consistent reads are not
    supported on a global secondary index.
    """
    response = (
        _get_dynamodb()
        .Table(get_table_name("scim_users"))
        .query(
            IndexName="email-index",
            KeyConditionExpression=Key("email").eq(email),
            Limit=1,
        )
    )
    items = response.get("Items") or []
    return items[0] if items else None


def scan_scim_user_items() -> list[dict]:
    """Every user row. Directory-sized; the SCIM list routes page over this."""
    table = _get_dynamodb().Table(get_table_name("scim_users"))
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        items.extend(i for i in response.get("Items", []) if not i.get("tombstone"))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def update_scim_user_attributes(scim_id: str, attributes: dict, *, expected_email: Optional[str] = None) -> bool:
    """SET the given top-level attributes on an existing user row.

    Returns False if the row does not exist, or if ``expected_email`` is given and
    the row no longer holds it. Callers never pass ``group_ids`` here -- the
    derived index has its own writer below.
    """
    if not attributes:
        return True
    names = {f"#a{i}": key for i, key in enumerate(attributes)}
    values = {f":v{i}": value for i, value in enumerate(attributes.values())}
    assignments = ", ".join(f"{name} = {value}" for name, value in zip(names, values))
    condition = "attribute_exists(scim_id)"
    if expected_email is not None:
        names["#email"] = "email"
        values[":expected_email"] = expected_email
        condition += " AND #email = :expected_email"
    try:
        _get_dynamodb().Table(get_table_name("scim_users")).update_item(
            Key={"scim_id": scim_id},
            UpdateExpression=f"SET {assignments}",
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def _list_unchanged_condition(attribute: str, expected: Optional[list]) -> tuple[str, dict]:
    """The condition that a list attribute still holds what the caller read (``None``: the row had none)."""
    if expected is None:
        return f"attribute_exists(scim_id) AND attribute_not_exists({attribute})", {}
    return f"attribute_exists(scim_id) AND {attribute} = :expected", {":expected": expected}


def update_scim_user_group_ids(scim_id: str, group_ids: list, updated_at: str, *, expected: Optional[list]) -> bool:
    """Replace the DERIVED group_ids index on one user row, only if it still equals ``expected``.

    False if the row is gone or the list changed since it was read.
    """
    condition, values = _list_unchanged_condition("group_ids", expected)
    try:
        _get_dynamodb().Table(get_table_name("scim_users")).update_item(
            Key={"scim_id": scim_id},
            UpdateExpression="SET group_ids = :g, updated_at = :now",
            ConditionExpression=condition,
            ExpressionAttributeValues={":g": group_ids, ":now": updated_at, **values},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def delete_scim_user_item(scim_id: str) -> bool:
    """Delete a user row. Returns False if it was not there (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("scim_users")).delete_item(
            Key={"scim_id": scim_id},
            ConditionExpression="attribute_exists(scim_id)",
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def put_scim_group_item(item: dict) -> None:
    """Insert a group row. Fails if scim_id already exists."""
    _get_dynamodb().Table(get_table_name("scim_groups")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(scim_id)"
    )


def get_scim_group_item(scim_id: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("scim_groups"))
        .get_item(Key={"scim_id": scim_id}, ConsistentRead=True)
        .get("Item")
    )


def scan_scim_group_items() -> list[dict]:
    """Every group row. Small by nature (one row per IdP group)."""
    table = _get_dynamodb().Table(get_table_name("scim_groups"))
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


_BATCH_GET_MAX_KEYS = 100
_BATCH_GET_RETRIES = 5
_BATCH_GET_BACKOFF_SECONDS = 0.02


def batch_get_scim_group_ids(scim_ids) -> set[str]:
    """The subset of ``scim_ids`` that name an existing group row, by key.

    A keyed ``BatchGetItem`` projecting ``scim_id`` only, so the cost follows the
    number of groups the rules NAME, never the directory's membership (a Scan
    reads up to 1 MB per page before any projection or filter). Chunks of 100
    keys. ``UnprocessedKeys`` are retried up to five times; keys still
    unprocessed after that RAISE, because a group that was merely not read must
    never be mistaken for a deleted one.

    Backoff sleeps ONLY when the active resource vouches for it by offering
    ``wait_fits(seconds)`` (``GatedResource``, the interaction budget): then a
    backoff that would overrun the budget stops the lookup, fail-closed. A
    resource without that hook (any path that does not carry a Deadline, such as
    the boundary) never sleeps, so no ack path can sleep past its budget; the
    retries there are immediate and still bounded.
    """
    wanted = sorted({i for i in scim_ids if isinstance(i, str) and i})
    if not wanted:
        return set()
    table_name = get_table_name("scim_groups")
    resource = _get_dynamodb()
    found: set[str] = set()
    for start in range(0, len(wanted), _BATCH_GET_MAX_KEYS):
        pending = {
            table_name: {
                "Keys": [{"scim_id": i} for i in wanted[start : start + _BATCH_GET_MAX_KEYS]],
                "ProjectionExpression": "scim_id",
            }
        }
        for attempt in range(_BATCH_GET_RETRIES + 1):
            response = resource.batch_get_item(RequestItems=pending)
            found.update(
                item["scim_id"] for item in response.get("Responses", {}).get(table_name, []) if item.get("scim_id")
            )
            pending = response.get("UnprocessedKeys") or {}
            if not pending:
                break
            if attempt < _BATCH_GET_RETRIES:
                wait_fits = getattr(resource, "wait_fits", None)
                if wait_fits is not None:
                    delay = _BATCH_GET_BACKOFF_SECONDS * 2**attempt
                    if not wait_fits(delay):
                        raise RuntimeError("scim group lookup incomplete: interaction budget exhausted")
                    time.sleep(delay)
        else:
            raise RuntimeError("scim group lookup incomplete")
    return found


def batch_get_scim_user_items(scim_ids) -> dict[str, dict]:
    """``{scim_id: row}`` for the ids which name a user row, by key (consistent, chunks of 100).

    Keys still unprocessed after five retries RAISE: a user who was merely not read must not look unknown.
    """
    wanted = sorted({i for i in scim_ids if isinstance(i, str) and i and not i.startswith(SCIM_TOMBSTONE_PREFIX)})
    if not wanted:
        return {}
    table_name = get_table_name("scim_users")
    resource = _get_dynamodb()
    found: dict[str, dict] = {}
    for start in range(0, len(wanted), _BATCH_GET_MAX_KEYS):
        keys = [{"scim_id": i} for i in wanted[start : start + _BATCH_GET_MAX_KEYS]]
        pending = {table_name: {"Keys": keys, "ConsistentRead": True}}
        for attempt in range(_BATCH_GET_RETRIES + 1):
            response = resource.batch_get_item(RequestItems=pending)
            found.update((item["scim_id"], item) for item in response.get("Responses", {}).get(table_name, []))
            pending = response.get("UnprocessedKeys") or {}
            if not pending:
                break
            if attempt < _BATCH_GET_RETRIES:
                time.sleep(_BATCH_GET_BACKOFF_SECONDS * 2**attempt)
        else:
            raise RuntimeError("scim user lookup incomplete")
    return found


def update_scim_group_member_ids(scim_id: str, member_ids: list, updated_at: str, *, expected: Optional[list]) -> bool:
    """Replace the AUTHORITATIVE member_ids list on one group row, only if it still equals ``expected``.

    False if the row is gone or the list changed since it was read.
    """
    condition, values = _list_unchanged_condition("member_ids", expected)
    try:
        _get_dynamodb().Table(get_table_name("scim_groups")).update_item(
            Key={"scim_id": scim_id},
            UpdateExpression="SET member_ids = :m, updated_at = :now",
            ConditionExpression=condition,
            ExpressionAttributeValues={":m": member_ids, ":now": updated_at, **values},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def update_scim_group_attributes(scim_id: str, attributes: dict) -> bool:
    """SET the given top-level attributes on an existing group row.

    Returns False if the row does not exist. ``member_ids`` is deliberately NOT
    written through here -- the authoritative membership list has its own writer
    (``update_scim_group_member_ids``) so that the fail-closed ordering in
    ``src/api/scim/store.py`` has exactly one seam to sequence.
    """
    if not attributes:
        return True
    names = {f"#a{i}": key for i, key in enumerate(attributes)}
    values = {f":v{i}": value for i, value in enumerate(attributes.values())}
    assignments = ", ".join(f"{name} = {value}" for name, value in zip(names, values))
    try:
        _get_dynamodb().Table(get_table_name("scim_groups")).update_item(
            Key={"scim_id": scim_id},
            UpdateExpression=f"SET {assignments}",
            ConditionExpression="attribute_exists(scim_id)",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def delete_scim_group_item(scim_id: str) -> bool:
    """Delete a group row. Returns False if it was not there (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("scim_groups")).delete_item(
            Key={"scim_id": scim_id},
            ConditionExpression="attribute_exists(scim_id)",
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


# --- Phase 6: role policies / the ordered-ruleset document -----------------
#
# Raw table operations only, matching the scim_users/scim_groups shape above.
# src/core/policy_store.py is the only caller.
#
# NOTE ON NAMING: these carry the `_role_policy_item` suffix so they are
# DISTINCT from the public API in src/core/policy_store.py (get_ruleset /
# put_ruleset_record). Every writer/scanner discovered in this module lands
# in the api-layering guard's ALL_FORBIDDEN_DYNAMO_WRITERS set, which is
# matched by BARE NAME against imports in src/api/ -- so naming one of these
# `put_ruleset_record` would make the public `policy_store.put_ruleset_record`
# unimportable from the admin routes.
#
# scan_role_policy_items/put_role_policy_item/delete_role_policy_item have no
# caller left after Task 7 deleted the per-row engine (only get_role_policy_
# item survives, via get_ruleset) -- kept intact because Task 8's migration
# script scans the old per-row rows and deletes them once the ruleset
# document is authored.


def get_role_policy_item(policy_id: str) -> Optional[dict]:
    """One policy row by its deterministic composite key, or None.

    ConsistentRead: an admin who just saved a policy must see it enforced on
    the very next request; eventual consistency here would look like the save
    silently not taking effect.
    """
    return (
        _get_dynamodb()
        .Table(get_table_name("role_policies"))
        .get_item(Key={"policy_id": policy_id}, ConsistentRead=True)
        .get("Item")
    )


def scan_role_policy_items(*, consistent: bool = False) -> list[dict]:
    """Every policy row. The table holds tens of rows (one per policied role).

    ``consistent`` defaults to ``False`` -- a Scan is eventually consistent
    unless asked otherwise. No caller remains after Task 7 deleted the
    per-row engine; kept for Task 8's migration script, which scans every
    legacy row to translate it into the ordered-ruleset document.
    """
    table = _get_dynamodb().Table(get_table_name("role_policies"))
    items: list[dict] = []
    kwargs: dict = {}
    if consistent:
        kwargs["ConsistentRead"] = True
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def put_role_policy_item(item: dict) -> None:
    """Upsert a policy row. Deliberately unconditional: saving a policy is
    idempotent from the admin UI's point of view (edit == re-save)."""
    _get_dynamodb().Table(get_table_name("role_policies")).put_item(Item=item)


def delete_role_policy_item(policy_id: str) -> bool:
    """Delete a policy row. Returns False if it was not there (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("role_policies")).delete_item(
            Key={"policy_id": policy_id},
            ConditionExpression="attribute_exists(policy_id)",
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def put_ruleset_item(item: dict, *, expected_version: int | None) -> None:
    """Write the ordered-ruleset DOCUMENT, conditionally.

    Unlike ``put_role_policy_item`` above this is never an unconditional
    upsert: the document holds an admin-ORDERED list, and two concurrent
    writers silently clobbering each other could interleave a security-
    deciding order. ``expected_version=None`` means "create only" (the
    migration's first write); an int means "replace exactly that version".
    Raises ``src.core.errors.RulesetVersionConflict`` when the condition
    fails, so the caller can 409 instead of retrying blind.
    """
    from src.core.errors import RulesetVersionConflict

    table = _get_dynamodb().Table(get_table_name("role_policies"))
    if expected_version is None:
        kwargs = {"ConditionExpression": "attribute_not_exists(policy_id)"}
    else:
        kwargs = {
            "ConditionExpression": "version = :expected",
            "ExpressionAttributeValues": {":expected": expected_version},
        }
    try:
        table.put_item(Item=item, **kwargs)
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise RulesetVersionConflict(f"ruleset version changed (expected {expected_version})") from error
        raise


# --- Approval workflows (src/core/workflow_store.py) ------------------------
#
# Raw table operations only, matching the role-policy shape directly above.
# src/core/workflow_store.py is the only caller.
#
# NOTE ON NAMING: these carry the `_workflow_item` suffix so they are visibly
# RAW row operations, exactly like the `_role_policy_item` family above.
# Validation (>=1 condition, scim-id shapes, duration bounds) lives in
# src/core/workflows.py; these four write and read whatever they are handed.


def get_workflow_item(workflow_id: str) -> Optional[dict]:
    """One workflow row by its hash key, or None.

    Unlike ``get_role_policy_item`` above, this read is NOT ``ConsistentRead``.
    An admin who just saved a workflow could in principle see a stale row on
    the very next read-after-write; this mirrors the plan's shipped shape
    rather than adding a behavior the plan did not ask for. Flagged as a
    deliberate divergence for Task 6/9 to decide on, not silently carried.
    """
    response = _get_dynamodb().Table(get_table_name("workflows")).get_item(Key={"workflow_id": workflow_id})
    return response.get("Item")


def scan_workflow_items() -> list[dict]:
    """Every workflow row, draining every page.

    Pagination matters here in a way it does not for a keyed read: a Scan that
    stops at page one silently drops rules, and the ones it drops are whichever
    DynamoDB happened to put last -- so the failure presents as "my workflow
    does not fire sometimes" rather than as an error anyone can act on. The
    table is tens of rows, so this is one round trip in practice.

    (The shipped ``scan_role_policy_items`` directly above already paginates
    the same way; this mirrors it rather than diverging.)
    """
    table = _get_dynamodb().Table(get_table_name("workflows"))
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def put_workflow_item(item: dict) -> None:
    _get_dynamodb().Table(get_table_name("workflows")).put_item(Item=item)


def delete_workflow_item(workflow_id: str) -> bool:
    """Delete a workflow row. False when it was already absent (idempotent).

    ``ReturnValues="ALL_OLD"`` is what makes the boolean real: DynamoDB's
    DeleteItem succeeds for a nonexistent key, so without the returned
    attributes the caller could not tell "deleted" from "was never there" and
    DELETE would answer 204 for a rule that in fact still governs requests
    under a different id.

    (The shipped ``delete_role_policy_item`` above instead uses a
    ConditionExpression + exception catch to get the same boolean. Either
    shape works; this one is used here because it needs no ClientError catch.)
    """
    response = (
        _get_dynamodb()
        .Table(get_table_name("workflows"))
        .delete_item(Key={"workflow_id": workflow_id}, ReturnValues="ALL_OLD")
    )
    return bool(response.get("Attributes"))


def put_oauth_client_item(item: dict) -> None:
    """Insert a DCR client row. Fails if client_id already exists."""
    _get_dynamodb().Table(get_table_name("oauth_clients")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(client_id)"
    )


def get_oauth_client_item(client_id: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("oauth_clients"))
        .get_item(Key={"client_id": client_id}, ConsistentRead=True)
        .get("Item")
    )


def refresh_oauth_client_ttl(client_id: str, *, ttl: int) -> bool:
    """Push the row's TTL out. False when the client is unknown."""
    try:
        _get_dynamodb().Table(get_table_name("oauth_clients")).update_item(
            Key={"client_id": client_id},
            UpdateExpression="SET #ttl = :ttl",
            ConditionExpression="attribute_exists(client_id)",
            ExpressionAttributeNames={"#ttl": "ttl"},
            ExpressionAttributeValues={":ttl": ttl},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def put_oauth_flow_item(item: dict) -> None:
    """Insert a pending authorization flow. Fails if flow_id already exists."""
    _get_dynamodb().Table(get_table_name("oauth_flows")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(flow_id)"
    )


def get_oauth_flow_item(flow_id: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("oauth_flows"))
        .get_item(Key={"flow_id": flow_id}, ConsistentRead=True)
        .get("Item")
    )


def update_oauth_flow_item(flow_id: str, updates: dict) -> bool:
    """Set named attributes on an existing flow. False when unknown.

    Attribute NAMES are placeholdered (#a0, #a1, ...) rather than inlined:
    `ttl` and `state` are DynamoDB reserved words, and this same helper writes
    both the identity attach (email/code_hash/code_salt) and any later field.
    """
    if not updates:
        return False
    names = {f"#a{index}": key for index, key in enumerate(updates)}
    values = {f":v{index}": value for index, value in enumerate(updates.values())}
    expression = "SET " + ", ".join(f"#a{index} = :v{index}" for index in range(len(updates)))
    try:
        _get_dynamodb().Table(get_table_name("oauth_flows")).update_item(
            Key={"flow_id": flow_id},
            UpdateExpression=expression,
            ConditionExpression="attribute_exists(flow_id)",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def mark_oauth_flow_code_used(flow_id: str) -> bool:
    """Flip code_used to True, ONLY if it is currently False.

    The ConditionExpression is the single-use guarantee itself, not a
    convenience: two concurrent redemptions of the same authorization code
    both read `code_used = False`, and this is what makes exactly one of them
    win. Returns False for the loser and for an already-used code -- the
    caller treats both as "reuse", which kills the flow.
    """
    try:
        _get_dynamodb().Table(get_table_name("oauth_flows")).update_item(
            Key={"flow_id": flow_id},
            UpdateExpression="SET code_used = :true",
            ConditionExpression="attribute_exists(flow_id) AND code_used = :false",
            ExpressionAttributeValues={":true": True, ":false": False},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def put_oauth_token_item(item: dict) -> None:
    """Insert a freshly issued token row. Fails if token_id already exists."""
    _get_dynamodb().Table(get_table_name("oauth_tokens")).put_item(
        Item=item, ConditionExpression="attribute_not_exists(token_id)"
    )


def get_oauth_token_item(token_id: str) -> Optional[dict]:
    return (
        _get_dynamodb()
        .Table(get_table_name("oauth_tokens"))
        .get_item(Key={"token_id": token_id}, ConsistentRead=True)
        .get("Item")
    )


def revoke_oauth_token_item(token_id: str, revoked_at: str) -> bool:
    """Flip revoked=True. False if unknown or already revoked (idempotent)."""
    try:
        _get_dynamodb().Table(get_table_name("oauth_tokens")).update_item(
            Key={"token_id": token_id},
            UpdateExpression="SET revoked = :true, revoked_at = :now",
            ConditionExpression="attribute_exists(token_id) AND revoked = :false",
            ExpressionAttributeValues={":true": True, ":false": False, ":now": revoked_at},
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def scan_oauth_token_items() -> list[dict]:
    """Every token row. Used ONLY by the two revoke-sweep paths (session-family
    kill on refresh reuse, and SCIM de-provision by email) -- never on the
    request hot path, where verification is a single keyed GetItem. See
    dynamodb.tf on why no GSI backs these two reads.

    Strongly consistent: a revoke must see a token issued just before it."""
    table = _get_dynamodb().Table(get_table_name("oauth_tokens"))
    items: list[dict] = []
    kwargs: dict = {"ConsistentRead": True}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def write_oauth_bucket_tokens(
    bucket_key: str,
    *,
    tokens: Decimal,
    updated_at: Decimal,
    expected_tokens: Optional[Decimal],
    expected_updated_at: Optional[Decimal],
) -> bool:
    """Conditionally write a rate-limit bucket's new state on the OauthClients
    table.

    Same algorithm and same condition discipline as
    ``write_api_key_bucket_tokens`` (see its docstring for why the condition
    keys on the stored token count AND the timestamp, not the timestamp
    alone). ONE difference, and it is load-bearing: that function conditions
    on ``attribute_exists(key_id)`` because a bucket may only exist for a real
    API key. Here the bucket key is a namespaced IP/session/client/authorize
    key (see ``src.api.oauth.rate_limit``'s ``ip_bucket_key``/
    ``session_bucket_key``/``client_bucket_key``/``authorize_bucket_key`` --
    every ``*_bucket_key`` builder in that module) with no pre-existing row
    -- so the first-ever
    write must CREATE the row. The condition is therefore
    ``attribute_not_exists(bucket_updated_at)`` with no existence
    requirement, which UpdateItem satisfies by upserting. Rows carry the same
    `ttl` attribute as everything else on this table, so a one-shot bucket
    GCs itself rather than accumulating forever. Callers MUST namespace
    ``bucket_key`` before calling this -- passing a raw client_id here
    upserts straight onto that client's own row (this is what caused the
    incident; see rate_limit.py's module docstring).
    """
    values: dict = {":tokens": tokens, ":now": updated_at, ":ttl": int(float(updated_at)) + 3600}
    if expected_tokens is None or expected_updated_at is None:
        condition = "attribute_not_exists(bucket_updated_at)"
    else:
        condition = "bucket_tokens = :expected_tokens AND bucket_updated_at = :expected_at"
        values[":expected_tokens"] = expected_tokens
        values[":expected_at"] = expected_updated_at
    try:
        _get_dynamodb().Table(get_table_name("oauth_clients")).update_item(
            Key={"client_id": bucket_key},
            UpdateExpression=(
                "SET bucket_tokens = :tokens, bucket_updated_at = :now, #ttl = if_not_exists(#ttl, :ttl)"
            ),
            ConditionExpression=condition,
            ExpressionAttributeNames={"#ttl": "ttl"},
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
