"""The AWS sandbox gate: a pool account is never requestable through the normal door.

Flag-free by design (spec C12): the gate is inert only because no account is
marked ``sandbox_pool`` until ``sandbox_pool_root_ou_id`` is configured. It
imports ``src.services.dynamo``, the lease store (a leaf: boto3 and
``src.config``) and ``src.core.errors`` and nothing else, so it is safe to pull
into every closure that reaches ``core.requests``.

Plan 2 (R1): a pool account is open only for the lease its ``account#`` pointer
names, and only while that lease item (re-read with strong consistency) is
``active`` with a future ``expires_at``. A GSI row never authorizes. Any
read error refuses retryably; a missing or malformed expiry refuses.
"""

from datetime import UTC, datetime

from src.core.errors import PolicyViolation, Transient
from src.services import dynamo as dynamo_service
from src.services import sandbox_lease_store

SANDBOX_NOT_LEASED = "sandbox_not_leased"
# aws-gov is a separate org and is never gated.
SANDBOX_GATED_PROVIDER = "aws"

_MESSAGE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)

#: The Slack-visible sentence, for callers that learn of a refusal as a result
#: dict (the grant worker) rather than as the exception.
NOT_LEASED_MESSAGE = _MESSAGE


def is_sandbox_pool_account(account_id: str, *, dynamodb_resource=None) -> bool:
    """Whether the catalog row marks ``account_id`` as a sandbox pool account.

    A consistent read: the sync's mark must be visible immediately. A missing
    row is not pool. ANY read failure raises ``Transient`` -- the gate fails
    closed, never open, so a throttled read cannot turn into an allowed grant.

    ``dynamodb_resource`` lets a caller inside a latency budget (the Slack
    modal's pre-ack window) supply its bounded resource; None is the default
    resource, exactly as before.
    """
    try:
        row = dynamo_service.get_account(account_id, consistent=True, dynamodb_resource=dynamodb_resource)
    except Exception as error:  # noqa: BLE001 -- every read failure must refuse, not allow
        raise Transient(
            "Could not confirm whether this account is in the AWS sandbox pool; try again shortly.",
            reason_code="sandbox_gate_unavailable",
        ) from error
    return bool(row and row.get("sandbox_pool") is True)


def _parse_expiry(value) -> datetime | None:
    """A timezone-aware UTC instant, or None for anything that is not one.

    Accepts ISB's ``...Z`` and the store's ``+00:00``. A naive timestamp is
    refused: guessing its zone could extend access.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _authorizing_lease(account_id: str, *, now: datetime | None, dynamodb_resource) -> tuple[dict, datetime]:
    """The lease that currently opens a pool account, with its end; raises when none does.

    Only the store read sits inside the ``try``: the refusals below are this
    function's own decisions and must not be re-labelled as an unavailable read.
    """
    try:
        lease = sandbox_lease_store.current_lease_for_account(account_id, dynamodb_resource=dynamodb_resource)
    except Exception as error:  # noqa: BLE001 -- every read failure must refuse, not allow
        raise Transient(
            "Could not confirm whether this sandbox is leased; try again shortly.",
            reason_code="sandbox_gate_unavailable",
        ) from error
    if lease is None or lease.get("status") != "active" or not lease.get("lease_id"):
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {_MESSAGE}")
    expires_at = _parse_expiry(lease.get("expires_at"))
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    moment = now if now is not None else datetime.now(UTC)
    if expires_at is None or expires_at <= moment:
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {_MESSAGE}")
    return lease, expires_at


def require_sandbox_access_allowed(
    provider: str, account_id: str, *, dynamodb_resource=None, now: datetime | None = None
) -> str | None:
    """Refuse a pool account that is not under an active, unexpired lease.

    Returns the authorizing lease id for a pool account and None for any other
    account, so a caller can bind a grant to the lease it was authorized under.
    """
    if provider != SANDBOX_GATED_PROVIDER:
        return None
    if not is_sandbox_pool_account(account_id, dynamodb_resource=dynamodb_resource):
        return None
    lease, _ = _authorizing_lease(account_id, now=now, dynamodb_resource=dynamodb_resource)
    return lease["lease_id"]


def lease_end_for_grant(
    provider: str,
    account_id: str,
    *,
    expected_lease_id: str | None = None,
    now: datetime | None = None,
    dynamodb_resource=None,
) -> datetime | None:
    """The instant a grant on a pool account must end by; None for a non-pool account.

    Never falls back to "uncapped": no authorizing lease raises ``PolicyViolation``
    and an unreadable one raises ``Transient``. ``expected_lease_id`` is the lease
    the request was stamped with; a different current lease raises, so a cap is
    never taken from a lease the grant does not belong to.
    """
    if provider != SANDBOX_GATED_PROVIDER:
        return None
    if not is_sandbox_pool_account(account_id, dynamodb_resource=dynamodb_resource):
        return None
    lease, expires_at = _authorizing_lease(account_id, now=now, dynamodb_resource=dynamodb_resource)
    if expected_lease_id is not None and lease["lease_id"] != expected_lease_id:
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {_MESSAGE}")
    return expires_at


_PREFIX = f"{SANDBOX_NOT_LEASED}: "


def display_message(error: Exception) -> str:
    """The text a Slack user should see: the sentence, without the reason-code
    prefix. api/mcp keep the prefixed exception text."""
    text = str(error)
    return text[len(_PREFIX) :] if text.startswith(_PREFIX) else text


def refusal_reason(error: Exception) -> str:
    """A log-safe reason for a refusal: the gate's reason code, else the error's own code."""
    if str(error).startswith(_PREFIX):
        return SANDBOX_NOT_LEASED
    return getattr(error, "reason_code", None) or getattr(error, "code", type(error).__name__)
