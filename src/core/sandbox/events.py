"""ISB event ingestion: events are TRIGGERS ONLY (Plan 2 Task 6; spec R10, R12, G2, H1).

ISB publishes lease and account events on its own bus in the hub account; a rule there delivers them to the bot's
events queue (runbook ``aws-sandbox-isb.md``, step 9, owned by whoever deploys ISB). One SQS record is one
EventBridge envelope. This module reads **identifiers** from it and nothing else:

* the sender: ``account`` must equal the configured ``isb_hub_account_id``;
* a lease event's ``detail.leaseId`` (ISB's id, located through ``lease_id_for_isb``) and, when that finds no
  lease, ``detail.userEmail`` (located through the holder's reservation); the envelope ``id``, which only keeps two
  distinct events from collapsing in the work queue's 5-minute deduplication window;
* an account event's ``detail.accountId``, validated as twelve digits, for the alert text.

No status, expiry, cost, account or reason in an event ever decides anything (R10): a lease event only ENQUEUES
``converge_lease`` on the lease's message group (:func:`work_hook.group_for_lease` of a consistent re-read, H1),
which re-reads ISB itself. It is never run inline (G2: a second writer beside the group). A lost, duplicated or
reordered event is repaired by the 15-minute convergence pass; the events exist to make that pass faster.

Results, per record (``handle_event_batch`` returns the SQS ``batchItemFailures`` list):

* success, a foreign sender, a well-formed event of a type this module does not act on, and an event that names
  no lease the bot knows: acked (logged);
* a malformed body, an unusable ``isb_hub_account_id`` setting, a disabled work queue, an SQS failure or any
  other exception: reported as a failure. SQS redelivers it, and after five receives it lands in the DLQ, which
  has its own alarm. A disabled work queue is a failure rather than an ack because the enqueue is the event's only
  job; the events mapping must not be switched on before the work queue is (contract-tested).

The record body is never logged: only the message id, the detail-type and the exception class.
"""

import json
import logging
import re
from decimal import Decimal

from src.core.sandbox import work_hook
from src.services import sandbox_lease_store as store
from src.services.dynamo import get_config_value
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

#: Config key (CloudAccess-Config) holding the ISB hub account's 12-digit id (a string, or the int/Decimal the
#: config reader's JSON decoding turns it into).
HUB_ACCOUNT_KEY = "isb_hub_account_id"

#: Lease detail-types. Each one enqueues ``converge_lease``; none is read for what it says happened.
LEASE_EVENT_TYPES = frozenset(
    {
        "LeaseApproved",
        "LeaseBudgetThresholdAlert",
        "LeaseDurationThresholdAlert",
        "LeaseFreezingThresholdAlert",
        "LeaseBudgetExceeded",
        "LeaseFrozen",
        "LeaseUnfrozen",
        "LeaseExpired",
        "LeaseTerminated",
        "LeaseProvisioningFailed",
    }
)
#: Account detail-types that need a human. The bot touches nothing: it tells ops which account.
ACCOUNT_ALERT_EVENT_TYPES = frozenset({"AccountCleanupFailed", "AccountQuarantined", "AccountDriftDetected"})
#: Types ISB publishes that trigger nothing here (``AssignmentCreated``/``AssignmentRemoved`` and
#: ``AccountCleanupSucceeded`` carry no lease the bot can act on; convergence sees their effects itself). A type
#: in neither set is acked the same way.
INERT_EVENT_TYPES = frozenset({"AssignmentCreated", "AssignmentRemoved", "AccountCleanupSucceeded"})

_ACCOUNT_ID = re.compile(r"[0-9]{12}")


class _Malformed(Exception):
    """The record cannot be an ISB event the bot understands: reported as a failure (poison, to the DLQ)."""


class _HubAccountUnusable(Exception):
    """``isb_hub_account_id`` is unreadable or not a non-empty string: the sender cannot be verified."""


def _normalise_hub_account(raw) -> str | None:
    """The 12-digit hub account id from whatever the config reader returned, else None.

    ``get_config_value`` json-decodes any stored string, so an id written the normal way (``"111122223333"``)
    comes back an ``int``, and a DynamoDB number comes back a ``Decimal``: both are the same id, provided they
    still have 12 digits. A number below 10**11 is REFUSED, never padded back: after JSON decoding, ``"1111"`` is
    indistinguishable from a leading-zero id that lost its zeros, and guessing turns a typo into a plausible id
    (every real event is then acked as foreign, silently). A leading-zero id must be stored as a quoted string:
    it does not parse as JSON, so the reader returns it raw. ``bool`` is an ``int`` subclass and is refused.
    """
    if isinstance(raw, bool):
        return None
    if isinstance(raw, Decimal):
        if raw != raw.to_integral_value():
            return None
        raw = int(raw)
    if isinstance(raw, int):
        raw = str(raw) if 10**11 <= raw < 10**12 else ""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    return candidate if _ACCOUNT_ID.fullmatch(candidate) else None


class _HubAccount:
    """The configured hub account id, read lazily and at most once per batch."""

    def __init__(self) -> None:
        self._loaded = False
        self._value: str | None = None

    def get(self) -> str:
        if not self._loaded:
            self._loaded = True
            try:
                raw = get_config_value(HUB_ACCOUNT_KEY)
            except Exception as error:  # noqa: BLE001 -- any read failure leaves the sender unverifiable
                logger.error("Could not read %s (exception_class=%s)", HUB_ACCOUNT_KEY, type(error).__name__)
                raw = None
            self._value = _normalise_hub_account(raw)
            if self._value is None:
                logger.error("%s is not a 12-digit account id; ISB events are refused", HUB_ACCOUNT_KEY)
        if self._value is None:
            raise _HubAccountUnusable(f"{HUB_ACCOUNT_KEY} is not usable")
        return self._value


def _text(value) -> str | None:
    """A non-empty stripped string, else None."""
    return value.strip() if isinstance(value, str) and value.strip() else None


def _printable(value, limit: int = 32) -> str:
    """An untrusted value shaped for a log line: truncated, with everything but a safe alphabet replaced."""
    return re.sub(r"[^A-Za-z0-9:._-]", "?", str(value)[:limit])


def _body(record: dict) -> dict:
    try:
        body = json.loads(record["body"])
    except (KeyError, TypeError, ValueError) as error:
        raise _Malformed("the record body is not JSON") from error
    if not isinstance(body, dict):
        raise _Malformed("the record body is not an EventBridge envelope")
    return body


def _lease_for(detail: dict) -> dict | None:
    """The bot's lease row an event points at, by identifier only; None when the bot knows none.

    ISB's lease id first. A LeaseApproved can arrive before the bot has linked ``isb_lease_id`` to its own
    lease, so an unknown id falls back to the holder named by ``userEmail``: their open lease is the one waiting.
    """
    isb_lease_id = _text(detail.get("leaseId"))
    user_email = _text(detail.get("userEmail"))
    if isb_lease_id is None and user_email is None:
        raise _Malformed("a lease event names neither a leaseId nor a userEmail")
    lease_id = store.lease_id_for_isb(isb_lease_id) if isb_lease_id else None
    if lease_id is None and user_email:
        holder = store.get_holder(user_email)
        lease_id = (holder or {}).get("open_lease_id")
    if not lease_id:
        return None
    return store.get_lease(lease_id)


def _trigger_convergence(body: dict, detail: dict, *, detail_type: str, message_id) -> None:
    lease = _lease_for(detail)
    if lease is None:
        logger.info(
            "An ISB %s event names no lease the bot knows; acked, the convergence pass handles it (message_id=%s)",
            _printable(detail_type),
            message_id,
        )
        return
    payload = {"lease_id": lease["lease_id"]}
    event_id = _text(body.get("id"))
    if event_id:
        # Identifier only. It keeps two distinct events for one lease from collapsing in the work queue's
        # 5-minute deduplication window (the second may be the one that matters); a redelivery of the SAME event
        # has the same id and still collapses.
        payload["event_id"] = event_id
    enqueue = work_hook.enqueuer()
    if enqueue is None:
        raise RuntimeError("no sandbox work enqueuer registered")
    enqueue(work_hook.CONVERGE_LEASE_ACTION, payload, group=work_hook.group_for_lease(lease))


def _alert_account(detail: dict, *, detail_type: str, client) -> None:
    account_id = _text(detail.get("accountId")) or _text(detail.get("awsAccountId"))
    account = account_id if account_id and _ACCOUNT_ID.fullmatch(account_id) else None
    where = f"account {account}" if account else "an unknown account (the event carried no valid account id)"
    delivered = notify_operators(
        client,
        reason="sandbox_account_needs_admin",
        detail=f"ISB reported {detail_type} for {where}. The bot changed nothing; fix it in ISB.",
    )
    if not delivered:
        raise RuntimeError("an operator destination could not be notified")  # redeliver: see R6-1


def _handle_record(record: dict, *, hub: _HubAccount, client) -> None:
    message_id = record.get("messageId")
    body = _body(record)
    sender = _text(body.get("account"))
    if sender is None:
        raise _Malformed("the envelope names no sender account")
    if sender != hub.get():
        logger.warning(
            "Ignoring an ISB event from an unexpected account (message_id=%s, account=%s)",
            message_id,
            _printable(sender),
        )
        return
    detail_type, detail = body.get("detail-type"), body.get("detail")
    if _text(detail_type) is None or not isinstance(detail, dict):
        raise _Malformed("the envelope has no detail-type and detail object")
    detail_type = detail_type.strip()
    if detail_type in LEASE_EVENT_TYPES:
        _trigger_convergence(body, detail, detail_type=detail_type, message_id=message_id)
    elif detail_type in ACCOUNT_ALERT_EVENT_TYPES:
        _alert_account(detail, detail_type=detail_type, client=client)
    else:
        logger.info("An ISB %s event triggers nothing here; acked (message_id=%s)", _printable(detail_type), message_id)


def handle_event_batch(records: list[dict], *, client) -> list[dict]:
    """Handle each SQS record of the events queue; the return value is the ``batchItemFailures`` list."""
    hub = _HubAccount()
    failures = []
    for record in records:
        message_id = record.get("messageId")
        try:
            _handle_record(record, hub=hub, client=client)
        except _Malformed as error:
            logger.error("Malformed ISB event reported as failed (message_id=%s, reason=%s)", message_id, error)
            failures.append({"itemIdentifier": message_id})
        except Exception as error:  # noqa: BLE001 -- one record must never stop the rest; SQS redelivers it
            logger.error(
                "ISB event failed and will be redelivered (message_id=%s, exception_class=%s)",
                message_id,
                type(error).__name__,
            )
            failures.append({"itemIdentifier": message_id})
    return failures
