"""The work-queue consumer's record handler (Plan 2 Task 5b; spec G1/G2/H1; rulings 10, 22, P11).

One SQS record is one unit of sandbox work: ``{"action", "payload"}`` in the body, the message group it arrived
on in ``attributes.MessageGroupId``. This module only ROUTES; the work itself is ``accounts.converge_account``,
``retire.retire_from_payload`` / ``retire.retire_marked_row`` and the lease handlers (``core.sandbox.lifecycle``)
in :data:`LEASE_HANDLERS`.

* **Consumption is gated by the event source mapping alone.** A record in hand proves the queue is live; nothing
  here reads ``SANDBOX_WORK_QUEUE_ENABLED`` (the ``live`` alias can still carry ``false`` right after the flip
  apply or after a rollback). The entrypoint decides whether a record is ours (by ``eventSourceARN``, never by a
  field in the body) and never calls this for a direct invoke.
* **Lease work forwards on arrival (H1).** The lease is re-read first; when it now has an account, the same
  action and payload go to ``account#<id>`` and nothing else happens, no state change. The forwarder is
  ``work.forward_if_assigned``, registered with ``work_hook`` by the entrypoint: this module never imports
  ``work.py`` (ruling R5-1).
* **Only** ``Transient`` is raised, so the record is redelivered (the group is held until the visibility timeout:
  1800 s; ``maxReceiveCount`` then dead-letters it, which alarms). A botocore ``ClientError``/``BotoCoreError``
  from any handler IS transient (R5-23): the reads under it are raw boto3 calls, and a throttle must never become
  an ack. Anything else is logged with the action and ids, alerted once as ``sandbox_work_failed`` and ACKED. What
  the next 15-minute pass retries is whatever durable state caused the work: for a ``sandbox_retire_request`` that
  is the R5-12 retire marker, which this module writes with the payload's attribution before acking (an admin or
  SCIM revoke has no other trace); if the marker cannot be written the record is redelivered instead. A handler
  must never depend on a re-enqueue inside the same 5-minute dedup bucket being delivered.
"""

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError

from src.core import sandbox_gate
from src.core.errors import Transient
from src.core.grant_coverage import transient_identical_sibling
from src.core.sandbox import accounts, leases, lifecycle, retire, work_hook
from src.core.sandbox.ownership import IN_FLIGHT
from src.core.sandbox.ownership import parse_instant as ownership_instant
from src.core.sandbox.ownership import SETTLED
from src.core.sandbox.work_hook import (  # noqa: F401 -- re-exported: dispatch is where the action names are documented
    CONVERGE_ACCOUNT_ACTION,
    CONVERGE_LEASE_ACTION,
    OPERATOR_RESOLVE_ACTION,
    RETIRE_ACTION,
    RETIRE_MARKED_ACTION,
)
from src.services import sandbox_lease_store
from src.services.dynamo import claim_row_alert, get_access_request, mark_retire_requested
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

#: Lease work: payload ``{"lease_id", ...}``, routed by ``group_for_lease`` and forwarded on arrival.
LEASE_ACTIONS = frozenset(
    {CONVERGE_LEASE_ACTION, OPERATOR_RESOLVE_ACTION, leases.PROVISION_ACTION, leases.EXTEND_ACTION}
)
#: Account work: always in ``account#<id>``.
ACCOUNT_ACTIONS = frozenset({CONVERGE_ACCOUNT_ACTION, RETIRE_ACTION, RETIRE_MARKED_ACTION})
#: Every action a work record may carry; a direct invoke naming one is refused.
WORK_ACTIONS = LEASE_ACTIONS | ACCOUNT_ACTIONS


def _provision(payload: dict, *, client, group: str) -> None:
    if not group.startswith(work_hook.LEASE_GROUP_PREFIX):
        # Provisioning runs only from the lease group. A message in an account group belongs to a lease that
        # already has an account, so it was provisioned long ago: nothing to post.
        logger.warning("A provision message arrived outside a lease group; ignored (%s)", _ids(payload))
        return
    lifecycle.provision(payload["lease_id"], client=client)


def _converge_lease(payload: dict, *, client, group: str) -> None:
    lifecycle.converge_lease(payload["lease_id"], group=group, client=client)


def _operator_resolve(payload: dict, *, client, group: str) -> None:
    fields = lifecycle.operator_resolve_payload(payload)  # ValueError: a poison message, alerted and acked
    lifecycle.operator_resolve(
        fields["lease_id"],
        outcome=fields["outcome"],
        operator=fields["operator"],
        isb_lease_id=fields.get("isb_lease_id"),
        client=client,
    )


#: ``action -> handler(payload, *, client, group)``; ``group`` is the arrival ``attributes.MessageGroupId``.
#: Thin adapters over ``core.sandbox.lifecycle``; ``sandbox_extend`` converges the lease, which confirms or
#: retries its pending extension.
LEASE_HANDLERS: dict[str, Callable] = {
    leases.PROVISION_ACTION: _provision,
    CONVERGE_LEASE_ACTION: _converge_lease,
    leases.EXTEND_ACTION: _converge_lease,
    OPERATOR_RESOLVE_ACTION: _operator_resolve,
}


#: A marked non-pool expiry that keeps waiting on an in-flight identical request alerts once after this long
#: (Plan 1's inline path alerts after 3 retries; here a retry is a 15-minute pass).
SIBLING_WAIT_ALERT_AFTER = timedelta(minutes=45)


class _UnroutableRecord(Exception):
    """A record this consumer cannot act on: a malformed body, an unknown action, a missing handler."""


def _ids(payload) -> str:
    if not isinstance(payload, dict):
        return "no payload"
    found = [
        f"{key}={payload[key]}" for key in ("lease_id", "account_id", "request_id") if isinstance(payload.get(key), str)
    ]
    return ", ".join(found) or "no ids"


def _parse(record: dict) -> tuple[str, dict]:
    try:
        body = json.loads(record["body"])
        action, payload = body["action"], body["payload"]
    except (KeyError, TypeError, ValueError) as error:
        raise _UnroutableRecord("the record body is not {action, payload}") from error
    if not isinstance(action, str) or action not in WORK_ACTIONS:
        raise _UnroutableRecord("unknown sandbox work action")
    if not isinstance(payload, dict):
        raise _UnroutableRecord("the record payload is not an object")
    return action, payload


def _arrival_group(record: dict) -> str:
    return (record.get("attributes") or {}).get("MessageGroupId") or ""


def _alert(client, reason: str, detail: str) -> None:
    notify_operators(client, reason=reason, detail=detail)


def _alert_failure(client, action: str, payload, error: Exception, *, outcome: str) -> None:
    detail = f"{action} ({_ids(payload)}) failed with {type(error).__name__}; {outcome}"
    try:
        notify_operators(client, reason="sandbox_work_failed", detail=detail)
    except Exception as alert_error:
        # An alert that cannot be sent must not turn an ack into a redelivery that holds the group for 1800 s.
        logger.error(
            "Could not alert about a failed sandbox work message (action=%s, exception_class=%s)",
            action,
            type(alert_error).__name__,
        )


_RETRIED_BY_THE_NEXT_PASS = "it was acked and the next convergence pass retries it."
_RETRIED_BY_THE_MARKER = (
    "it was acked after a retire marker was written on the request, and the next convergence pass retries it."
)
_NOT_RETRIED = "it was acked and is not retried; check the request."


def _mark_failed_retire(payload) -> str:
    """Make a failed queued retire durable before it is acked (R5-23). Returns the alert's outcome sentence.

    The marker carries the payload's own attribution (who asked, why, how the row ends), so the marked-row retry
    ends the row exactly as the message would have. Raises ``Transient`` when the marker cannot be written: the
    record is then redelivered rather than acked with no trace. A payload that is not a valid retire (a poison
    message), or a row that is no longer retirable (ended, gone), has nothing to retry: nothing is written.
    """
    try:
        fields = work_hook.retire_payload(
            payload.get("request_id"),
            actor=payload.get("actor"),
            actor_type=payload.get("actor_type"),
            source=payload.get("source"),
            reason=payload.get("reason"),
            final_status=payload.get("final_status"),
        )
    except ValueError:
        return _NOT_RETRIED
    try:
        written = mark_retire_requested(
            fields["request_id"],
            expected_statuses=tuple(sorted(SETTLED | IN_FLIGHT)),
            requested_at=datetime.now(UTC).isoformat(),
            requested_by=fields["actor"],
            actor_type=fields["actor_type"],
            reason=fields["reason"],
            source=fields["source"],
            final_status=fields["final_status"],
        )
    except Exception as error:
        raise Transient(
            "Could not write the retire marker for a failed queued retire; it will be redelivered.",
            reason_code="sandbox_retire_marker_unwritten",
        ) from error
    return _RETRIED_BY_THE_MARKER if written else _NOT_RETRIED


def _lease_work(record: dict, action: str, payload: dict, client) -> None:
    lease = sandbox_lease_store.get_lease(payload["lease_id"])
    if lease is None:
        logger.warning("Sandbox work for a lease that does not exist; acked (action=%s, %s)", action, _ids(payload))
        return
    forward = work_hook.forwarder()
    if forward is None:
        # Never run a lease handler in the lease group beside account work: refuse (non-transient, alerted).
        raise _UnroutableRecord("no forwarder is registered, so a lease message cannot be routed")
    if forward(record, lease):
        return
    handler = LEASE_HANDLERS.get(action)
    if handler is None:
        raise _UnroutableRecord(f"no handler is registered for {action}")
    handler(payload, client=client, group=_arrival_group(record))


def _expiry_was_superseded(payload: dict) -> bool:
    """A scheduled expiry whose schedule is no longer the row's: the row was re-capped or extended since.

    Only an ``expired`` retire that carries the schedule identity it fired for is compared. The row is re-read
    consistently; a payload without the identity (the reconciliation hand-off, anything queued before it
    existed) always retires.
    """
    fence = work_hook.schedule_fence(payload)
    if fence is None or payload.get("final_status") != "expired":
        return False
    row = get_access_request(payload["request_id"], consistent=True)
    if row is None or (row.scheduler_name, row.expires_at) == fence:
        return False
    logger.info(
        "A scheduled expiry fired for a superseded schedule; nothing retired (request_id=%s)", payload["request_id"]
    )
    return True


def _alert_long_sibling_wait(row, sibling, client) -> None:
    """Plan 1's inline expiry alerts once its bounded retries are spent; this retry has no schedule, so the bound
    is the marker's age (``SIBLING_WAIT_ALERT_AFTER``: three 15-minute passes). One alert per request (its own
    once-only claim kind, not the hand-off enqueue failure's), then the row keeps retrying every pass."""
    asked = ownership_instant(row.retire_requested_at)
    if asked is None or datetime.now(UTC) - asked < SIBLING_WAIT_ALERT_AFTER:
        return
    try:
        first = claim_row_alert(row.request_id, kind="sibling_wait", now=datetime.now(UTC), window=None)
    except Exception as error:
        logger.error("Could not record the sibling-wait alert (exception_class=%s)", type(error).__name__)
        first = True  # fail loud
    if first:
        _alert(
            client,
            "sandbox_check_incomplete",
            f"The expiry of request {row.request_id} on account {row.account_id} has waited "
            f"{int(SIBLING_WAIT_ALERT_AFTER.total_seconds() // 60)}+ minutes for an identical request "
            f"({sibling.request_id}) that is still being granted. It is retried every pass; "
            "check both requests if access is still live past its expiry.",
        )


def _retire_marked(request_id: str, client) -> None:
    """Retry a row carrying a retire marker (``ownership.rows_with_retire_marker``): pool or not."""
    row = get_access_request(request_id, consistent=True)
    if row is None or not row.retire_requested_at:
        return
    # A marked row still IN FLIGHT only has its marker kept (``retire_request`` defers); past the window it owns
    # nothing and the account pass, not this retry, closes it: it deletes the stray assignment first and only
    # then fails a ``processing`` row (R5-5).
    if (
        row.status in SETTLED
        and row.retire_final_status == "expired"
        and not sandbox_gate.is_sandbox_pool_account(row.account_id)
    ):
        # Plan 1's expiry skips the delete while an identical request is still moving through grant creation
        # (N1). A probe error raises into the non-transient path: nothing is deleted and the marker stays.
        sibling = transient_identical_sibling(row)
        if sibling is not None:
            logger.info(
                "Marked expiry waits for an in-flight identical request (request_id=%s, sibling=%s)",
                request_id,
                sibling.request_id,
            )
            _alert_long_sibling_wait(row, sibling, client)
            return
    retire.retire_marked_row(request_id, client=client)


def _dispatch(record: dict, action: str, payload: dict, client) -> None:
    if action in LEASE_ACTIONS:
        _lease_work(record, action, payload, client)
    elif action == CONVERGE_ACCOUNT_ACTION:
        accounts.converge_account(payload["account_id"], client=client)
    elif action == RETIRE_ACTION:
        if not _expiry_was_superseded(payload):
            retire.retire_from_payload(payload, client=client)
    elif action == RETIRE_MARKED_ACTION:
        _retire_marked(payload["request_id"], client)
    else:  # pragma: no cover - WORK_ACTIONS is the union of the branches above
        raise _UnroutableRecord(f"unrouted action {action}")


def handle_work_record(record: dict, *, client) -> None:
    """Run one work record. Raises ONLY :class:`~src.core.errors.Transient` (the record is redelivered)."""
    action, payload = "unparsed", None
    try:
        action, payload = _parse(record)
        _dispatch(record, action, payload, client)
    except Transient:
        raise
    except (ClientError, BotoCoreError) as error:
        logger.warning(
            "Sandbox work hit an AWS error and will be redelivered (action=%s, %s, group=%s, exception_class=%s)",
            action,
            _ids(payload),
            _arrival_group(record),
            type(error).__name__,
        )
        raise Transient(
            "An AWS call failed while running sandbox work; it will be redelivered.",
            reason_code="sandbox_work_aws_error",
        ) from error
    except Exception as error:
        logger.error(
            "Sandbox work failed and was acked after alerting (action=%s, %s, group=%s, exception_class=%s)",
            action,
            _ids(payload),
            _arrival_group(record),
            type(error).__name__,
        )
        if action == "unparsed":
            outcome = _NOT_RETRIED  # nothing was parsed, so nothing durable exists for the pass to retry
        elif action == RETIRE_ACTION and isinstance(payload, dict):
            outcome = _mark_failed_retire(payload)
        else:
            outcome = _RETRIED_BY_THE_NEXT_PASS
        _alert_failure(client, action, payload, error, outcome=outcome)
