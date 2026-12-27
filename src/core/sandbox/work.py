"""Routing and enqueue helpers for the sandbox work queue (spec G1/G2/H1).

Every sandbox operation that reads ISB and then changes a lease, or that touches Identity Center
access on a pool account, runs only as a message on one SQS FIFO queue consumed by the revoke
Lambda's `live` alias with batch_size 1. SQS will not deliver a group's next message while one is in
flight, which is what serialises work per group; the message group is the unit of single-writer
ownership:

* ``account#<account_id>`` as soon as the lease has an account (``account_id`` is write-once);
* ``lease#<lease_id>`` only while it has none.

Two different switches, deliberately kept apart:

* ``SANDBOX_WORK_QUEUE_ENABLED`` gates PRODUCERS only. While it is not exactly ``"true"``,
  :func:`enqueue` raises :class:`QueueDisabled` and the caller keeps Plan 1's inline path; work is never
  silently dropped. It is a per-published-version env var.
* CONSUMPTION and FORWARDING are gated by the event source mapping alone (``count``-gated on
  ``var.sandbox_work_queue_enabled`` in terraform). A record in the consumer's hand proves the queue is live,
  and the revoke ``live`` alias is CodeDeploy-owned, so right after the flip apply or after a rollback the
  live consumer can still carry ``SANDBOX_WORK_QUEUE_ENABLED="false"``. :func:`forward_if_assigned` therefore
  never checks the switch; falling back inline for a message that came off the queue would run lease work in
  the ``lease#`` group beside ``account#`` work, the two-writer state H1 forbids.

The env vars are read with LITERAL names on purpose: ``tests/terraform/_env_closure.direct_env_reads`` only
sees literals, and it is what makes every function whose import closure reaches this module either carry
both variables or fail a pin. Not flag-based (no ``FLAGS`` entry, no ``is_enabled``).

Payloads must be JSON-serialisable as they are: a DynamoDB ``Decimal`` raises ``TypeError`` from the
canonical encoding, so producers pass plain str/int/bool/list/dict values.

Delivery is at least once. Deduplication holds inside one 5-minute bucket only, and a redelivery after a
visibility timeout (1800 s) always crosses buckets, so handlers must be idempotent.

Import-light on purpose (boto3 and ``src.core.errors`` only).
"""

import hashlib
import json
import logging
import os
import time

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from src.core.errors import Transient

# Shared with core, which may not import this module (ruling R5-1); see work_hook.
from src.core.sandbox.work_hook import (  # noqa: F401 -- ACCOUNT_GROUP_PREFIX and group_for_lease are this module's public names
    ACCOUNT_GROUP_PREFIX,
    LEASE_GROUP_PREFIX,
    QueueDisabled,
    group_for_lease,
)

logger = logging.getLogger(__name__)

# Documentation of the names only; every read below uses the literal (see the module docstring).
QUEUE_URL_ENV = "SANDBOX_WORK_QUEUE_URL"
ENABLED_ENV = "SANDBOX_WORK_QUEUE_ENABLED"

#: Width of the SQS FIFO deduplication window the id is bucketed to.
DEDUP_BUCKET_SECONDS = 300

_sqs = None


def _get_sqs():
    global _sqs
    if _sqs is None:
        _sqs = boto3.client("sqs")
    return _sqs


def reset_sqs_client() -> None:
    """Drop the cached boto3 client. Test-only, mirrors src.services.tombstones."""
    global _sqs
    _sqs = None


def queue_enabled() -> bool:
    """Whether producers may enqueue. Exactly ``"true"``: anything else (unset, "True", "1") is off."""
    return os.environ.get("SANDBOX_WORK_QUEUE_ENABLED") == "true"


def _canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def dedup_id(group: str, action: str, payload: dict, *, now: float) -> str:
    """``sha256(group + action + canonical payload + 5-minute bucket)``, 64 hex chars (SQS allows 128).

    Newline-delimited: plain concatenation would equate ("ab", "c") with ("a", "bc"). Identical work
    sent twice inside one bucket collapses to one message; across buckets it is deliberately sent again.
    """
    bucket = int(now // DEDUP_BUCKET_SECONDS)
    material = "\n".join([group, action, _canonical_json(payload), str(bucket)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def enqueue(action: str, payload: dict, *, group: str, sqs_client=None, now: float | None = None) -> None:
    """Put one unit of sandbox work on the FIFO queue, in ``group``. For PRODUCERS.

    Raises :class:`QueueDisabled` while the producer switch is off, ``Transient`` (reason
    ``sandbox_work_enqueue_failed``) on an SQS failure so the caller leaves durable state for redrive,
    and ``RuntimeError`` when the queue URL is missing (a deploy defect, not a retryable condition).
    """
    if not queue_enabled():
        raise QueueDisabled("The sandbox work queue is disabled; run the inline path.")
    _send(action, payload, group=group, sqs_client=sqs_client, now=now)


def _send(action: str, payload: dict, *, group: str, sqs_client=None, now: float | None = None) -> None:
    """The send, without the producer switch. Only :func:`enqueue` (after its check) and
    :func:`forward_if_assigned` (a record in hand proves the queue is live) call it."""
    if not action or not group:
        raise ValueError("a queue message needs a non-empty action and group")
    queue_url = os.environ.get("SANDBOX_WORK_QUEUE_URL")
    if not queue_url:
        raise RuntimeError("SANDBOX_WORK_QUEUE_URL is not set")

    body = _canonical_json({"action": action, "payload": payload})
    deduplication_id = dedup_id(group, action, payload, now=time.time() if now is None else now)
    client = sqs_client if sqs_client is not None else _get_sqs()
    try:
        client.send_message(
            QueueUrl=queue_url,
            MessageBody=body,
            MessageGroupId=group,
            MessageDeduplicationId=deduplication_id,
        )
    except (ClientError, BotoCoreError) as error:
        logger.error("sandbox work enqueue failed action=%s group=%s: %s", action, group, error)
        raise Transient(
            "Could not enqueue sandbox work; it will be retried.", reason_code="sandbox_work_enqueue_failed"
        ) from error


def forward_if_assigned(message: dict, lease: dict, *, sqs_client=None, now: float | None = None) -> bool:
    """Forward a message that arrived in a ``lease#<id>`` group once the lease has an account (H1).

    ``message`` is the SQS record the consumer was handed: the group it arrived on is delivery
    metadata, ``attributes.MessageGroupId``, never a body field. ``lease`` is the handler's fresh,
    strongly consistent re-read. When the lease now has an ``account_id`` the same action and payload
    are re-enqueued on ``account#<account_id>`` and True is returned: the caller then returns WITHOUT
    any state change. Otherwise (no account yet, or the message is not in a lease group) False.

    NOT gated by the producer switch (module docstring): a record in hand proves the queue is live. The
    re-send deduplicates on (new group, action, payload, bucket), which only covers a repeat inside one
    5-minute bucket; a redelivery after the visibility timeout (1800 s) forwards a second copy, so the
    ``account#`` handlers must be idempotent.
    """
    arrival_group = (message.get("attributes") or {}).get("MessageGroupId") or ""
    if not arrival_group.startswith(LEASE_GROUP_PREFIX):
        return False
    named = arrival_group[len(LEASE_GROUP_PREFIX) :]
    if lease.get("lease_id") != named:
        raise ValueError(f"lease {lease.get('lease_id')!r} is not the lease {named!r} the message group names")
    if not lease.get("account_id"):
        return False

    body = json.loads(message["body"])
    _send(
        body["action"],
        body["payload"],
        group=group_for_lease(lease),
        sqs_client=sqs_client,
        now=now,
    )
    return True
