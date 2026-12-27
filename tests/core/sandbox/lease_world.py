"""A moto-backed lease world for the lifecycle, convergence and notice tests (Plan 2 Task 5c).

Not a test module. It builds on :func:`pool_world.converge_world` (moto access-request, accounts and lease tables,
a fake Identity Center, a recording SQS fake, ops alerts and audit rows captured BELOW ``notify_operators`` and
``put_audit_event`` so an unregistered reason or action still fails) and adds:

* :class:`FakeIsb`: an in-memory ISB whose leases are Smithy-shaped wire dicts passed through
  ``isb_client._lease_from_wire``, so status class, ``end_reason`` and ``correlation`` come from the real mapping.
  It never retries and fails only where a test scripts a fault, like the real client.
* :class:`Clock`: a fake clock; every lifecycle function takes ``now=`` explicitly.
* :class:`SideEffects` / :func:`instrument`: the fault-injection helper. It counts every effect that took hold
  (a store write that returned True, an ISB or provider mutation, a tag, a Slack post) and raises
  :class:`Crash` right AFTER the Nth one.
* :func:`put_lease`, :func:`new_lease`: seed leases directly or through the real ``leases.request_lease``.
"""

import functools
import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import boto3

from src.core.sandbox import work
from src.services import isb_client, sandbox_lease_store
from src.services.isb_client import IsbError
from tests.core.sandbox.pool_world import POOL_ACCOUNT, Crash, converge_world

ALICE = "alice@example.com"
T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-work.fifo"
TEMPLATE = "tmpl-acme-sandbox-15d"
HOLDER_SLACK_ID = "U-HOLDER"


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def isb_time(moment: datetime) -> str:
    """ISB's wire form: UTC, whole seconds, trailing Z."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Clock:
    def __init__(self, start: datetime = T0):
        self.now = start

    def advance(self, **delta) -> datetime:
        self.now = self.now + timedelta(**delta)
        return self.now


# --- ISB ---------------------------------------------------------------------------------------------------


class FakeIsb:
    """In-memory ISB. ``wire`` maps ``leaseId`` to the Smithy-shaped lease dict ISB would return."""

    def __init__(self):
        self.wire: dict[str, dict] = {}
        self.calls: list[tuple[str, dict]] = []
        self._faults: dict[str, list] = {}
        self._uuid = 0
        #: The casing ISB stores for a lease it creates (it keeps IDC's own, not the casefolded email sent).
        self.store_user_as: str | None = None
        #: Called with the ``isb_lease_id`` right AFTER ``get_lease`` computed its answer: a test uses it to change
        #: the world between the read and the write that follows, the window a stale observation lives in.
        self.after_get = None

    # --- scripting ---------------------------------------------------------------------------------------

    def add(
        self,
        *,
        user_email: str = ALICE,
        correlation: str | None = None,
        status: str = "Provisioning",
        account: str | None = None,
        expires: datetime | None = None,
        cost=None,
        user_case: str | None = None,
    ) -> str:
        """A lease ISB holds. ``user_case`` is the casing ISB stores (it keeps IDC's own)."""
        self._uuid += 1
        uuid = f"uuid-{self._uuid:04d}"
        stored = user_case or user_email
        data = {
            "userEmail": stored,
            "uuid": uuid,
            "status": status,
            "originalLeaseTemplateUuid": TEMPLATE,
            "comments": correlation,
            "awsAccountId": account,
            "expirationDate": isb_time(expires) if expires else None,
            "totalCostAccrued": cost,
            "leaseId": isb_client.derive_lease_id(stored, uuid),
        }
        data = {key: value for key, value in data.items() if value is not None}
        self.wire[data["leaseId"]] = data
        return data["leaseId"]

    def set(self, isb_lease_id: str, **fields) -> None:
        """Change a stored lease: ``status``, ``account``, ``expires`` (datetime), ``cost``."""
        data = self.wire[isb_lease_id]
        names = {"account": "awsAccountId", "cost": "totalCostAccrued", "status": "status"}
        for key, value in fields.items():
            if key == "expires":
                data["expirationDate"] = isb_time(value)
            else:
                data[names[key]] = value

    def remove(self, isb_lease_id: str) -> None:
        del self.wire[isb_lease_id]

    def fail(self, method: str, error: Exception, *, times: int = 1) -> None:
        """The next ``times`` calls of ``method`` raise ``error`` BEFORE doing anything."""
        self._faults.setdefault(method, []).extend([("before", error)] * times)

    def lose_response(self, method: str, error: Exception | None = None) -> None:
        """The next call of ``method`` takes effect and THEN raises (the lost response of an accepted POST/PATCH)."""
        self._faults.setdefault(method, []).append(("after", error or IsbError("unavailable", "timeout")))

    def count(self, method: str) -> int:
        return sum(1 for name, _ in self.calls if name == method)

    # --- the client surface ------------------------------------------------------------------------------

    def _enter(self, method: str, **kwargs):
        self.calls.append((method, kwargs))
        queue = self._faults.get(method)
        if queue and queue[0][0] == "before":
            raise queue.pop(0)[1]

    def _exit(self, method: str):
        queue = self._faults.get(method)
        if queue and queue[0][0] == "after":
            raise queue.pop(0)[1]

    def ensure_credentials(self):
        self._enter("ensure_credentials")

    def request_lease(self, *, user_email, template_id, correlation):
        self._enter("request_lease", user_email=user_email, template_id=template_id, correlation=correlation)
        isb_lease_id = self.add(
            user_email=user_email, correlation=correlation, status="Provisioning", user_case=self.store_user_as
        )
        data = dict(self.wire[isb_lease_id])
        del data["leaseId"]  # RequestLease returns no leaseId: the client derives it
        self._exit("request_lease")
        return isb_client._lease_from_wire(data, derive_id=True)

    def get_lease(self, isb_lease_id):
        self._enter("get_lease", isb_lease_id=isb_lease_id)
        if isb_lease_id not in self.wire:
            raise IsbError("not_found", http_status=404)
        answer = isb_client._lease_from_wire(self.wire[isb_lease_id], derive_id=False)
        if self.after_get is not None:
            self.after_get(isb_lease_id)
        return answer

    def list_leases(self, *, user_email=None):
        self._enter("list_leases", user_email=user_email)
        leases = [isb_client._lease_from_wire(data, derive_id=False) for data in self.wire.values()]
        if user_email is not None:
            leases = [lease for lease in leases if lease["user_email"] == user_email.strip().casefold()]
        return leases

    def find_by_correlation(self, *, user_email, correlation):
        """The real client's method over this fake's listing, so the two cannot drift (an unmapped status anywhere
        in the listing fails it, exactly like production)."""
        self._enter("find_by_correlation", user_email=user_email, correlation=correlation)
        return isb_client.IsbClient.find_by_correlation(self, user_email=user_email, correlation=correlation)

    def update_expiration(self, *, isb_lease_id, expires_at):
        expiration = isb_client.format_expiration(expires_at)
        self._enter("update_expiration", isb_lease_id=isb_lease_id, expiration=expiration)
        if isb_lease_id not in self.wire:
            raise IsbError("not_found", http_status=404)
        self.wire[isb_lease_id]["expirationDate"] = expiration
        self._exit("update_expiration")

    def patched_expirations(self) -> list[str]:
        return [kwargs["expiration"] for name, kwargs in self.calls if name == "update_expiration"]


# --- fault injection ---------------------------------------------------------------------------------------


class SideEffects:
    """Counts the side effects that took hold; ``crash_at = n`` raises :class:`Crash` right AFTER the nth."""

    def __init__(self, crash_at: int | None = None):
        self.count = 0
        self.crash_at = crash_at
        self.log: list[str] = []

    def tick(self, name: str) -> None:
        self.count += 1
        self.log.append(name)
        if self.crash_at is not None and self.count == self.crash_at:
            raise Crash(f"crash after side effect {self.count} ({name})")


class Instrumentation:
    def __init__(self):
        self._patchers: list = []

    def wrap(self, effects: SideEffects, owner, attribute: str, name: str, *, took_effect) -> None:
        real = getattr(owner, attribute)

        @functools.wraps(real)
        def wrapper(*args, **kwargs):
            result = real(*args, **kwargs)
            if took_effect(result):
                effects.tick(name)
            return result

        patcher = patch.object(owner, attribute, wrapper)
        patcher.start()
        self._patchers.append(patcher)

    def stop(self) -> None:
        """A restarted worker: the counting wrappers are gone, the world's own seams stay."""
        while self._patchers:
            self._patchers.pop().stop()


def instrument(world, effects: SideEffects) -> Instrumentation:
    """Route every side effect of the lifecycle through ``effects``: a store write that took hold, an ISB or
    provider mutation, a tag, a Slack post. ``stop()`` the result to play the restarted process."""
    instrumentation = Instrumentation()
    wrote = lambda result: result is not False  # noqa: E731
    always = lambda result: True  # noqa: E731
    for attribute in ("claim", "set_fields", "finish", "point_account", "claim_notice", "mark_notice_sent"):
        instrumentation.wrap(effects, sandbox_lease_store, attribute, f"store.{attribute}", took_effect=wrote)
    for attribute in ("assign_role", "delete_account_assignment_raw", "revoke_role", "tag_account", "untag_account"):
        instrumentation.wrap(effects, world.provider, attribute, f"provider.{attribute}", took_effect=always)
    for attribute in ("request_lease", "update_expiration"):
        instrumentation.wrap(effects, world.isb, attribute, f"isb.{attribute}", took_effect=always)
    instrumentation.wrap(effects, world.client, "chat_postMessage", "slack.chat_postMessage", took_effect=always)
    return instrumentation


# --- seeding -----------------------------------------------------------------------------------------------


def _with_indexes() -> None:
    """The pool world's lease table has no GSIs; the dispatcher's locators need them."""
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.delete_table(TableName="test-sandbox-leases")
    client.create_table(
        TableName="test-sandbox-leases",
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "kind", "AttributeType": "S"},
            {"AttributeName": "status", "AttributeType": "S"},
            {"AttributeName": "pending_notice", "AttributeType": "S"},
            {"AttributeName": "isb_lease_id", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "kind-status-index",
                "KeySchema": [
                    {"AttributeName": "kind", "KeyType": "HASH"},
                    {"AttributeName": "status", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
            {
                "IndexName": "isb-lease-index",
                "KeySchema": [{"AttributeName": "isb_lease_id", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            },
            {
                "IndexName": "pending-notice-index",
                "KeySchema": [{"AttributeName": "pending_notice", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            },
        ],
    )
    sandbox_lease_store.reset_dynamodb()


def put_lease(lease_id: str, *, status: str = "requested", holder: str = ALICE, reserve: bool = True, **fields) -> dict:
    """Write a lease item (and the holder's reservation while it is open). ``None`` fields are omitted."""
    item = {
        "pk": f"lease#{lease_id}",
        "kind": "lease",
        "lease_id": lease_id,
        "status": status,
        "holder_email": holder,
        "created_at": iso(T0),
        "team": "Platform",
        "justification": "load test",
        "notices": {},
    }
    item.update({key: value for key, value in fields.items() if value is not None})
    table = sandbox_lease_store._table()
    table.put_item(Item=item)
    if reserve and status in sandbox_lease_store.OPEN_STATUSES:
        table.put_item(Item={"pk": f"holder#{holder}", "kind": "holder", "open_lease_id": lease_id})
    return item


def point(account_id: str, lease_id: str, generation: int = 1) -> None:
    sandbox_lease_store._table().put_item(
        Item={
            "pk": f"account#{account_id}",
            "kind": "account",
            "current_lease_id": lease_id,
            "generation": generation,
            "updated_at": iso(T0),
        }
    )


def lease(lease_id: str) -> dict:
    return sandbox_lease_store.get_lease(lease_id)


def messages(world) -> list[tuple[str, dict, str]]:
    return world.sqs.messages()


def dm_texts(world) -> list[tuple[str, str]]:
    """(channel, text) of every Slack post, DMs and ops posts alike."""
    return [(call.kwargs["channel"], call.kwargs["text"]) for call in world.client.chat_postMessage.call_args_list]


def holder_dms(world) -> list[str]:
    return [text for channel, text in dm_texts(world) if channel == HOLDER_SLACK_ID]


# --- the world ---------------------------------------------------------------------------------------------


def _tick(world, seconds) -> None:
    world.sleeps.append(seconds)
    world.mono[0] += seconds


@contextmanager
def lease_world(monkeypatch, *, queue_enabled: bool = True):
    """``converge_world`` plus a fake ISB, a clock and every config seam the lifecycle reads."""
    with converge_world(monkeypatch, queue_enabled=queue_enabled) as world:
        _with_indexes()
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_ARN", ARN)
        monkeypatch.setattr(work, "_sqs", world.sqs)
        world.isb = FakeIsb()
        world.clock = Clock()
        world.now = world.clock.now
        world.config.update(
            {
                "isb_lease_template_id": TEMPLATE,
                "console_base_url": "https://console.example.com",
            }
        )
        world.client.users_lookupByEmail.return_value = {"ok": True, "user": {"id": HOLDER_SLACK_ID}}
        lookup = lambda key, *args, **kwargs: world.config.get(key)  # noqa: E731
        world.sleeps = []
        world.mono = [0.0]  # the fake monotonic clock the activation budget reads; a drain sleep advances it
        stack = [
            patch("src.core.sandbox.lifecycle.get_config_value", side_effect=lookup),
            patch("src.core.sandbox.notices.get_config_value", side_effect=lookup),
            patch("src.core.sandbox.lifecycle.get_provider", return_value=world.provider),
            patch("src.core.sandbox.lifecycle._sleep", side_effect=lambda seconds: _tick(world, seconds)),
            patch("src.core.sandbox.lifecycle._monotonic", new=lambda: world.mono[0]),
            # ISB is never built from real config (SSM, STS): every `isb=None` call gets the fake.
            patch.object(isb_client.IsbClient, "from_config", return_value=world.isb),
            patch("src.core.slack_identity.get_cached_slack_user_id", return_value=None),
            patch("src.core.slack_identity.put_cached_slack_user_id"),
        ]
        for entry in stack:
            entry.start()
        try:
            yield world
        finally:
            patch.stopall()


def queued(world, action: str | None = None) -> list[tuple[str, dict, str]]:
    return [m for m in world.sqs.messages() if action is None or m[0] == action]


def record_for(world, call: dict, *, index: int = 0) -> dict:
    """The SQS record the consumer would be handed for a message the recording SQS fake saw."""
    return {
        "messageId": f"m-{index}",
        "eventSourceARN": ARN,
        "body": call["MessageBody"],
        "attributes": {"MessageGroupId": call["MessageGroupId"]},
    }


def body(call: dict) -> dict:
    return json.loads(call["MessageBody"])


__all__ = [
    "ALICE",
    "ARN",
    "HOLDER_SLACK_ID",
    "POOL_ACCOUNT",
    "T0",
    "TEMPLATE",
    "Clock",
    "Crash",
    "Instrumentation",
    "FakeIsb",
    "IsbError",
    "SideEffects",
    "body",
    "dm_texts",
    "holder_dms",
    "instrument",
    "iso",
    "isb_time",
    "lease",
    "lease_world",
    "messages",
    "point",
    "put_lease",
    "queued",
    "record_for",
]
