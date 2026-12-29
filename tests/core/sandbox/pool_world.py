"""A moto-backed sandbox pool for the grant-side tests (Plan 2, Task 5a).

Not a test module: ``pool_world`` is imported by the test files that need one. It builds the real tables
(access requests with the ``by_status`` GSI, accounts, and the lease table), a fake provider, a recording SQS
fake and a fake Slack client, and registers the REAL ``work.enqueue`` (through ``work_hook``) bound to that
SQS fake, so dedup ids, groups and the producer switch are the production ones.

``queue_enabled=False`` leaves ``SANDBOX_WORK_QUEUE_ENABLED`` unset: ``work.enqueue`` then raises
``QueueDisabled`` and every producer must take Plan 1's inline path.
"""

import functools
import json
import unicodedata
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import boto3
from moto import mock_aws

from src.core.provider_catalog import get as get_provider_entry
from src.core.provider_catalog import permission_config_key
from src.core.sandbox import work, work_hook
from src.models.request import AccessRequest
from src.services import dynamo, sandbox_lease_store

LEASES_TABLE = "test-sandbox-leases"
POOL_ACCOUNT = "111122223333"
NORMAL_ACCOUNT = "999988887777"
PRINCIPAL = "user-principal-1"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1/ps-admin"
OTHER_PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1/ps-readonly"
KEEP_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1/ps-ad0e1"
KEEP_DOORWAY = "arn:aws:sso:::permissionSet/ssoins-1/ps-d00a1"
ROOT_OU = "ou-61tr-xxxxxxxx"
QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/111122223333/cloud-access-bot-sandbox-work.fifo"


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


class RecordingSqs:
    """Stands in for the boto3 SQS client: records ``send_message`` calls."""

    def __init__(self):
        self.sent: list[dict] = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)
        return {"MessageId": f"m-{len(self.sent)}"}

    def messages(self) -> list[tuple[str, dict, str]]:
        """(action, payload, group) for every message sent."""
        out = []
        for call in self.sent:
            body = json.loads(call["MessageBody"])
            out.append((body["action"], body["payload"], call["MessageGroupId"]))
        return out


class Crash(BaseException):
    """A simulated process death. A BaseException so no ``except Exception`` isolation swallows it."""


def _is_a_tag_value(value) -> bool:
    """Organizations' ``TagValue``: at most 256 characters, each a letter, separator or number (Unicode L*, Z*, N*)
    or one of ``_ . : / = + - @``. Python's ``re`` has no ``\\p{...}``, hence the category check."""
    return (
        isinstance(value, str)
        and len(value) <= 256
        and all(unicodedata.category(ch)[0] in "LZN" or ch in "_.:/=+-@" for ch in value)
    )


class FakeProvider:
    """Records revoke calls; ``fail`` makes the next revokes raise.

    Also a tiny Identity Center (Task 5b): ``assignments`` maps an account id to its assignment dicts
    (``permission_set_arn``, ``principal_type``, ``principal_id``), and a revoke that carries provider ids,
    ``delete_account_assignment_raw`` and ``assign_role`` really change it. ``crash_after = n`` raises
    :class:`Crash` right AFTER the n-th side effect (revoke, delete or assign) has been applied.
    """

    def __init__(self):
        self.revokes: list[tuple] = []
        self.fail: Exception | None = None
        self.assignments: dict[str, list[dict]] = {}
        self.deleted: list[tuple] = []
        self.assigned: list[tuple] = []
        self.waited: list[str] = []
        self.list_calls: list[str] = []
        self.delete_fails: set[str] = set()
        self.wait_result = True
        self.crash_after: int | None = None
        self.effects = 0
        self.tagged: set[str] | None = None  # None: every account carries the pool tag
        self.ou_members: set[str] = set()
        # Task 5c: Organizations tags and the Identity Center deletion drain.
        self.tags: dict[str, dict[str, str]] = {}
        self.untagged: list[tuple[str, list[str]]] = []
        self.in_progress: list[list[str]] = []  # scripted: each call pops the next answer, the last one repeats
        self.in_progress_error: Exception | None = None
        self.drain_calls = 0

    def _effect(self):
        self.effects += 1
        if self.crash_after is not None and self.effects >= self.crash_after:
            raise Crash(f"crash after side effect {self.effects}")

    def revoke_role(self, email, account_id, permission, **kwargs):
        if self.fail is not None:
            raise self.fail
        self.revokes.append((email, account_id, permission, kwargs))
        principal, permission_id = kwargs.get("provider_principal_id"), kwargs.get("provider_permission_id")
        if principal and permission_id:
            self.assignments[account_id] = [
                a
                for a in self.assignments.get(account_id, [])
                if not (a["principal_id"] == principal and a["permission_set_arn"] == permission_id)
            ]
        self._effect()
        return {"success": True}

    def account_has_pool_tag(self, account_id):
        return True if self.tagged is None else account_id in self.tagged

    def list_pool_account_ids(self, root_ou_id):
        return frozenset(self.ou_members)

    def list_account_assignments_all(self, account_id):
        self.list_calls.append(account_id)
        return [dict(a) for a in self.assignments.get(account_id, [])]

    def delete_account_assignment_raw(self, account_id, permission_set_arn, principal_type, principal_id):
        if principal_id in self.delete_fails:
            return {"success": False, "error": "Provider revoke failed: Throttling", "request_id": None}
        self.deleted.append((account_id, permission_set_arn, principal_type, principal_id))
        self.assignments[account_id] = [
            a
            for a in self.assignments.get(account_id, [])
            if not (a["principal_id"] == principal_id and a["permission_set_arn"] == permission_set_arn)
        ]
        self._effect()
        return {"success": True, "error": None, "request_id": f"del-{len(self.deleted)}"}

    def wait_assignment_deletion(self, request_id, **kwargs):
        self.waited.append(request_id)
        return self.wait_result

    def assign_role(self, email, account_id, role_name, *, provider_principal_id=None, provider_permission_id=None):
        self.assigned.append((email, account_id, role_name, provider_principal_id, provider_permission_id))
        listing = self.assignments.setdefault(account_id, [])
        if not any(
            a["principal_id"] == provider_principal_id and a["permission_set_arn"] == provider_permission_id
            for a in listing
        ):
            listing.append(
                {
                    "permission_set_arn": provider_permission_id,
                    "principal_type": "USER",
                    "principal_id": provider_principal_id,
                }
            )
        self._effect()
        return {"status": "success", "success": True}

    def tag_account(self, account_id, tags):
        """Like Organizations ``TagResource``: ALL-OR-NOTHING, and a value outside the service's ``TagValue`` pattern
        (``^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$``) is an ``InvalidInputException`` that applies none of the tags."""
        for key, value in tags.items():
            if not _is_a_tag_value(value):
                raise RuntimeError(
                    f"InvalidInputException: the value of tag {key!r} does not match the TagValue pattern"
                )
        self.tags.setdefault(account_id, {}).update(tags)

    def untag_account(self, account_id, keys):
        self.untagged.append((account_id, list(keys)))
        for key in keys:
            self.tags.get(account_id, {}).pop(key, None)

    def in_progress_deletions_for_account(self, account_id):
        self.drain_calls += 1
        if self.in_progress_error is not None:
            raise self.in_progress_error
        if not self.in_progress:
            return []
        answer = self.in_progress.pop(0) if len(self.in_progress) > 1 else self.in_progress[0]
        return list(answer)

    def pairs(self, account_id) -> set[tuple[str, str, str]]:
        """(principal_type, principal_id, permission_set_arn) for what is currently assigned."""
        return {
            (a["principal_type"], a["principal_id"], a["permission_set_arn"])
            for a in self.assignments.get(account_id, [])
        }


class PoolWorld:
    def __init__(self, sqs: RecordingSqs, provider: FakeProvider, client):
        self.sqs = sqs
        self.provider = provider
        self.client = client
        self.now = datetime.now(UTC)

    # --- seeding ---------------------------------------------------------

    def lease(self, lease_id, *, account_id=POOL_ACCOUNT, status="active", expires_in=timedelta(days=10), point=True):
        table = sandbox_lease_store._table()
        table.put_item(
            Item={
                "pk": f"lease#{lease_id}",
                "kind": "lease",
                "lease_id": lease_id,
                "account_id": account_id,
                "status": status,
                "holder_email": "alice@example.com",
                "created_at": iso(self.now),
                "expires_at": iso(self.now + expires_in),
            }
        )
        if point:
            table.put_item(
                Item={
                    "pk": f"account#{account_id}",
                    "kind": "account",
                    "current_lease_id": lease_id,
                    "generation": 1,
                    "updated_at": iso(self.now),
                }
            )

    def row(
        self,
        request_id,
        *,
        status="approved",
        lease_id="L1",
        account_id=POOL_ACCOUNT,
        principal=PRINCIPAL,
        permission_id=PERMISSION_SET,
        permission="DevAdminAccess",
        expires_in=timedelta(hours=4),
        grant_started_ago=timedelta(minutes=1),
        provider_name="aws",
        email="alice@example.com",
        scheduler_arn=None,
        **fields,
    ) -> AccessRequest:
        request = AccessRequest.create(
            user_email=email,
            slack_user_id="U-ALICE",
            account_id=account_id,
            cloud_provider=provider_name,
            permission=permission,
            justification="sandbox work",
            request_id=request_id,
        )
        request.status = status
        request.sandbox_lease_id = lease_id
        request.provider_principal_id = principal
        request.provider_permission_id = permission_id
        request.expires_at = iso(self.now + expires_in) if expires_in is not None else None
        request.grant_started_at = iso(self.now - grant_started_ago) if grant_started_ago is not None else None
        request.scheduler_arn = scheduler_arn
        for name, value in fields.items():
            setattr(request, name, value)
        dynamo.save_access_request(request)
        return request

    def due_grant_pending(self, request_id="req-1", **fields) -> AccessRequest:
        """A ``grant_pending`` pool row whose scheduled expiry has fired and that reconciliation holds."""
        name = f"revoke-{request_id}"
        defaults = dict(
            status="grant_pending",
            expires_in=-timedelta(minutes=5),
            grant_started_ago=timedelta(hours=1),
            scheduler_name=name,
            scheduler_arn=f"arn:aws:scheduler:us-east-1:1:schedule/g/{name}",
            processing_attempt_id="a1",
            provider_operation_id="op1",
            reconciliation_generation=1,
            reconciliation_owner="o1",
            reconciliation_claimed_at=iso(self.now),
            grant_expiry_due_at=iso(self.now),
        )
        defaults.update(fields)
        return self.row(request_id, **defaults)

    def set_status(self, request_id, status):
        """Move a stored row to ``status`` in place (a re-save would drop a retire marker)."""
        boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").update_item(
            Key={"request_id": request_id},
            UpdateExpression="SET #s = :s",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status},
        )

    def set_marker(self, request_id, *, source="sandbox", final_status="revoked", reason=None, by="sandbox-sweep"):
        values = {":t": "2026-10-25T00:00:00+00:00", ":b": by, ":a": "system", ":s": source, ":f": final_status}
        expression = (
            "SET retire_requested_at = :t, retire_requested_by = :b, retire_actor_type = :a, "
            "retire_source = :s, retire_final_status = :f"
        )
        if reason is not None:
            values[":r"] = reason
            expression += ", retire_reason = :r"
        boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").update_item(
            Key={"request_id": request_id}, UpdateExpression=expression, ExpressionAttributeValues=values
        )

    def run_queue(self) -> list[str]:
        """Deliver every queued retire to the consumer entry point; returns the outcomes."""
        from src.core.sandbox import retire

        outcomes = []
        for action, payload, _group in self.sqs.messages():
            assert action == "sandbox_retire_request"
            outcomes.append(retire.retire_from_payload(payload, client=self.client))
        self.sqs.sent.clear()
        return outcomes

    def stored(self, request_id) -> AccessRequest:
        return dynamo.get_access_request(request_id, consistent=True)

    def dms(self) -> list[dict]:
        return [call.kwargs for call in self.client.chat_postMessage.call_args_list]


def assignment(principal_id, arn=PERMISSION_SET, principal_type="USER") -> dict:
    return {"permission_set_arn": arn, "principal_type": principal_type, "principal_id": principal_id}


ADMIN_GROUP = assignment("g-admin", KEEP_ADMIN, "GROUP")
DOORWAY_GROUP = assignment("g-door", KEEP_DOORWAY, "GROUP")

#: What converge tests run under unless they override a key: enforce mode and a two-entry keep list.
ENFORCE_CONFIG = {
    # The synced permission sets, which is what ``sync.pool_roles_catalog`` keeps ``sandbox_pool_roles`` to.
    permission_config_key(get_provider_entry("aws")): {
        "DevAdminAccess": PERMISSION_SET,
        "ReadOnlyAccess": OTHER_PERMISSION_SET,
    },
    "sandbox_pool_root_ou_id": ROOT_OU,
    "sandbox_idle_check_mode": "enforce",
    "sandbox_keep_permission_set_arns": [KEEP_ADMIN, KEEP_DOORWAY],
}


@contextmanager
def converge_world(monkeypatch, *, queue_enabled: bool = True, config: dict | None = None):
    """A :func:`pool_world` plus everything ``converge_account`` and the dispatcher read.

    The config table is a dict (``world.config``, mutable), the AWS provider is ``world.provider`` for the
    account module, and ops alerts and audit rows are recorded: ``world.alerts()`` is ``[(reason, detail)]``.
    Alerts are captured below ``notify_operators``, so an unregistered reason still raises ``ValueError``.
    The real access-request, accounts and lease tables are moto.
    """
    from src.services import ops_notify
    from src.services.ops_notify import _Delivery

    reasons = {message: reason for reason, message in ops_notify.OPERATOR_MESSAGES.items()}
    with pool_world(monkeypatch, queue_enabled=queue_enabled) as world:
        world.config = {**ENFORCE_CONFIG, **(config or {})}
        # The pass only acts on rows both marked and checked: the first sync's tag lookup has run for this one.
        boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").update_item(
            Key={"account_id": POOL_ACCOUNT},
            UpdateExpression="SET pool_checked = :t",
            ExpressionAttributeValues={":t": True},
        )
        world._alerts = []
        world._audit = []

        def fake_notify(_client, message, *, admin_text=None):
            world._alerts.append((reasons[message], admin_text))
            return _Delivery(1, 1, True, None)  # one destination, reached

        def fake_audit(item):
            world._audit.append(item)

        world.alerts = lambda: list(world._alerts)
        world.audit_rows = lambda action=None: [
            row for row in world._audit if action is None or row["action"] == action
        ]
        lookup = lambda key, *args, **kwargs: world.config.get(key)  # noqa: E731
        with (
            patch("src.core.sandbox.accounts.get_provider", return_value=world.provider),
            patch("src.services.sandbox_sweep.get_provider", return_value=world.provider),
            patch("src.core.sandbox.accounts.get_config_value", side_effect=lookup),
            patch("src.services.sandbox_sweep.get_config_value", side_effect=lookup),
            patch("src.services.sync.get_config_value", side_effect=lookup),
            patch("src.services.ops_notify._deliver", side_effect=fake_notify),
            patch("src.core.audit.put_audit_event", side_effect=fake_audit),
        ):
            yield world


@contextmanager
def pool_world(monkeypatch, *, queue_enabled: bool):
    """Build the moto tables and wire the fakes. Yields a :class:`PoolWorld`."""
    sqs = RecordingSqs()
    provider = FakeProvider()
    client = MagicMock()
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-index",
                    "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "by_status",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.create_table(
            TableName="test-accounts",
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "account_id", "AttributeType": "S"},
                {"AttributeName": "cloud_provider", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "cloud_provider-index",
                    "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.create_table(
            TableName=LEASES_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        )
        monkeypatch.setenv("SANDBOX_LEASES_TABLE", LEASES_TABLE)
        dynamo.reset_dynamodb()
        sandbox_lease_store.reset_dynamodb()
        accounts = boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
        accounts.put_item(
            Item={"account_id": POOL_ACCOUNT, "account_name": "Pool-1", "cloud_provider": "aws", "sandbox_pool": True}
        )
        accounts.put_item(Item={"account_id": NORMAL_ACCOUNT, "account_name": "Prod", "cloud_provider": "aws"})

        monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", QUEUE_URL)
        if queue_enabled:
            monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "true")
        else:
            monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED", raising=False)
        previous = work_hook.registered()
        previous_forwarder = work_hook.forwarder()
        work_hook.register(functools.partial(work.enqueue, sqs_client=sqs), work.queue_enabled)
        work_hook.register_forwarder(functools.partial(work.forward_if_assigned, sqs_client=sqs))
        try:
            with patch("src.core.grants.get_provider", return_value=provider):
                yield PoolWorld(sqs, provider, client)
        finally:
            work_hook.register(*previous)
            work_hook.register_forwarder(previous_forwarder)
            dynamo.reset_dynamodb()
            sandbox_lease_store.reset_dynamodb()
