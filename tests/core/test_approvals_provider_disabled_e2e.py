from datetime import datetime, timedelta, timezone

import boto3
from botocore.stub import Stubber
from moto import mock_aws
import pytest

from src.config import get_table_name
from src.core import approvals, flags
from src.models.request import AccessRequest


REQUEST_ID = "req-gov-mid-kill"
ACCOUNT_ID = "123456789012"
INSTANCE_ARN = "arn:aws-us-gov:sso:::instance/ssoins-test"
PRINCIPAL_ID = "principal-snapshot-1"
PERMISSION_ID = "arn:aws-us-gov:sso:::permissionSet/ps-test"
EXPECTED_COPY = "AWS GovCloud is currently disabled. Nothing was granted; approve again after it is re-enabled."

pytestmark = pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)


class Presenter:
    def __init__(self):
        self.actor_messages = []
        self.statuses = []

    def show_processing(self, *_args):
        pass

    def show_finalizing(self, *_args):
        pass

    def show_granted_pending_finalization(self, *_args):
        pass

    def show_provider_failure(self, *_args):
        pass

    def show_resolved(self, *_args):
        pass

    def notify_actor(self, actor, message):
        self.actor_messages.append((actor, message))

    def render_status(self, request):
        self.statuses.append(request)


def _make_table(ddb, logical_name, key_name):
    table_name = get_table_name(logical_name)
    ddb.create_table(
        TableName=table_name,
        KeySchema=[{"AttributeName": key_name, "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": key_name, "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    return boto3.resource("dynamodb", region_name="us-east-1").Table(table_name)


@pytest.fixture
def e2e(aws_gov_flag_state, monkeypatch):
    from src import app_grant_worker, app_revoke
    from src.services import dynamo, grant_execution
    from src.services.grant_execution import GrantWorkerUnavailable
    from src.services.providers.aws import AWSProvider

    assert aws_gov_flag_state == "on"
    monkeypatch.setenv("FLAG_PROVIDER_GRANT_VIA_WORKER", "true")
    monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", "in-process-grant-worker")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", "test-access-requests")
    monkeypatch.setenv("ACCOUNTS_TABLE", "test-accounts")
    monkeypatch.setenv("CONFIG_TABLE", "test-config")
    monkeypatch.setenv("AWS_GOV_USERS_TABLE", "test-aws-gov-users")
    monkeypatch.setenv("GRANT_TOMBSTONES_TABLE", "test-grant-tombstones")
    monkeypatch.setenv("AUDIT_LOG_TABLE", "test-audit-log")

    with mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        request_table = _make_table(ddb, "access_requests", "request_id")
        account_table = _make_table(ddb, "accounts", "account_id")
        _make_table(ddb, "config", "config_key")
        _make_table(ddb, "aws_gov_users", "email")
        _make_table(ddb, "grant_tombstones", "request_id")
        _make_table(ddb, "audit_log", "date")
        _make_table(ddb, "deprovision_markers", "email")
        dynamo.reset_dynamodb()

        now = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)
        request = AccessRequest(
            request_id=REQUEST_ID,
            user_email="requester@example.com",
            slack_user_id="U_REQUESTER",
            account_id=ACCOUNT_ID,
            cloud_provider="aws-gov",
            permission="ReadOnly",
            justification="Need temporary access",
            status="pending",
            created_at=now.isoformat(),
        )
        request_table.put_item(Item=request.to_item())
        account_table.put_item(
            Item={
                "account_id": ACCOUNT_ID,
                "account_name": "Gov test account",
                "cloud_provider": "aws-gov",
                "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
            }
        )

        aws = boto3.client("sso-admin", region_name="us-gov-west-1")
        stubber = Stubber(aws)
        stubber.activate()
        from src.services.providers import get_provider

        provider = get_provider("aws-gov")
        monkeypatch.setattr(provider, "_get_client", lambda name: aws)
        monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE_ARN)
        monkeypatch.setattr(
            AWSProvider,
            "prepare_role_assignment",
            lambda _self, *_args: {
                "success": True,
                "provider_principal_id": PRINCIPAL_ID,
                "provider_permission_id": PERMISSION_ID,
            },
        )
        # The requester holds nothing yet. The lookup is its own request and is left out of the create/check queue.
        monkeypatch.setattr(AWSProvider, "has_direct_assignment", lambda _self, **_identifiers: False)
        monkeypatch.setattr(approvals, "get_provider", lambda _name: provider)
        monkeypatch.setattr(app_grant_worker, "get_provider", lambda _name: provider)
        monkeypatch.setattr(app_revoke, "get_provider", lambda _name: provider)

        schedules = []
        cancelled = []

        def create_schedule(**kwargs):
            started = kwargs["execute_at"] or now + timedelta(hours=12)
            expires = started.isoformat()
            name = f"revoke-{kwargs['request_id']}"
            arn = f"arn:aws:scheduler:us-east-1:123456789012:schedule/default/{name}"
            schedules.append({"kwargs": kwargs, "arn": arn, "name": name, "expires_at": expires})
            return arn, expires

        monkeypatch.setattr("src.services.revocation.create_revocation_schedule", create_schedule)
        monkeypatch.setattr(approvals, "cancel_revocation_schedule", lambda arn: cancelled.append(arn) or True)
        monkeypatch.setattr(approvals, "evaluate_request", lambda *_args: type("Decision", (), {"action": "allow"})())
        monkeypatch.setattr(approvals, "send_request_result", lambda *_args, **_kwargs: None)
        monkeypatch.setattr(app_revoke, "_get_slack_client", lambda: object())
        monkeypatch.setattr(app_revoke, "emit_access_ended", lambda *_args, **_kwargs: None)

        worker_calls = []
        killed = {"value": False}
        monkeypatch.setattr(flags, "_killed", lambda name: killed["value"] and name == "provider.aws_gov")
        monkeypatch.setattr(approvals, "_utc_now", lambda: now_box["value"])
        monkeypatch.setattr(dynamo, "_utc_now", lambda: now_box["value"])
        now_box = {"value": now}

        def invoke(action, request_id, *, attempt_id=None, operation_id=None):
            worker_calls.append((action, request_id, attempt_id, killed["value"]))
            if killed["value"]:
                from src.core.flags import is_enabled

                assert is_enabled("provider.grant_via_worker")
            result = app_grant_worker.lambda_handler(
                {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
            )
            if result.get("ok") is not True:
                raise GrantWorkerUnavailable("worker failed")
            return result["result"]

        monkeypatch.setattr(grant_execution, "invoke_grant_worker", invoke)
        monkeypatch.setattr(approvals, "get_access_request", dynamo.get_access_request)

        yield {
            "now": now_box,
            "request_table": request_table,
            "provider": provider,
            "stubber": stubber,
            "aws": aws,
            "schedules": schedules,
            "cancelled": cancelled,
            "worker_calls": worker_calls,
            "killed": killed,
            "presenter": Presenter(),
            "client": object(),
            "aws_gov_flag_state": aws_gov_flag_state,
        }
        stubber.assert_no_pending_responses()
        dynamo.reset_dynamodb()


def _expect_create(stubber, *, request_id=REQUEST_ID):
    stubber.add_response(
        "create_account_assignment",
        {"AccountAssignmentCreationStatus": {"Status": "SUCCEEDED", "RequestId": "0" * 36}},
        {
            "InstanceArn": INSTANCE_ARN,
            "TargetId": ACCOUNT_ID,
            "TargetType": "AWS_ACCOUNT",
            "PermissionSetArn": PERMISSION_ID,
            "PrincipalType": "USER",
            "PrincipalId": PRINCIPAL_ID,
        },
    )


def _approve(e2e):
    approvals.approve(
        request_id=REQUEST_ID,
        approver_id="U_ADMIN",
        client=e2e["client"],
        presenter=e2e["presenter"],
    )


def _row(e2e):
    from src.services.dynamo import get_access_request

    return get_access_request(REQUEST_ID, consistent=True)


def test_fresh_kill_after_safety_persist_before_create_then_reapprove(e2e, monkeypatch):
    original_persist = approvals.persist_processing_grant_safety

    def persist_then_kill(*args, **kwargs):
        result = original_persist(*args, **kwargs)
        e2e["killed"]["value"] = True
        return result

    monkeypatch.setattr(approvals, "persist_processing_grant_safety", persist_then_kill)
    _approve(e2e)
    first = _row(e2e)
    assert not e2e["worker_calls"]
    assert first.status == "failed"
    assert e2e["cancelled"] == [e2e["schedules"][0]["arn"]]
    assert (first.scheduler_arn, first.scheduler_name, first.expires_at) == (None, None, None)
    assert e2e["presenter"].actor_messages[-1] == ("U_ADMIN", EXPECTED_COPY)

    e2e["killed"]["value"] = False
    monkeypatch.setattr(approvals, "persist_processing_grant_safety", original_persist)
    _expect_create(e2e["stubber"])
    _approve(e2e)
    final = _row(e2e)
    assert len(e2e["worker_calls"]) == 1
    assert final.status == "approved"
    assert len(e2e["schedules"]) == 2
    assert final.scheduler_arn == e2e["schedules"][1]["arn"]
    assert e2e["schedules"][0]["name"] == e2e["schedules"][1]["name"] == f"revoke-{REQUEST_ID}"
    assert e2e["schedules"][0]["arn"] in e2e["cancelled"]


def test_fresh_caller_passes_worker_refuses(e2e, monkeypatch):
    from src import app_grant_worker

    original_invoke = e2e["worker_calls"]

    def invoke_killed(action, request_id, *, attempt_id=None, operation_id=None):
        e2e["killed"]["value"] = True
        original_invoke.append((action, request_id, attempt_id, True))
        return app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )["result"]

    from src.services import grant_execution

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", invoke_killed)
    _approve(e2e)
    failed = _row(e2e)
    assert failed.status == "failed"
    assert len(e2e["worker_calls"]) == 1
    assert e2e["cancelled"] == [e2e["schedules"][0]["arn"]]
    assert (failed.scheduler_arn, failed.scheduler_name, failed.expires_at) == (None, None, None)
    assert e2e["presenter"].actor_messages[-1] == ("U_ADMIN", EXPECTED_COPY)
    e2e["stubber"].assert_no_pending_responses()


def test_lost_create_reclaim_worker_refusal_preserves_schedule_then_expiry_revokes(e2e, monkeypatch):
    from src import app_grant_worker, app_revoke
    from src.services.grant_execution import GrantWorkerUnavailable
    from src.services import grant_execution

    _expect_create(e2e["stubber"])

    # Run the real worker and provider create, then lose its response at the invoke seam.
    def lose_first_response(action, request_id, *, attempt_id=None, operation_id=None):
        result = app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )
        e2e["worker_calls"].append((action, request_id, attempt_id, False))
        assert result["result"]["success"] is True
        raise GrantWorkerUnavailable("lost response")

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", lose_first_response)
    _approve(e2e)
    before = _row(e2e)
    assert before.status == "processing"
    assert before.scheduler_arn and before.scheduler_name == f"revoke-{REQUEST_ID}"
    snapshot = (
        before.grant_started_at,
        before.scheduler_arn,
        before.scheduler_name,
        before.expires_at,
        before.provider_principal_id,
        before.provider_permission_id,
    )
    e2e["now"]["value"] += timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 1)

    observed = []
    original_handler = approvals._handle_provider_disabled_create

    def observe_2b(request, **kwargs):
        observed.append(kwargs["reuse_safety"])
        return original_handler(request, **kwargs)

    monkeypatch.setattr(approvals, "_handle_provider_disabled_create", observe_2b)

    def refuse_worker(action, request_id, *, attempt_id=None, operation_id=None):
        e2e["killed"]["value"] = True
        e2e["worker_calls"].append((action, request_id, attempt_id, True))
        return app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )["result"]

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", refuse_worker)
    monkeypatch.setattr(
        approvals, "notify_reconciliation_operators", lambda _client, *, reason, **_kw: ops.append(reason)
    )
    ops = []
    _approve(e2e)
    after = _row(e2e)
    assert observed == [True]
    assert len(e2e["worker_calls"]) == 2
    assert e2e["cancelled"] == []
    assert after.status == "processing"
    assert snapshot == (
        after.grant_started_at,
        after.scheduler_arn,
        after.scheduler_name,
        after.expires_at,
        after.provider_principal_id,
        after.provider_permission_id,
    )
    assert all("Nothing was granted" not in text for _, text in e2e["presenter"].actor_messages)
    assert ops == ["provider_disabled_uncertain_grant"]
    assert len(e2e["schedules"]) == 1

    e2e["stubber"].add_response(
        "delete_account_assignment",
        {"AccountAssignmentDeletionStatus": {"Status": "SUCCEEDED", "RequestId": "1" * 36}},
        {
            "InstanceArn": INSTANCE_ARN,
            "TargetId": ACCOUNT_ID,
            "TargetType": "AWS_ACCOUNT",
            "PermissionSetArn": PERMISSION_ID,
            "PrincipalType": "USER",
            "PrincipalId": PRINCIPAL_ID,
        },
    )
    schedule = e2e["schedules"][0]
    revoke_calls = []
    original_revoke = e2e["provider"].revoke_role

    def record_revoke(*args, **kwargs):
        revoke_calls.append((args, kwargs))
        return original_revoke(*args, **kwargs)

    monkeypatch.setattr(e2e["provider"], "revoke_role", record_revoke)
    monkeypatch.setattr(
        app_revoke,
        "get_access_request",
        __import__("src.services.dynamo", fromlist=["get_access_request"]).get_access_request,
    )
    result = app_revoke.lambda_handler(
        {
            **schedule["kwargs"],
            "schedule_name": schedule["name"],
            "expires_at": schedule["expires_at"],
        },
        None,
    )
    assert result["statusCode"] == 200
    assert revoke_calls == [
        (
            ("requester@example.com", ACCOUNT_ID, "ReadOnly"),
            {
                "provider_principal_id": PRINCIPAL_ID,
                "provider_permission_id": PERMISSION_ID,
            },
        )
    ]
    assert schedule["kwargs"]["provider_principal_id"] == revoke_calls[0][1]["provider_principal_id"]
    assert schedule["kwargs"]["provider_permission_id"] == revoke_calls[0][1]["provider_permission_id"]
    assert _row(e2e).status == "expired"
    e2e["stubber"].assert_no_pending_responses()


def test_lost_create_reclaim_caller_refusal_preserves_uncertain_grant(e2e, monkeypatch):
    from src.services.grant_execution import GrantWorkerUnavailable
    from src.services import grant_execution

    _expect_create(e2e["stubber"])

    def lose_first(action, request_id, *, attempt_id=None, operation_id=None):
        from src import app_grant_worker

        result = app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )
        e2e["worker_calls"].append((action, request_id, attempt_id, False))
        assert result["result"]["success"] is True
        raise GrantWorkerUnavailable("lost response")

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", lose_first)
    _approve(e2e)
    before = _row(e2e)
    assert before.status == "processing"
    snapshot = (
        before.grant_started_at,
        before.scheduler_arn,
        before.scheduler_name,
        before.expires_at,
        before.provider_principal_id,
        before.provider_permission_id,
    )
    e2e["now"]["value"] += timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 1)

    original_snapshot = approvals._provider_snapshot_kwargs
    raised = []

    def kill_before_create(request):
        e2e["killed"]["value"] = True
        return original_snapshot(request)

    monkeypatch.setattr(approvals, "_provider_snapshot_kwargs", kill_before_create)
    monkeypatch.setattr(
        approvals,
        "notify_reconciliation_operators",
        lambda _client, *, reason, **_kw: raised.append(reason),
    )
    _approve(e2e)
    after = _row(e2e)
    assert after.status == "processing"
    assert snapshot == (
        after.grant_started_at,
        after.scheduler_arn,
        after.scheduler_name,
        after.expires_at,
        after.provider_principal_id,
        after.provider_permission_id,
    )
    assert len(e2e["worker_calls"]) == 1
    assert e2e["cancelled"] == []
    assert len(e2e["schedules"]) == 1
    assert all("Nothing was granted" not in text for _, text in e2e["presenter"].actor_messages)
    assert raised == ["provider_disabled_uncertain_grant"]
    e2e["stubber"].assert_no_pending_responses()


def test_lost_create_reclaim_with_grant_worker_killed_keeps_processing_and_safety(e2e, monkeypatch, caplog):
    from src.core import flags
    from src.services.grant_execution import GrantWorkerUnavailable
    from src.services import grant_execution

    _expect_create(e2e["stubber"])

    def lose_first(action, request_id, *, attempt_id=None, operation_id=None):
        from src import app_grant_worker

        result = app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )
        assert result["result"]["success"] is True
        raise GrantWorkerUnavailable("response lost")

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", lose_first)
    _approve(e2e)
    before = _row(e2e)
    assert before.status == "processing"
    assert before.scheduler_arn
    snapshot = (before.scheduler_arn, before.scheduler_name, before.expires_at)
    e2e["now"]["value"] += timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 1)

    monkeypatch.setattr(flags, "_killed", lambda name: name == grant_execution.GRANT_WORKER_FLAG)
    _approve(e2e)

    after = _row(e2e)
    assert after.status == "processing"
    assert (after.scheduler_arn, after.scheduler_name, after.expires_at) == snapshot
    assert e2e["cancelled"] == []
    assert len(e2e["schedules"]) == 1
    assert "grant_worker_required" in caplog.text
    e2e["stubber"].assert_no_pending_responses()


def test_lost_create_reclaim_then_reenable_finishes_with_original_schedule(e2e, monkeypatch):
    from src import app_grant_worker
    from src.services.grant_execution import GrantWorkerUnavailable
    from src.services import grant_execution

    _expect_create(e2e["stubber"])
    _expect_create(e2e["stubber"])
    e2e["stubber"].activate()

    def lose_first(action, request_id, *, attempt_id=None, operation_id=None):
        app_grant_worker.lambda_handler({"action": action, "request_id": request_id, "attempt_id": attempt_id}, None)
        e2e["worker_calls"].append((action, request_id, attempt_id, False))
        raise GrantWorkerUnavailable("lost response")

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", lose_first)
    _approve(e2e)
    before = _row(e2e)
    original_snapshot = (before.scheduler_arn, before.scheduler_name, before.expires_at)
    e2e["now"]["value"] += timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 1)

    def refuse_worker(action, request_id, *, attempt_id=None, operation_id=None):
        from src import app_grant_worker

        e2e["killed"]["value"] = True
        e2e["worker_calls"].append((action, request_id, attempt_id, True))
        return app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )["result"]

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", refuse_worker)
    ops = []
    monkeypatch.setattr(
        approvals, "notify_reconciliation_operators", lambda _client, *, reason, **_kw: ops.append(reason)
    )
    _approve(e2e)
    refused = _row(e2e)
    assert refused.status == "processing"
    assert ops == ["provider_disabled_uncertain_grant"]
    assert e2e["cancelled"] == []
    assert len(e2e["schedules"]) == 1
    assert original_snapshot == (refused.scheduler_arn, refused.scheduler_name, refused.expires_at)
    assert len(e2e["worker_calls"]) == 2

    e2e["killed"]["value"] = False
    e2e["now"]["value"] += timedelta(seconds=approvals.PROCESSING_LEASE_SECONDS + 1)

    def invoke_success(action, request_id, *, attempt_id=None, operation_id=None):
        e2e["worker_calls"].append((action, request_id, attempt_id, False))
        return app_grant_worker.lambda_handler(
            {"action": action, "request_id": request_id, "attempt_id": attempt_id}, None
        )["result"]

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", invoke_success)
    _approve(e2e)
    final = _row(e2e)
    assert len(e2e["worker_calls"]) == 3
    assert final.status == "approved"
    assert (final.scheduler_arn, final.scheduler_name, final.expires_at) == original_snapshot
    assert len(e2e["schedules"]) == 1
    assert e2e["cancelled"] == []
    e2e["stubber"].assert_no_pending_responses()


def _offboard_requester(at):
    from src.services import lane_request_store

    lane_request_store.put_deprovision_marker("requester@example.com", deprovisioned_at=at.isoformat())


def _offboard_during_provider_call(e2e, monkeypatch):
    from src.services import grant_execution

    invoke = grant_execution.invoke_grant_worker

    def invoke_then_offboard(*args, **kwargs):
        result = invoke(*args, **kwargs)
        _offboard_requester(e2e["now"]["value"] + timedelta(seconds=1))
        return result

    monkeypatch.setattr(grant_execution, "invoke_grant_worker", invoke_then_offboard)


def test_offboarding_during_the_provider_call_removes_the_access(e2e, monkeypatch):
    from src.core import grants

    removals = []
    monkeypatch.setattr(
        grants,
        "execute_revoke_role",
        lambda _provider, request, *_a, **_k: removals.append(request) or {"success": True},
    )
    _offboard_during_provider_call(e2e, monkeypatch)
    _expect_create(e2e["stubber"])
    _approve(e2e)

    assert len(removals) == 1
    assert _row(e2e).status == "revoked"
    assert "removed from the directory" in e2e["presenter"].actor_messages[-1][1]


def test_a_failed_removal_leaves_the_request_revocable_and_alerts(e2e, monkeypatch):
    from src.core import grants

    alerts = []
    monkeypatch.setattr(grants, "execute_revoke_role", lambda *_a, **_k: {"success": False, "error": "down"})
    monkeypatch.setattr(grants, "notify_reconciliation_operators", lambda client, **kw: alerts.append(kw))
    _offboard_during_provider_call(e2e, monkeypatch)
    _expect_create(e2e["stubber"])
    _approve(e2e)

    assert _row(e2e).status == "granted"
    assert alerts == [{"reason": "scim_deprovision_failed"}]
    assert "failed" in e2e["presenter"].actor_messages[-1][1]


def test_offboarding_before_finalization_is_not_approved(e2e, monkeypatch):
    from src.core import grants

    monkeypatch.setattr(grants, "execute_revoke_role", lambda *_a, **_k: {"success": True})
    claim = approvals.claim_request_finalization

    def claim_then_offboard(*args, **kwargs):
        _offboard_requester(e2e["now"]["value"] + timedelta(seconds=1))
        return claim(*args, **kwargs)

    monkeypatch.setattr(approvals, "claim_request_finalization", claim_then_offboard)
    _expect_create(e2e["stubber"])
    _approve(e2e)

    assert _row(e2e).status == "revoked"


def test_an_earlier_offboarding_does_not_block_a_later_approval(e2e):
    _offboard_requester(e2e["now"]["value"] - timedelta(minutes=5))
    _expect_create(e2e["stubber"])
    _approve(e2e)

    assert _row(e2e).status == "approved"


@pytest.mark.parametrize("failing_write", [0, 1], ids=["granted", "approved"])
def test_a_final_write_that_keeps_conflicting_alerts_operators(e2e, monkeypatch, failing_write):
    from src.core.errors import FinalWriteUnavailable
    from src.services import lane_request_store

    write, calls, alerts = lane_request_store._write_final, [], []

    def contended(transaction):
        calls.append(transaction)
        if len(calls) > failing_write:
            raise FinalWriteUnavailable("contended")
        return write(transaction)

    monkeypatch.setattr(lane_request_store, "_write_final", contended)
    monkeypatch.setattr(approvals, "alert_unrecorded_grant", lambda client, request_id: alerts.append(request_id))
    _expect_create(e2e["stubber"])
    _approve(e2e)

    assert alerts == [REQUEST_ID]
    assert _row(e2e).status != "approved"


def test_a_retried_approval_is_judged_by_its_own_start(e2e, monkeypatch):
    """The retry keeps the first attempt's expiry anchor. An offboarding between the two does not end it."""
    from src.core import grants
    from src.core.processing_lease import PROCESSING_LEASE_SECONDS

    removals = []
    monkeypatch.setattr(grants, "execute_revoke_role", lambda *a, **k: removals.append(a) or {"success": True})
    first = e2e["now"]["value"]
    _expect_create(e2e["stubber"])
    with monkeypatch.context() as lost:

        def answer_lost(*_a, **_k):
            raise RuntimeError("answer lost")

        lost.setattr(approvals, "execute_assign_role", answer_lost)
        _approve(e2e)
    assert _row(e2e).status == "processing"
    anchor = _row(e2e).grant_started_at

    _offboard_requester(first + timedelta(seconds=30))
    e2e["now"]["value"] = first + timedelta(seconds=PROCESSING_LEASE_SECONDS + 60)
    _approve(e2e)

    assert removals == []
    assert _row(e2e).status == "approved"
    assert _row(e2e).grant_started_at == anchor


def test_a_queued_removal_is_not_announced_as_done(e2e, monkeypatch):
    from src.core import grants

    monkeypatch.setattr(grants, "revoke", lambda request_id, *a, **k: grants.get_grant(request_id))
    _offboard_during_provider_call(e2e, monkeypatch)
    _expect_create(e2e["stubber"])
    _approve(e2e)

    message = e2e["presenter"].actor_messages[-1][1]
    assert "queued" in message and "access was removed" not in message
