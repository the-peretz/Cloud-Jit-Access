"""Oracle Cloud revoke races, expiry and the follow-up end to end (spec 5.1a).

The races run against real DynamoDB (moto): the end-intent mark and the add-window stamp are conditional writes, so
a stubbed store could not prove their order. Tests marked REGRESSION PIN pass before Task 9.
"""

import ast
import contextlib
import io
import json
import pathlib
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest

from src import app_grant_worker, app_revoke
from src.core import grants
from src.core.errors import Transient
from src.core.lane_contract import ACTION_ADD_MEMBER, ACTION_REMOVE_MEMBER
from src.core.oci import ADD_WINDOW_SECONDS, FOLLOWUP_DELAY_SECONDS, STAMP_MARGIN_SECONDS
from src.models.request import AccessRequest
from src.services import lane_cleanup
from src.services import lane_request_store as store

REQUESTS_TABLE = "test-access-requests"
MARKERS_TABLE = "test-deprovision-markers"
SRC = pathlib.Path(__file__).resolve().parents[2] / "src"
OP = "oci:DEFAULT:g1:u1:1790000000"
TARGET = "arn:aws:lambda:us-east-1:1:function:revoke:live"


def _item(**extra) -> dict:
    now = datetime.now(timezone.utc)
    item = {
        "request_id": "r1",
        "user_email": "alice@example.com",
        "slack_user_id": "U1",
        "account_id": "DEFAULT",
        "cloud_provider": "oci",
        "permission": "Admin",
        "justification": "j",
        "status": "grant_pending",
        "created_at": (now - timedelta(hours=1)).isoformat(),
        "processing_attempt_id": "attempt-1",
        "provider_operation_id": OP,
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "reconciliation_generation": 1,
        "reconciliation_owner": "owner-1",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-r1",
        "scheduler_name": "revoke-r1",
        "expires_at": (now + timedelta(hours=2)).isoformat(),
    }
    item.update(extra)
    return item


@pytest.fixture
def world(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", REQUESTS_TABLE)
    monkeypatch.setenv("DEPROVISION_MARKERS_TABLE", MARKERS_TABLE)
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", TARGET)
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::1:role/scheduler")
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REQUESTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=MARKERS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
        )
        from src.services import dynamo

        dynamo._dynamodb = None
        store.reset_client()
        yield dynamo._get_dynamodb().Table(REQUESTS_TABLE)
        dynamo._dynamodb = None
        store.reset_client()


@contextlib.contextmanager
def _revoke_engine():
    with (
        patch.object(grants, "cancel_revocation_schedule"),
        patch.object(grants, "emit_access_ended"),
        patch.object(grants, "notify_reconciliation_operators", return_value=True),
        patch.object(grants.audit, "emit"),
    ):
        yield


def _read(table):
    return table.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]


# --- (g1) races ----------------------------------------------------------------------------------------------------


def test_race_cancel_between_lost_reply_and_next_check(world):
    """The add's reply was lost (row ``grant_pending``); a cancel then marks, and the lane remove is unavailable.

    The revoke is Transient and the row keeps its mark. The next reconciliation re-ensure must refuse at the stamp
    (``ended``): zero ``add_member`` invokes, and the row never reaches ``granted``.
    """
    world.put_item(Item=_item())
    provider = MagicMock()
    with (
        patch.object(grants, "execute_revoke_role", return_value={"success": False, "error_code": "lane_unavailable"}),
        patch.object(grants.lane_cleanup, "schedule_followup_remove"),
        _revoke_engine(),
    ):
        with pytest.raises(Transient):
            grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())

    after_cancel = _read(world)
    assert after_cancel["status"] == "grant_pending"
    assert after_cancel["lane_end_requested_at"]

    with (
        patch.object(app_grant_worker, "get_provider", return_value=provider),
        patch.object(app_grant_worker, "is_grant_tombstoned", return_value=False),
    ):
        envelope = app_grant_worker._handle_check(
            "r1", OP, reconciliation_generation=1, reconciliation_owner="owner-1", deadline_ms=None
        )

    assert envelope["result"]["lane_stamp"] == "ended"
    provider.assign_role.assert_not_called()
    assert _read(world)["status"] == "grant_pending"
    with patch.object(app_grant_worker, "get_provider", return_value=provider):
        assert (
            store.transition_lane_grant_pending_to_granted(
                "r1",
                attempt_id="attempt-1",
                operation_id=OP,
                reconciliation_generation=1,
                reconciliation_owner="owner-1",
                user_email="alice@example.com",
                request_created_at=_item()["created_at"],
                confirmed_at=datetime.now(timezone.utc).isoformat(),
            )
            is False
        )
    assert _read(world)["status"] == "grant_pending"


def test_race_stamp_before_mark_add_after_schedules_followup(world):
    """A stamp at t, the mark a moment later: the image's ``lane_add_until`` (t + window) is after the mark, so the
    follow-up is scheduled for ``lane_add_until + 30 s``."""
    stamped_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    world.put_item(Item=_item())
    request = AccessRequest.from_item(_item())
    assert (
        store.stamp_add_window_for_reensure(
            request,
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            operation_id=OP,
            now=stamped_at,
        )
        == store.STAMPED
    )

    with (
        patch.object(grants, "execute_revoke_role", return_value={"success": True}),
        patch.object(lane_cleanup, "create_one_shot_schedule") as create,
        _revoke_engine(),
    ):
        grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())

    create.assert_called_once()
    kwargs = create.call_args.kwargs
    assert kwargs["name"] == "oci-followup-r1"
    assert kwargs["target_arn"] == TARGET
    expected = ADD_WINDOW_SECONDS + FOLLOWUP_DELAY_SECONDS - 1
    assert expected - 2 <= kwargs["delay_seconds"] <= expected + 2
    assert _read(world)["status"] == "revoked"


def test_race_stamp_after_mark_refused_so_no_followup_is_needed(world):
    """The mark first: the stamp is refused, the image has no window, no follow-up is scheduled."""
    world.put_item(Item=_item())
    with (
        patch.object(grants, "execute_revoke_role", return_value={"success": False, "error_code": "lane_unavailable"}),
        patch.object(lane_cleanup, "create_one_shot_schedule") as create,
        _revoke_engine(),
    ):
        with pytest.raises(Transient):
            grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())

    assert (
        store.stamp_add_window_for_reensure(
            AccessRequest.from_item(_item()),
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            operation_id=OP,
            now=datetime.now(timezone.utc),
        )
        == store.ENDED
    )
    create.assert_not_called()


def test_retried_revoke_keeps_the_first_mark(world):
    world.put_item(Item=_item(status="granted"))
    first = store.mark_lane_end_requested(
        "r1",
        requested_at="2026-11-19T10:00:00+00:00",
        expected_statuses=grants.revocable_statuses(MagicMock(cloud_provider="oci")),
    )
    again = store.mark_lane_end_requested(
        "r1", requested_at="2026-11-19T10:05:00+00:00", expected_statuses=("granted",)
    )

    assert first.lane_end_requested_at == again.lane_end_requested_at == "2026-11-19T10:00:00+00:00"


# --- expiry --------------------------------------------------------------------------------------------------------


def test_add_window_below_stamp_margin():
    """REGRESSION PIN (l): the stamp refuses inside the margin, so an add can never outlive an expiry's remove."""
    assert ADD_WINDOW_SECONDS < STAMP_MARGIN_SECONDS


def _expiry_event(**extra) -> dict:
    event = {
        "request_id": "r1",
        "account_id": "DEFAULT",
        "user_email": "alice@example.com",
        "role_name": "Admin",
        "cloud_provider": "oci",
        "duration_hours": 4,
        "schedule_name": "revoke-r1",
        "expires_at": "2026-11-19T12:00:00+00:00",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
    }
    event.update(extra)
    return event


def _run_expiry(request, provider, *, event=None):
    with (
        patch.object(app_revoke, "get_access_request", side_effect=[request, request]),
        patch.object(app_revoke, "get_provider", return_value=provider),
        patch.object(app_revoke, "find_covering_grant", return_value=None),
        patch.object(app_revoke, "expire_request_for_matching_schedule", return_value=True) as expire,
        patch.object(app_revoke, "emit_access_ended"),
        patch.object(app_revoke, "_get_slack_client"),
        patch("src.core.audit.emit"),
        patch.object(lane_cleanup, "create_one_shot_schedule") as followup,
        patch.object(lane_cleanup, "schedule_followup_remove") as followup_helper,
    ):
        result = app_revoke.lambda_handler(event or _expiry_event(), MagicMock())
    return result, expire, followup, followup_helper


def _oci_request(**extra) -> AccessRequest:
    return AccessRequest.from_item(
        _item(
            status="granted",
            scheduler_name="revoke-r1",
            expires_at="2026-11-19T12:00:00+00:00",
            lane_add_until=(datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat(),
            **extra,
        )
    )


def test_expiry_schedules_no_followup():
    """REGRESSION PIN (l): a scheduled expiry of an OCI row with ``lane_add_until`` set creates no ``oci-followup-*``."""
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}

    result, expire, followup, followup_helper = _run_expiry(_oci_request(), provider)

    assert result["statusCode"] == 200
    expire.assert_called_once()
    followup.assert_not_called()
    followup_helper.assert_not_called()


def test_uncertain_processing_grant_at_expiry_is_removed(world):
    """REGRESSION PIN (l): the scheduled expiry of an OCI ``processing`` row removes the membership and ends the row ``expired``.

    Real DynamoDB: the schedule-fenced expiry write is the one that accepts ``processing`` (dynamo.py).
    """
    expires_at = "2026-11-19T12:00:00+00:00"
    world.put_item(Item=_item(status="processing", expires_at=expires_at))
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}

    with (
        patch.object(app_revoke, "get_provider", return_value=provider),
        patch.object(app_revoke, "find_covering_grant", return_value=None),
        patch.object(app_revoke, "emit_access_ended"),
        patch.object(app_revoke, "_get_slack_client"),
        patch("src.core.audit.emit"),
    ):
        result = app_revoke.lambda_handler(_expiry_event(expires_at=expires_at), MagicMock())

    assert result["statusCode"] == 200
    provider.revoke_role.assert_called_once()
    assert provider.revoke_role.call_args.kwargs["provider_principal_id"] == "u1"
    assert _read(world)["status"] == "expired"


def test_scheduled_expiry_with_unresolved_identity_alerts_after_bounded_retries():
    """REGRESSION PIN: the carried-forward identity case on the expiry path ends in an alert, not endless retry."""
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": False, "error_code": "identity_unresolved"}
    request = _oci_request()
    with (
        patch.object(app_revoke, "get_access_request", return_value=request),
        patch.object(app_revoke, "get_provider", return_value=provider),
        patch.object(app_revoke, "find_covering_grant", return_value=None),
        patch.object(app_revoke, "_alert_expiry_delete_failed") as alert,
        patch.object(app_revoke, "expire_request_for_matching_schedule") as expire,
    ):
        result = app_revoke.lambda_handler(_expiry_event(), MagicMock())

    assert result["statusCode"] == 500
    alert.assert_called_once()
    assert alert.call_args.kwargs["error_code"] == "identity_unresolved"
    expire.assert_not_called()


def test_oci_schedule_event_carries_cloud_provider_end_to_end():
    """REGRESSION PIN (5.4): the revocation schedule's input names ``oci`` and the handler resolves ``oci``."""
    from src.services import scheduler

    client = MagicMock()
    client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    with patch.object(scheduler.boto3, "client", return_value=client):
        scheduler.create_revocation_schedule(
            "r1", "DEFAULT", "alice@example.com", "Admin", "oci", 4, TARGET, "role", None, "u1", "g1"
        )
    payload = json.loads(client.create_schedule.call_args.kwargs["Target"]["Input"])
    assert payload["cloud_provider"] == "oci"

    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    with (
        patch.object(app_revoke, "get_access_request", return_value=None),
        patch.object(app_revoke, "get_provider", return_value=provider) as get_provider,
        patch.object(app_revoke, "find_covering_grant", return_value=None),
        patch.object(app_revoke, "expire_request_for_matching_schedule", return_value=False),
    ):
        app_revoke.lambda_handler(payload, MagicMock())
    get_provider.assert_called_once_with("oci")


# --- flag state: removes run with the lane off or killed -----------------------------------------------------------


def _lane_lambda(calls):
    def invoke(**kwargs):
        body = json.loads(kwargs["Payload"])
        calls.append(body)
        return {
            "StatusCode": 200,
            "Payload": io.BytesIO(json.dumps({"ok": True, "result": {"removed": True}}).encode()),
        }

    client = MagicMock()
    client.invoke.side_effect = invoke
    return client


@pytest.mark.parametrize("oci_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_oci_revoke_runs_when_flag_off_or_killed(oci_flag_state, monkeypatch):
    """Explicit, scheduled and follow-up removes all reach the lane's ``remove_member`` whatever the flag says."""
    from src.services import grant_execution
    from src.services.providers import reset_provider_instances

    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "oci-lane")
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "revoke")
    reset_provider_instances()
    calls = []
    lane = _lane_lambda(calls)
    request = _oci_request()
    try:
        with (
            patch("src.services.providers.lane_proxy.boto3.client", return_value=lane),
            patch.object(app_revoke, "get_access_request", return_value=request),
            patch.object(
                grant_execution,
                "_invoke_revoke_worker",
                side_effect=lambda request_id: app_revoke.process_provider_revoke(request_id),
            ),
        ):
            with (
                patch.object(grants, "get_access_request", return_value=request),
                patch.object(grants.lane_request_store, "mark_lane_end_requested", return_value=request) as mark,
                patch.object(grants, "revoke_request_for_actor", return_value=True),
                _revoke_engine(),
            ):
                explicit = grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())
            mark.assert_called_once()
            _scheduled = _run_scheduled_with_real_provider(request)
            with patch.object(lane_cleanup, "live_membership_holders", return_value=[]):
                followup = lane_cleanup.process_lane_followup_remove(
                    {
                        "action": "lane_followup_remove",
                        "request_id": "r1",
                        "provider": "oci",
                        "account_id": "DEFAULT",
                        "provider_principal_id": "u1",
                        "provider_permission_id": "g1",
                    },
                    client=MagicMock(),
                    deadline_ms=int(datetime.now().timestamp() * 1000) + 30_000,
                )
    finally:
        reset_provider_instances()

    assert explicit.status == "revoked"
    assert followup == {"result": "removed"}
    assert [c["action"] for c in calls] == [ACTION_REMOVE_MEMBER] * 3
    assert ACTION_ADD_MEMBER not in [c["action"] for c in calls]


def _run_scheduled_with_real_provider(request):
    with (
        patch.object(app_revoke, "find_covering_grant", return_value=None),
        patch.object(app_revoke, "expire_request_for_matching_schedule", return_value=True),
        patch.object(app_revoke, "emit_access_ended"),
        patch.object(app_revoke, "_get_slack_client"),
        patch("src.core.audit.emit"),
    ):
        return app_revoke.lambda_handler(_expiry_event(), MagicMock())


# --- routing -------------------------------------------------------------------------------------------------------


def test_followup_action_routes_with_a_context_derived_deadline():
    context = MagicMock()
    context.get_remaining_time_in_millis.return_value = 25_000
    event = {"action": "lane_followup_remove", "request_id": "r1"}
    with (
        patch.object(
            app_revoke.lane_cleanup, "process_lane_followup_remove", return_value={"result": "removed"}
        ) as run,
        patch.object(app_revoke, "_get_slack_client") as slack,
        patch.object(app_revoke.time, "time", return_value=1_000_000.0),
    ):
        result = app_revoke.lambda_handler(event, context)

    assert result == {"statusCode": 200, "result": {"result": "removed"}}
    run.assert_called_once_with(event, client=slack.return_value, deadline_ms=1_000_000_000 + 25_000 - 2_000)


def test_followup_remove_still_runs_when_the_slack_client_cannot_be_built():
    with (
        patch.object(
            app_revoke.lane_cleanup, "process_lane_followup_remove", return_value={"result": "removed"}
        ) as run,
        patch.object(app_revoke, "_get_slack_client", side_effect=RuntimeError("ssm down")),
    ):
        result = app_revoke.lambda_handler({"action": "lane_followup_remove", "request_id": "r1"}, MagicMock())

    assert result == {"statusCode": 200, "result": {"result": "removed"}}
    assert run.call_args.kwargs["client"] is None


def test_followup_action_never_raises_through_the_handler():
    with (
        patch.object(app_revoke.lane_cleanup, "process_lane_followup_remove", side_effect=RuntimeError("x")),
        patch.object(app_revoke, "_get_slack_client"),
    ):
        result = app_revoke.lambda_handler({"action": "lane_followup_remove", "request_id": "r1"}, MagicMock())
    assert result["statusCode"] == 200
    assert result["result"] == {"result": "failed"}


def test_followup_action_routed_before_request_id_read():
    """The payload carries no ``user_email`` / ``role_name``: a branch after the unconditional reads would KeyError."""
    tree = ast.parse((SRC / "app_revoke.py").read_text())
    handler = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "lambda_handler")
    source = ast.unparse(handler)
    assert "lane_cleanup.FOLLOWUP_ACTION" in source
    assert source.index("lane_cleanup.FOLLOWUP_ACTION") > source.index("SANDBOX_IDLE_CHECK_ACTION")
    assert source.index("lane_cleanup.FOLLOWUP_ACTION") < source.index(
        "return run_scheduled_expiry(event, context, origin='schedule')"
    )
