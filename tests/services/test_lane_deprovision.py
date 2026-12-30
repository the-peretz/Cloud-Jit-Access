"""SCIM de-provision for Oracle Cloud: the marker, the ``processing`` reach and the delayed second pass (spec 5.1a).

The races run against real DynamoDB (moto): the marker is a conditional-write fence, so a stub could not prove it.
Tests marked REGRESSION PIN pass before Task 10: they pin behaviour the de-provision path relies on.
"""

import ast
import contextlib
import hashlib
import pathlib
import re
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, Mock, patch

import boto3
import pytest

from src import app_revoke
from src.core import grants
from src.core.errors import InvalidState
from src.core.oci import ADD_WINDOW_SECONDS, SECOND_PASS_DELAY_SECONDS, marker_key
from src.models.request import AccessRequest
from src.services import lane_request_store as store
from src.services import scim_deprovision

REQUESTS_TABLE = "test-access-requests"
MARKERS_TABLE = "test-deprovision-markers"
SRC = pathlib.Path(__file__).resolve().parents[2] / "src"
LIVE_ARN = "arn:aws:lambda:us-east-1:1:function:revoke:live"
EMAIL = "Alice@Example.com"
SCIM_EVENT = {"action": "scim_deprovision", "user_scim_id": "u-1", "reason": "deactivated", "email": EMAIL}


@pytest.fixture(autouse=True)
def _no_other_directory_rows():
    """The worker asks who else had the current address; these tests have no directory table."""
    with patch("src.core.scim_store.list_user_records", return_value=[]):
        yield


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
        "status": "processing",
        "created_at": (now - timedelta(hours=1)).isoformat(),
        "processing_attempt_id": "attempt-1",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "expires_at": (now + timedelta(hours=2)).isoformat(),
    }
    item.update(extra)
    return item


def _request(**extra) -> AccessRequest:
    return AccessRequest.from_item(_item(**extra))


@pytest.fixture
def world(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", REQUESTS_TABLE)
    monkeypatch.setenv("DEPROVISION_MARKERS_TABLE", MARKERS_TABLE)
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", LIVE_ARN)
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


def _read(table, request_id="r1"):
    return table.get_item(Key={"request_id": request_id}, ConsistentRead=True)["Item"]


@contextlib.contextmanager
def _revoke_engine(*, followup=True):
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(grants, "cancel_revocation_schedule"))
        stack.enter_context(patch.object(grants, "emit_access_ended"))
        stack.enter_context(patch.object(grants, "notify_reconciliation_operators", return_value=True))
        stack.enter_context(patch.object(grants.audit, "emit"))
        stack.enter_context(patch.object(grants, "execute_revoke_role", return_value={"success": True}))
        if followup:
            stack.enter_context(patch.object(grants.lane_cleanup, "schedule_followup_remove"))
        yield


@pytest.fixture
def sweep_stubs(monkeypatch):
    """Every collaborator of ``process_scim_deprovision`` except the Oracle Cloud ones under test."""
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::1:role/scheduler")
    with (
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=0),
        patch.object(scim_deprovision, "_tombstone_token_families_for_email", return_value=0),
        patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0),
        patch.object(scim_deprovision, "_sweep_agent_rows"),
        patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as human_walk,
        patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)) as processing,
        patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value={"Admin": {"DEFAULT": "g1"}}),
        patch.object(scim_deprovision.lane_deprovision, "create_one_shot_schedule") as create,
    ):
        yield {"human_walk": human_walk, "processing": processing, "schedule": create}


def _context(arn=LIVE_ARN):
    context = MagicMock()
    context.invoked_function_arn = arn
    context.get_remaining_time_in_millis.return_value = 25_000
    return context


# --- the marker ----------------------------------------------------------------------------------------------------


def test_marker_written_before_walk_for_offboarding(sweep_stubs):
    order = Mock()
    order.attach_mock(sweep_stubs["human_walk"], "walk")
    with patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put:
        order.attach_mock(put, "marker")
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())

    assert [c[0] for c in order.mock_calls[:2]] == ["marker", "walk"]
    put.assert_called_once()
    assert put.call_args.args == (EMAIL,)
    stamped = put.call_args.kwargs["deprovisioned_at"]
    assert datetime.fromisoformat(stamped).tzinfo == timezone.utc and stamped.endswith("+00:00")


def test_marker_uses_the_created_at_formatter(sweep_stubs):
    """F10-1: ``deprovisioned_at`` is compared as a string with ``created_at``, so it must be the same shape."""
    with patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put:
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    shape = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$")
    assert shape.match(put.call_args.kwargs["deprovisioned_at"])


def test_marker_key_is_casefolded_in_the_table(world, sweep_stubs):
    scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    from src.services import dynamo

    item = dynamo._get_dynamodb().Table(MARKERS_TABLE).get_item(Key={"email": marker_key(EMAIL)})["Item"]
    assert marker_key(EMAIL) == "alice@example.com"
    assert item["deprovisioned_at"]


def test_marker_write_failure_still_sweeps_every_cloud_alerts_and_re_raises(sweep_stubs):
    """A failed marker must not stop any revoke (non-OCI or OCI); the invoke retries after the sweep."""
    aws = _request(request_id="aws1", cloud_provider="aws")
    sweep_stubs["human_walk"].return_value = ([aws], None)
    sweep_stubs["processing"].return_value = ([_request(request_id="oci1")], None)
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker", side_effect=RuntimeError("boom")),
        patch.object(scim_deprovision, "revoke") as revoke,
        patch.object(scim_deprovision, "_alert_operators") as alert,
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=1) as tokens,
    ):
        with pytest.raises(RuntimeError, match="boom"):
            scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    assert sorted(c.args[0] for c in revoke.call_args_list) == ["aws1", "oci1"]
    tokens.assert_called_once()
    alert.assert_called_once()


def test_marker_success_path_does_not_alert_or_raise(sweep_stubs):
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "_alert_operators") as alert,
    ):
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    alert.assert_not_called()


def test_group_membership_removed_writes_no_marker(sweep_stubs):
    event = {**SCIM_EVENT, "reason": "group_membership_removed"}
    with patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put:
        scim_deprovision.process_scim_deprovision(event, client=MagicMock())
    put.assert_not_called()
    sweep_stubs["schedule"].assert_not_called()
    sweep_stubs["processing"].assert_not_called()


def test_unresolved_email_writes_no_marker(sweep_stubs):
    event = {"action": "scim_deprovision", "user_scim_id": "u-1", "reason": "deleted"}
    with (
        patch.object(scim_deprovision, "get_scim_user_by_scim_id", return_value=None),
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put,
    ):
        result = scim_deprovision.process_scim_deprovision(event, client=MagicMock())
    assert result["unresolved"] is True
    put.assert_not_called()


# --- the processing reach ------------------------------------------------------------------------------------------


def test_offboarding_reaches_oci_processing_rows(sweep_stubs):
    mine = _request(request_id="mine", user_email="alice@example.com")
    shouted = _request(request_id="shouted", user_email="ALICE@example.com")
    other_user = _request(request_id="other", user_email="malice@example.com")
    other_cloud = _request(request_id="aws", cloud_provider="aws")
    sweep_stubs["processing"].return_value = ([mine, shouted, other_user, other_cloud], None)
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "revoke") as revoke,
    ):
        result = scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())

    assert [c.args[0] for c in revoke.call_args_list] == ["mine", "shouted"]
    assert result["revoked"] == 2
    sweep_stubs["processing"].assert_called_with("processing", start_key=None)


def test_processing_walk_paginates_to_exhaustion(sweep_stubs):
    sweep_stubs["processing"].side_effect = [([], {"k": 1}), ([_request()], None)]
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "revoke") as revoke,
    ):
        result = scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    revoke.assert_called_once()
    assert result["truncated"] is False


def test_processing_walk_failure_is_reported_not_raised(sweep_stubs):
    sweep_stubs["processing"].side_effect = RuntimeError("index down")
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "_alert_operators") as alert,
    ):
        result = scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    assert result["truncated"] is True
    alert.assert_called_once()


@pytest.mark.parametrize("oci_flag_state", ["killed", "never_enabled"], indirect=True)
def test_scim_revoke_runs_when_flag_killed(oci_flag_state, sweep_stubs):
    """Revokes and removes never depend on ``provider.oci``."""
    sweep_stubs["processing"].return_value = ([_request()], None)
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "revoke") as revoke,
    ):
        result = scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    revoke.assert_called_once()
    assert result["revoked"] == 1


def test_swept_rows_pass_the_followup_target(sweep_stubs):
    sweep_stubs["processing"].return_value = ([_request()], None)
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "revoke") as revoke,
    ):
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock(), followup_target_arn=LIVE_ARN)
    assert revoke.call_args.kwargs["followup_target_arn"] == LIVE_ARN


# --- scheduling the second pass ------------------------------------------------------------------------------------


def test_second_pass_constants():
    from src.services import lane_deprovision

    assert lane_deprovision.SECOND_PASS_ACTION == "lane_deprovision_second_pass"


def test_second_pass_schedule_name_has_no_email():
    from src.services import lane_deprovision

    stamp = "2026-11-19T10:00:00.123456+00:00"
    name = lane_deprovision.second_pass_schedule_name("oci", EMAIL, stamp)
    digest = hashlib.sha256(marker_key(EMAIL).encode()).hexdigest()[:32]
    epoch = int(datetime.fromisoformat(stamp).timestamp())
    assert name == f"oci-second-pass-{digest}-{epoch}"
    assert len(name) <= 64
    assert "alice" not in name.lower() and "example" not in name.lower()
    assert name == lane_deprovision.second_pass_schedule_name("oci", " ALICE@example.com ", stamp)


def test_second_pass_fires_after_the_delay_with_the_payload(sweep_stubs):
    with patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put:
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock(), followup_target_arn=LIVE_ARN)

    # The stubbed config is non-empty for every key, so each lane schedules its own pass; this test pins Oracle's.
    oci_calls = [c for c in sweep_stubs["schedule"].call_args_list if c.kwargs["payload"].get("provider") == "oci"]
    assert len(oci_calls) == 1
    kwargs = oci_calls[0].kwargs
    assert kwargs["delay_seconds"] == SECOND_PASS_DELAY_SECONDS == ADD_WINDOW_SECONDS + 60
    assert kwargs["target_arn"] == LIVE_ARN
    assert kwargs["payload"] == {
        "action": "lane_deprovision_second_pass",
        "provider": "oci",
        "email": EMAIL,
        "deprovisioned_at": put.call_args.kwargs["deprovisioned_at"],
    }


def test_second_pass_not_scheduled_when_oci_is_not_configured(sweep_stubs):
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value=None),
    ):
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    sweep_stubs["schedule"].assert_not_called()


def test_second_pass_schedule_failure_alerts_and_the_sweep_finishes(sweep_stubs):
    sweep_stubs["schedule"].side_effect = RuntimeError("scheduler down")
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision.lane_deprovision, "notify_operators") as notify,
    ):
        result = scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    assert notify.call_args.kwargs["reason"] == "lane_second_pass_failed"
    assert result["failed"] == 0


def test_second_pass_messages_are_registered():
    from src.services import ops_notify

    assert "lane_second_pass_failed" in ops_notify.OPERATOR_MESSAGES
    assert "lane_second_pass_incomplete" in ops_notify.OPERATOR_MESSAGES


# --- the races -----------------------------------------------------------------------------------------------------


def _second_pass(rows, *, complete=True, target=LIVE_ARN, marker_at=None):
    from src.services import lane_deprovision

    event = {
        "action": lane_deprovision.SECOND_PASS_ACTION,
        "provider": "oci",
        "email": EMAIL,
        "deprovisioned_at": marker_at or datetime.now(timezone.utc).isoformat(),
    }
    with patch.object(lane_deprovision.lane_cleanup, "iter_lane_live_rows", return_value=(rows, complete)) as walk:
        result = lane_deprovision.process_lane_deprovision_second_pass(
            event, client=MagicMock(), followup_target_arn=target
        )
    return result, walk


def test_paused_add_cannot_reach_granted_and_second_pass_revokes(world):
    """(h) The first pass missed a ``processing`` row. The add returns 2xx after the marker; the marker refuses the
    ``processing -> granted`` write, so the row stays ``processing`` until the second pass revokes it."""
    world.put_item(Item=_item())
    marker_at = datetime.now(timezone.utc).isoformat()
    store.put_deprovision_marker(EMAIL, deprovisioned_at=marker_at)

    moved = store.transition_lane_processing_to_granted(
        "r1",
        attempt_id="attempt-1",
        user_email="alice@example.com",
        request_created_at=_read(world)["created_at"],
        confirmed_at=datetime.now(timezone.utc).isoformat(),
    )
    assert moved is False
    assert _read(world)["status"] == "processing"

    row = AccessRequest.from_item(_read(world))
    with _revoke_engine():
        result, _ = _second_pass([row], marker_at=marker_at)

    assert result == {"revoked": 1, "skipped": 0, "failed": 0, "truncated": False}
    after = _read(world)
    assert after["status"] == "revoked"
    assert after["lane_end_requested_at"]


def test_row_reaching_approved_during_walk_is_revoked_by_second_pass(world):
    """(h) ``-> granted`` committed before the marker, after the walk read the ``approved`` partition."""
    world.put_item(Item=_item(status="approved"))
    marker_at = datetime.now(timezone.utc).isoformat()
    store.put_deprovision_marker(EMAIL, deprovisioned_at=marker_at)

    row = AccessRequest.from_item(_read(world))
    with _revoke_engine():
        result, _ = _second_pass([row], marker_at=marker_at)

    assert result["revoked"] == 1
    assert _read(world)["status"] == "revoked"


def test_second_pass_ignores_rows_created_after_deprovision(world):
    """Real live rows: a re-provisioned user's newer request and another user's request are not this pass's business."""
    marker_at = datetime.now(timezone.utc).isoformat()
    newer_at = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
    world.put_item(Item=_item(request_id="old"))
    world.put_item(Item=_item(request_id="new", created_at=newer_at))
    world.put_item(Item=_item(request_id="stranger", user_email="bob@example.com"))
    rows = [AccessRequest.from_item(_read(world, rid)) for rid in ("new", "old", "stranger")]
    with _revoke_engine():
        result, _ = _second_pass(rows, marker_at=marker_at)

    assert result == {"revoked": 1, "skipped": 0, "failed": 0, "truncated": False}
    assert _read(world, "old")["status"] == "revoked"
    assert _read(world, "new")["status"] == "processing"
    assert _read(world, "stranger")["status"] == "processing"


def test_second_pass_counts_closed_rows_as_skipped():
    from src.services import lane_deprovision

    with patch.object(lane_deprovision, "revoke", side_effect=InvalidState("closed")):
        result, _ = _second_pass([_request()])
    assert result == {"revoked": 0, "skipped": 1, "failed": 0, "truncated": False}


def test_second_pass_failure_is_counted_and_alerted():
    from src.services import lane_deprovision

    with (
        patch.object(lane_deprovision, "revoke", side_effect=RuntimeError("lane down")),
        patch.object(lane_deprovision, "_alert_deprovision_failure") as alert,
    ):
        result, _ = _second_pass([_request(), _request(request_id="r2")])
    assert result["failed"] == 2 and result["revoked"] == 0
    assert alert.call_count == 2


def test_second_pass_revoke_failure_alerts_once_with_scim_reason():
    from src.services import lane_deprovision

    with (
        patch.object(lane_deprovision, "revoke", side_effect=RuntimeError("lane down")),
        patch.object(lane_deprovision, "notify_operators") as notify,
    ):
        result, _ = _second_pass([_request()])
    assert result["failed"] == 1
    notify.assert_called_once()
    assert notify.call_args.kwargs["reason"] == "scim_deprovision_failed"


def test_second_pass_revoke_failure_alert_swallows_a_notify_failure():
    from src.services import lane_deprovision

    with (
        patch.object(lane_deprovision, "revoke", side_effect=RuntimeError("lane down")),
        patch.object(lane_deprovision, "notify_operators", side_effect=RuntimeError("slack down")) as notify,
    ):
        result, _ = _second_pass([_request(), _request(request_id="r2")])
    assert result["failed"] == 2
    assert notify.call_count == 2


def test_truncated_second_pass_alerts_incomplete():
    from src.services import lane_deprovision

    with (
        patch.object(lane_deprovision, "revoke"),
        patch.object(lane_deprovision, "notify_operators") as notify,
    ):
        result, _ = _second_pass([_request()], complete=False)
    assert result["truncated"] is True and result["revoked"] == 1
    assert notify.call_args.kwargs["reason"] == "lane_second_pass_incomplete"


def test_second_pass_uses_the_deprovision_actor_and_target():
    from src.services import lane_deprovision

    with patch.object(lane_deprovision, "revoke") as revoke:
        _second_pass([_request()])
    assert revoke.call_args.args[:3] == ("r1", "scim-deprovision", "scim")
    assert revoke.call_args.kwargs["actor_type"] == "system"
    assert revoke.call_args.kwargs["followup_target_arn"] == LIVE_ARN


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"provider": "oci", "email": EMAIL},
        {"provider": "oci", "email": "", "deprovisioned_at": "x"},
        {"provider": "oci", "email": EMAIL, "deprovisioned_at": "not-a-date"},
    ],
)
def test_second_pass_rejects_a_malformed_payload(event):
    from src.services import lane_deprovision

    with pytest.raises(ValueError):
        lane_deprovision.process_lane_deprovision_second_pass(event, client=MagicMock())


# --- the revoke Lambda ---------------------------------------------------------------------------------------------


def test_scim_revoke_schedules_followup_at_live_arn(world, sweep_stubs):
    """A SCIM revoke of an OCI row inside the revoke Lambda schedules ``oci-followup-<id>`` at its own ``:live`` ARN
    (the revoke function has no ``REVOKE_LAMBDA_ARN``), for the sweep and for the second pass."""
    add_until = (datetime.now(timezone.utc) + timedelta(seconds=100)).isoformat()
    world.put_item(Item=_item(status="granted", lane_add_until=add_until))
    sweep_stubs["human_walk"].return_value = ([AccessRequest.from_item(_read(world))], None)
    with (
        patch.dict("os.environ", {"REVOKE_LAMBDA_ARN": ""}),
        _revoke_engine(followup=False),
        patch.object(grants.lane_cleanup, "create_one_shot_schedule") as create,
        patch.object(app_revoke, "_get_slack_client"),
    ):
        outcome = app_revoke.lambda_handler(SCIM_EVENT, _context())

    assert outcome["revoked"] == 1
    assert create.call_args.kwargs["name"] == "oci-followup-r1"
    assert create.call_args.kwargs["target_arn"] == LIVE_ARN
    assert sweep_stubs["schedule"].call_args.kwargs["target_arn"] == LIVE_ARN

    world.put_item(Item=_item(request_id="r2", status="granted", lane_add_until=add_until))
    row = AccessRequest.from_item(_read(world, "r2"))
    with (
        patch.dict("os.environ", {"REVOKE_LAMBDA_ARN": ""}),
        _revoke_engine(followup=False),
        patch.object(grants.lane_cleanup, "create_one_shot_schedule") as create,
        patch.object(app_revoke, "_get_slack_client"),
        patch.object(app_revoke.lane_deprovision.lane_cleanup, "iter_lane_live_rows", return_value=([row], True)),
    ):
        event = {
            "action": "lane_deprovision_second_pass",
            "provider": "oci",
            "email": EMAIL,
            "deprovisioned_at": datetime.now(timezone.utc).isoformat(),
        }
        second = app_revoke.lambda_handler(event, _context())

    assert second["result"]["revoked"] == 1
    assert create.call_args.kwargs["name"] == "oci-followup-r2"
    assert create.call_args.kwargs["target_arn"] == LIVE_ARN


def test_a_non_live_context_does_not_block_the_remove(world, sweep_stubs):
    world.put_item(
        Item=_item(status="granted", lane_add_until=(datetime.now(timezone.utc) + timedelta(seconds=100)).isoformat())
    )
    sweep_stubs["human_walk"].return_value = ([AccessRequest.from_item(_read(world))], None)
    with (
        patch.dict("os.environ", {"REVOKE_LAMBDA_ARN": ""}),
        _revoke_engine(followup=False) as _,
        patch.object(grants.lane_cleanup, "create_one_shot_schedule"),
        patch.object(app_revoke, "_get_slack_client"),
    ):
        outcome = app_revoke.lambda_handler(SCIM_EVENT, _context(arn="arn:aws:lambda:us-east-1:1:function:revoke"))
    assert outcome["revoked"] == 1
    assert _read(world)["status"] == "revoked"


def test_second_pass_action_routed_before_request_id_read():
    tree = ast.parse((SRC / "app_revoke.py").read_text())
    handler = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "lambda_handler")
    source = ast.unparse(handler)
    assert "lane_deprovision.SECOND_PASS_ACTION" in source
    assert source.index("lane_deprovision.SECOND_PASS_ACTION") < source.index(
        "return run_scheduled_expiry(event, context, origin='schedule')"
    )


def test_malformed_second_pass_event_is_dropped_not_retried():
    with patch.object(app_revoke, "_get_slack_client"):
        outcome = app_revoke.lambda_handler({"action": "lane_deprovision_second_pass"}, _context())
    assert outcome["statusCode"] == 400


@pytest.mark.parametrize("provider", [None, "", "aws", "nope"])
def test_second_pass_without_a_lane_provider_is_refused_with_an_alert_never_guessed(provider):
    from src.services import lane_deprovision

    event = {"email": EMAIL, "deprovisioned_at": datetime.now(timezone.utc).isoformat()}
    if provider is not None:
        event["provider"] = provider
    with (
        patch.object(lane_deprovision, "notify_operators") as notify,
        patch.object(lane_deprovision.lane_cleanup, "iter_lane_live_rows") as walk,
        pytest.raises(ValueError),
    ):
        lane_deprovision.process_lane_deprovision_second_pass(event, client=MagicMock())

    assert notify.call_args.kwargs["reason"] == "lane_second_pass_failed"
    walk.assert_not_called()


def test_second_pass_schedule_name_fits_the_scheduler_limit_for_any_provider_id():
    from src.services import lane_deprovision

    stamp = "2026-11-19T10:00:00+00:00"
    other_stamp = "2026-11-19T10:00:01+00:00"
    assert len(lane_deprovision.second_pass_schedule_name("oci", EMAIL, stamp)) == 59
    long_id = "a-very-long-lane-id-x"  # 21 characters
    names = {
        lane_deprovision.second_pass_schedule_name(long_id, EMAIL, stamp),
        lane_deprovision.second_pass_schedule_name(long_id, EMAIL, other_stamp),
        lane_deprovision.second_pass_schedule_name(long_id, "bob@example.com", stamp),
        lane_deprovision.second_pass_schedule_name(long_id + "y", EMAIL, stamp),
        lane_deprovision.second_pass_schedule_name("z" * 80, EMAIL, stamp),
    }
    assert len(names) == 5
    assert all(len(name) <= 64 for name in names)
    assert "alice" not in "".join(names).lower()


# --- ``processing`` rows of the other providers -------------------------------


def _claimed(minutes_ago: int, **extra) -> AccessRequest:
    claimed = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return _request(cloud_provider="aws", processing_started_at=claimed.isoformat(), **extra)


def _offboard_processing(sweep_stubs, rows, event=SCIM_EVENT):
    """Run the worker over ``rows``; returns the revoke mock and the status-transition mock."""
    sweep_stubs["processing"].return_value = (rows, None)
    with (
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker") as put,
        patch.object(
            scim_deprovision.lane_deprovision.dynamo, "transition_request_status", return_value=True
        ) as transition,
        patch.object(scim_deprovision, "revoke") as revoke,
        patch.object(scim_deprovision.lane_deprovision, "post_ops_text") as report,
    ):
        scim_deprovision.process_scim_deprovision(event, client=MagicMock(), followup_target_arn=LIVE_ARN)
    return revoke, transition, put, report


def _processing_pass_calls(sweep_stubs):
    calls = sweep_stubs["schedule"].call_args_list
    return [c.kwargs for c in calls if c.kwargs["payload"].get("processing_pass_before")]


def test_a_processing_row_whose_answer_was_lost_is_removed(sweep_stubs):
    revoke, transition, _, _ = _offboard_processing(sweep_stubs, [_claimed(20)])

    transition.assert_called_once_with("r1", expected_statuses=("processing",), status="granted")
    assert [c.args[0] for c in revoke.call_args_list] == ["r1"]


def test_an_approval_still_holding_its_lease_is_left_for_the_delayed_pass(sweep_stubs):
    revoke, transition, put, _ = _offboard_processing(sweep_stubs, [_claimed(1)])

    revoke.assert_not_called()
    transition.assert_not_called()
    (schedule,) = _processing_pass_calls(sweep_stubs)
    assert schedule["delay_seconds"] > 600 and schedule["target_arn"] == LIVE_ARN
    assert len(schedule["name"]) <= 64 and "alice" not in schedule["name"].lower()
    assert schedule["payload"] == {
        **SCIM_EVENT,
        "processing_pass_before": put.call_args.kwargs["deprovisioned_at"],
    }


def test_the_delayed_pass_removes_only_what_was_claimed_before_the_offboarding(sweep_stubs):
    event = {**SCIM_EVENT, "processing_pass_before": (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()}
    rows = [_claimed(12), _claimed(2, request_id="after-reactivation")]

    revoke, _, put, _ = _offboard_processing(sweep_stubs, rows, event)

    assert [c.args[0] for c in revoke.call_args_list] == ["r1"]
    put.assert_not_called()
    sweep_stubs["human_walk"].assert_not_called()
    sweep_stubs["schedule"].assert_not_called()


def test_the_delayed_pass_reports_an_approval_that_is_still_running(sweep_stubs):
    event = {**SCIM_EVENT, "processing_pass_before": datetime.now(timezone.utc).isoformat()}

    revoke, _, _, report = _offboard_processing(sweep_stubs, [_claimed(1)], event)

    revoke.assert_not_called()
    assert "request r1" in report.call_args.args[1]


def test_processing_rows_with_their_own_cleanup_are_not_taken(sweep_stubs):
    rows = [_claimed(20, grant_kind="agent_session"), _request(cloud_provider="github", processing_started_at="")]

    revoke, transition, _, _ = _offboard_processing(sweep_stubs, rows)

    revoke.assert_not_called()
    transition.assert_not_called()


def test_the_delayed_pass_takes_an_approval_which_began_before_and_was_claimed_after(sweep_stubs):
    now = datetime.now(timezone.utc)
    event = {**SCIM_EVENT, "processing_pass_before": (now - timedelta(minutes=20)).isoformat()}
    row = _claimed(19, approval_started_at=(now - timedelta(minutes=21)).isoformat())

    revoke, _, _, _ = _offboard_processing(sweep_stubs, [row], event)

    assert [c.args[0] for c in revoke.call_args_list] == ["r1"]


def test_the_second_pass_leaves_what_an_earlier_holder_of_the_address_created():
    now = datetime.now(timezone.utc)
    email = "dana@acme.example"
    held_since = (now - timedelta(hours=1)).isoformat()
    previous_holder = {
        "scim_id": "u-2",
        "previous_emails": [{"address": email, "since": (now - timedelta(days=9)).isoformat(), "until": held_since}],
    }
    theirs = _request(request_id="theirs", user_email=email, created_at=(now - timedelta(days=1)).isoformat())
    mine = _request(request_id="mine", user_email=email, created_at=(now - timedelta(minutes=30)).isoformat())
    event = {
        "provider": "oci",
        "email": email,
        "deprovisioned_at": now.isoformat(),
        "user_scim_id": "u-1",
        "previous_emails": None,
        "held_since": held_since,
    }
    lane_deprovision = scim_deprovision.lane_deprovision
    with (
        patch("src.core.scim_store.list_user_records", return_value=[previous_holder]),
        patch.object(lane_deprovision.lane_cleanup, "iter_lane_live_rows", return_value=([theirs, mine], True)),
        patch.object(lane_deprovision, "revoke") as revoke,
    ):
        lane_deprovision.process_lane_deprovision_second_pass(event, client=MagicMock())

    assert [c.args[0] for c in revoke.call_args_list] == ["mine"]
