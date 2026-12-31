"""Every revoke-Lambda path to an Oracle Cloud revoke sends the lane remove itself (final-review C-1).

The revoke Lambda has no REVOKE_LAMBDA_NAME (it cannot invoke itself), so ``execute_revoke_role`` used to answer
``lane_unavailable`` for every offboarding revoke. These tests leave ``execute_revoke_role`` UN-stubbed and fake only
the boto3 Lambda client under the lane proxy, so a regression shows as a missing lane remove.
"""

import io
import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src import app_revoke
from src.core import grants
from src.models.request import AccessRequest
from src.services import grant_execution, lane_deprovision, scim_deprovision
from src.services.providers import lane_proxy

EMAIL = "alice@example.com"
SCIM_EVENT = {"action": "scim_deprovision", "user_scim_id": "u-1", "reason": "deactivated", "email": EMAIL}
FOLLOWUP_ARN = "arn:aws:lambda:us-east-1:1:function:revoke:live"


def _row(status="processing", **extra) -> AccessRequest:
    item = {
        "request_id": "r1",
        "user_email": EMAIL,
        "slack_user_id": "U1",
        "account_id": "DEFAULT",
        "cloud_provider": "oci",
        "permission": "Admin",
        "justification": "j",
        "status": status,
        "created_at": "2026-11-19T09:00:00.000000+00:00",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-r1",
        "scheduler_name": "revoke-r1",
        "expires_at": "2026-11-19T12:00:00+00:00",
    }
    item.update(extra)
    return AccessRequest.from_item(item)


class FakeLambda:
    """The lowest seam: every ``boto3.client("lambda").invoke`` the proxy or the revoke worker client makes."""

    def __init__(self):
        self.calls = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        body = {"ok": True, "result": {"removed": True}}
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(body).encode())}

    def lane_actions(self):
        return [json.loads(c["Payload"])["action"] for c in self.calls if "oci-lane" in c["FunctionName"]]


@pytest.fixture
def fake_lambda(monkeypatch):
    fake = FakeLambda()
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "cloud-access-bot-oci-lane:live")
    monkeypatch.delenv("REVOKE_LAMBDA_NAME", raising=False)
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::1:role/scheduler")
    monkeypatch.setattr(lane_proxy.boto3, "client", lambda service, config=None: fake)
    monkeypatch.setattr(grant_execution.boto3, "client", lambda *a, **k: fake, raising=False)
    return fake


@pytest.fixture
def engine():
    """The revoke engine's durable collaborators; ``execute_revoke_role`` and the lane proxy are NOT touched."""
    with (
        patch.object(grants, "get_access_request") as get,
        patch.object(grants.lane_request_store, "mark_lane_end_requested", return_value=_row("processing")),
        patch.object(grants.lane_cleanup, "schedule_followup_remove"),
        patch.object(grants, "revoke_request_for_actor", return_value=True) as commit,
        patch.object(grants, "cancel_revocation_schedule"),
        patch.object(grants, "emit_access_ended"),
        patch.object(grants, "notify_reconciliation_operators", return_value=True),
        patch.object(grants.audit, "emit"),
    ):
        get.return_value = _row()
        yield MagicMock(get=get, commit=commit)


@pytest.fixture
def sweep(monkeypatch):
    with (
        # The worker asks who else had the current address; there is no directory table here.
        patch("src.core.scim_store.list_user_records", return_value=[]),
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=0),
        patch.object(scim_deprovision, "_tombstone_token_families_for_email", return_value=0),
        patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0),
        patch.object(scim_deprovision, "_sweep_agent_rows"),
        patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as human,
        patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)) as proc,
        patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value={"Admin": {"DEFAULT": "g1"}}),
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision.lane_deprovision, "create_one_shot_schedule"),
    ):
        yield {"human": human, "processing": proc}


def _context():
    context = MagicMock()
    context.invoked_function_arn = FOLLOWUP_ARN
    context.get_remaining_time_in_millis.return_value = 25_000
    return context


def _processing_only(sweep, row):
    """The lane row is visible only to the processing-row sweep (the human walk lists no ``processing`` rows)."""
    sweep["processing"].return_value = ([row], None)


def test_scim_handler_human_walk_row_sends_the_lane_remove(fake_lambda, engine, sweep):
    sweep["human"].return_value = ([_row("granted")], None)
    engine.get.return_value = _row("granted")

    result = app_revoke.lambda_handler(SCIM_EVENT, _context())

    assert result["revoked"] >= 1 and result["failed"] == 0
    assert fake_lambda.lane_actions() == ["remove_member"]
    engine.commit.assert_called()


def test_scim_handler_processing_row_sweep_sends_the_lane_remove(fake_lambda, engine, sweep):
    _processing_only(sweep, _row("processing"))

    result = app_revoke.lambda_handler(SCIM_EVENT, _context())

    assert result["revoked"] == 1 and result["failed"] == 0
    assert "remove_member" in fake_lambda.lane_actions()
    engine.commit.assert_called_once()


def test_lane_second_pass_handler_sends_the_lane_remove(fake_lambda, engine):
    deprovisioned_at = datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc).isoformat()
    event = {
        "action": lane_deprovision.SECOND_PASS_ACTION,
        "provider": "oci",
        "email": EMAIL,
        "deprovisioned_at": deprovisioned_at,
    }
    with patch.object(lane_deprovision.lane_cleanup, "iter_lane_live_rows", return_value=([_row("granted")], True)):
        result = app_revoke.lambda_handler(event, _context())

    assert result["result"]["revoked"] == 1 and result["result"]["failed"] == 0
    assert "remove_member" in fake_lambda.lane_actions()


def test_lane_followup_handler_sends_the_lane_remove(fake_lambda):
    """The follow-up already called the provider directly; pinned so that it keeps working without the env var."""
    event = {
        "action": "lane_followup_remove",
        "provider": "oci",
        "request_id": "r1",
        "account_id": "DEFAULT",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
    }
    with patch.object(app_revoke.lane_cleanup, "live_membership_holders", return_value=[]):
        result = app_revoke.lambda_handler(event, _context())

    assert result["result"] == {"result": "removed"}
    assert fake_lambda.lane_actions() == ["remove_member"]


def test_direct_lane_call_passes_the_snapshot_ids_and_the_deadline(fake_lambda):
    row = _row("granted")
    deadline = int(datetime.now(timezone.utc).timestamp() * 1000) + 20_000
    result = grant_execution.execute_revoke_role(
        grants.get_provider("oci"),
        row,
        grants._provider_snapshot_kwargs(row),
        in_revoke_worker=True,
        deadline_ms=deadline,
    )
    assert result == {"success": True, "error": None}
    body = json.loads(fake_lambda.calls[0]["Payload"])
    assert (body["tenancy"], body["group_id"], body["user_id"]) == ("DEFAULT", "g1", "u1")
    assert body["deadline_ms"] <= deadline


def test_main_api_path_never_calls_the_lane_directly(fake_lambda, engine):
    """No REVOKE_LAMBDA_NAME and no ``in_revoke_worker``: fail closed, no lane call, row untouched."""
    from src.core.errors import Transient

    with pytest.raises(Transient):
        grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())

    assert fake_lambda.calls == []
    engine.commit.assert_not_called()


def test_main_api_callers_pass_the_keyword_false(engine):
    with patch.object(grants, "execute_revoke_role", return_value={"success": True}) as remove:
        grants.revoke("r1", "U-ADMIN", "slack", client=MagicMock())
        engine.get.return_value = _row()
        grants.revoke_now("r1", "U-ADMIN", "slack", client=MagicMock())
    assert [c.kwargs["in_revoke_worker"] for c in remove.call_args_list] == [False, False]


def test_revoke_lambda_entry_points_pass_the_keyword_true(sweep, engine):
    _processing_only(sweep, _row("processing"))
    with patch.object(scim_deprovision, "revoke") as revoke:
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock(), in_revoke_worker=True)
    assert revoke.call_args.kwargs["in_revoke_worker"] is True
    with patch.object(scim_deprovision, "revoke") as revoke:
        scim_deprovision.process_scim_deprovision(SCIM_EVENT, client=MagicMock())
    assert revoke.call_args.kwargs["in_revoke_worker"] is False


def test_env_var_set_without_the_keyword_still_uses_the_revoke_worker(fake_lambda, monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
    row = _row("granted")
    body = {"result": {"success": True}}
    fake_lambda.invoke = lambda **kw: (
        fake_lambda.calls.append(kw),
        {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(body).encode())},
    )[1]
    result = grant_execution.execute_revoke_role(MagicMock(), row, {})
    assert result == {"success": True}
    assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-revoke"]
