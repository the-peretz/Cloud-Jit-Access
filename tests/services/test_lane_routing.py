"""Task 5: lane-family providers are forced onto the workers whatever the worker flags say."""

import io
import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.provider_gate import ProviderDisabled
from src.services import grant_execution
from src.services.grant_execution import GrantWorkerUnavailable

ALL_STATES = pytest.mark.parametrize("oci_flag_state", ["on", "never_enabled", "killed"], indirect=True)
pytestmark = [ALL_STATES]


@pytest.fixture(autouse=True)
def _lane_env(monkeypatch, oci_flag_state):
    monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", "grant-worker-fn")
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "revoke-fn")


def _request(provider="oci", account_id="DEFAULT"):
    return SimpleNamespace(
        request_id="req-1",
        processing_attempt_id="att-1",
        provider_operation_id="op-1",
        cloud_provider=provider,
        user_email="user@example.com",
        account_id=account_id,
        permission="ReadOnly",
        reconciliation_generation=3,
        reconciliation_owner="owner-1",
        provider_principal_id=None,
        provider_permission_id=None,
        sandbox_lease_id=None,
    )


def _client(result=None):
    client = MagicMock()
    body = json.dumps({"ok": True, "result": result or {"status": "pending"}}).encode()
    client.invoke.return_value = {"StatusCode": 200, "Payload": io.BytesIO(body)}
    return client


def _sent(client):
    return json.loads(client.invoke.call_args.kwargs["Payload"])


def test_lane_assign_uses_worker_when_grant_worker_flag_off(monkeypatch, oci_flag_state):
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.grant_execution.invoke_grant_worker", return_value={"status": "pending"}) as invoke,
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=None),
    ):
        if oci_flag_state == "on":
            grant_execution.execute_assign_role(provider, _request(), {})
            assert invoke.call_count == 1
        else:
            with pytest.raises(ProviderDisabled):
                grant_execution.execute_assign_role(provider, _request(), {})
            invoke.assert_not_called()
    provider.assign_role.assert_not_called()


def test_lane_assign_without_worker_name_raises_unavailable(monkeypatch, oci_flag_state):
    monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", "")
    provider = MagicMock()
    expected = GrantWorkerUnavailable if oci_flag_state == "on" else ProviderDisabled
    with (
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=None),
        patch("src.services.grant_execution.boto3.client") as client,
        pytest.raises(expected),
    ):
        grant_execution.execute_assign_role(provider, _request(), {})
    client.assert_not_called()
    provider.assign_role.assert_not_called()


def test_lane_check_and_verify_use_worker_when_flag_off():
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.grant_execution.invoke_grant_worker", return_value={"status": "pending"}) as invoke,
    ):
        grant_execution.execute_check_role_assignment(provider, _request())
        grant_execution.execute_verify_role_assignment(provider, _request())
    assert [c.args[0] for c in invoke.call_args_list] == [
        grant_execution.CHECK_ACTION,
        grant_execution.VERIFY_ACTION,
    ]
    provider.check_role_assignment.assert_not_called()
    provider.verify_role_assignment.assert_not_called()


def test_lane_revoke_from_api_uses_revoke_worker_when_flag_off():
    provider = MagicMock()
    with (
        patch("src.services.grant_execution.revoke_worker_enabled", return_value=False),
        patch("src.services.grant_execution._invoke_revoke_worker", return_value={"success": True}) as invoke,
    ):
        result = grant_execution.execute_revoke_role(provider, _request(), {})
    assert result == {"success": True}
    invoke.assert_called_once_with("req-1")
    provider.revoke_role.assert_not_called()


def test_lane_revoke_without_worker_name_is_lane_unavailable_and_never_calls_provider(monkeypatch):
    monkeypatch.delenv("REVOKE_LAMBDA_NAME")
    provider = MagicMock()
    with patch("src.services.grant_execution._invoke_revoke_worker") as invoke:
        result = grant_execution.execute_revoke_role(provider, _request(), {})
    assert result == {"success": False, "error_code": "lane_unavailable"}
    invoke.assert_not_called()
    provider.revoke_role.assert_not_called()


def test_lane_revoke_blank_worker_name_is_lane_unavailable(monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "  ")
    provider = MagicMock()
    result = grant_execution.execute_revoke_role(provider, _request(), {})
    assert result == {"success": False, "error_code": "lane_unavailable"}
    provider.revoke_role.assert_not_called()


def test_check_payload_carries_fence_and_deadline():
    client = _client()
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=False),
        patch("src.services.grant_execution.boto3.client", return_value=client),
    ):
        grant_execution.execute_check_role_assignment(MagicMock(), _request())
    body = _sent(client)
    assert body["reconciliation_generation"] == 3
    assert body["reconciliation_owner"] == "owner-1"
    assert isinstance(body["deadline_ms"], int)


def test_assign_payload_has_deadline_but_no_fence():
    client = _client()
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        grant_execution.invoke_grant_worker("grant", "req-1")
    body = _sent(client)
    assert "deadline_ms" in body
    assert "reconciliation_generation" not in body
    assert "reconciliation_owner" not in body


def test_deadline_ms_matches_read_timeout():
    client = _client()
    before = int(time.time() * 1000)
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        grant_execution.invoke_grant_worker("grant", "req-1")
    after = int(time.time() * 1000)
    deadline = _sent(client)["deadline_ms"]
    assert before + 35_000 <= deadline <= after + 35_000


def test_deadline_ms_uses_bounded_read_timeout():
    client = _client()
    budget = MagicMock()
    budget.remaining.return_value = 100.0
    before = int(time.time() * 1000)
    with (
        patch("src.services.grant_execution.current_budget", return_value=budget),
        patch("src.services.grant_execution.grant_read_timeout", return_value=12.7),
        patch("src.services.grant_execution._quantize_down", return_value=10.0),
        patch("src.services.grant_execution._bounded_lambda_client", return_value=client),
    ):
        grant_execution.invoke_grant_worker("grant", "req-1")
    after = int(time.time() * 1000)
    assert before + 10_000 <= _sent(client)["deadline_ms"] <= after + 10_000


def test_revoke_worker_payload_carries_deadline():
    client = _client({"success": True})
    before = int(time.time() * 1000)
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        grant_execution._invoke_revoke_worker("req-1")
    after = int(time.time() * 1000)
    body = _sent(client)
    assert before + 35_000 <= body["deadline_ms"] <= after + 35_000
    assert body["action"] == "provider_revoke"


@pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws", "aws-gov"])
@pytest.mark.parametrize("worker_on", [True, False])
def test_non_lane_providers_unchanged(provider, worker_on):
    prov = MagicMock()
    prov.assign_role.return_value = {"status": "success", "success": True}
    prov.check_role_assignment.return_value = {"status": "success"}
    prov.revoke_role.return_value = {"success": True}
    req = _request(provider, "111111111111")
    entry = SimpleNamespace(credentials="static_key")
    with (
        patch("src.services.grant_execution.grant_worker_enabled", return_value=worker_on),
        patch("src.services.grant_execution.revoke_worker_enabled", return_value=worker_on),
        patch("src.services.grant_execution.require_provider_enabled"),
        patch("src.services.grant_execution.require_sandbox_access_allowed", return_value=None),
        patch("src.services.grant_execution.get_provider_entry", return_value=entry),
        patch("src.services.grant_execution.invoke_grant_worker", return_value={"status": "pending"}) as grant_inv,
        patch("src.services.grant_execution._invoke_revoke_worker", return_value={"success": True}) as revoke_inv,
    ):
        grant_execution.execute_assign_role(prov, req, {})
        grant_execution.execute_check_role_assignment(prov, req)
        grant_execution.execute_revoke_role(prov, req, {})
    assert grant_inv.call_count == (2 if worker_on else 0)
    assert revoke_inv.call_count == (1 if worker_on else 0)
    assert prov.assign_role.call_count == (0 if worker_on else 1)
    assert prov.check_role_assignment.call_count == (0 if worker_on else 1)
    assert prov.revoke_role.call_count == (0 if worker_on else 1)


def test_process_provider_revoke_passes_deadline_only_for_lane():
    from src import app_revoke

    for provider_id, expect in (("oci", True), ("aws", False)):
        prov = MagicMock()
        row = SimpleNamespace(cloud_provider=provider_id, user_email="u@e.com", account_id="a", permission="p")
        with (
            patch("src.app_revoke.get_access_request", return_value=row),
            patch("src.app_revoke.get_provider", return_value=prov),
            patch("src.app_revoke._request_snapshot_kwargs", return_value={}),
        ):
            app_revoke.process_provider_revoke("req-1", deadline_ms=123)
        kwargs = prov.revoke_role.call_args.kwargs
        assert ("deadline_ms" in kwargs) is expect
        if expect:
            assert kwargs["deadline_ms"] == 123


def test_provider_revoke_route_passes_event_deadline():
    from src import app_revoke

    with patch("src.app_revoke.process_provider_revoke", return_value={"success": True}) as proc:
        app_revoke.lambda_handler({"action": "provider_revoke", "request_id": "r1", "deadline_ms": 99}, None)
        app_revoke.lambda_handler({"action": "provider_revoke", "request_id": "r1"}, None)
    assert proc.call_args_list[0].kwargs == {"deadline_ms": 99}
    assert proc.call_args_list[1].kwargs == {"deadline_ms": None}
