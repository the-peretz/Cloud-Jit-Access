"""Grant-worker invoke seam (2026-09-01 minimal public-exposure reduction).

Mirrors the live-proven cross-Lambda invoke in src/services/scim_deprovision.py,
but synchronous and with botocore retries disabled -- a retried
RequestResponse invoke would run the worker twice and could double-mint a
real cloud grant for one approve click.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.flags import env_var_name
from src.services import grant_execution

#: THE SEAM HAS TWO GATES since Plan 4 Task 11: the rollout flag AND a
#: configured function name. Tests that exercise the seam must arm both --
#: the name alone stopped being the "on" signal, and a test that set only the
#: name would silently exercise the direct provider path instead.
GRANT_FLAG_ENV = env_var_name(grant_execution.GRANT_WORKER_FLAG)


def test_the_seam_is_off_when_the_env_var_is_absent(monkeypatch):
    monkeypatch.setenv(GRANT_FLAG_ENV, "true")
    monkeypatch.delenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, raising=False)

    assert grant_execution.grant_worker_enabled() is False


@pytest.mark.parametrize("value", ["", "   "])
def test_a_blank_env_var_is_also_off(monkeypatch, value):
    monkeypatch.setenv(GRANT_FLAG_ENV, "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, value)

    assert grant_execution.grant_worker_enabled() is False


def test_the_flag_and_the_name_together_turn_the_seam_on(monkeypatch):
    monkeypatch.setenv(GRANT_FLAG_ENV, "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-grant-worker:live")

    assert grant_execution.grant_worker_enabled() is True


def test_the_name_alone_no_longer_turns_the_seam_on(monkeypatch):
    """Plan 4 Task 11's deliberate tightening. Before it, any non-blank name
    armed the seam; now the rollout flag must say so too, so the flag is the
    single thing a kill switch has to subtract."""
    monkeypatch.delenv(GRANT_FLAG_ENV, raising=False)
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-grant-worker:live")

    assert grant_execution.grant_worker_enabled() is False


def _lambda_response(payload: dict, *, status=200, function_error=None):
    body = {"StatusCode": status, "Payload": MagicMock()}
    body["Payload"].read.return_value = json.dumps(payload).encode("utf-8")
    if function_error:
        body["FunctionError"] = function_error
    return body


def test_invoke_sends_request_response_with_no_qualifier_and_no_retries(monkeypatch):
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")
    client = MagicMock()
    client.invoke.return_value = _lambda_response({"ok": True, "result": {"status": "success"}})

    with patch("src.services.grant_execution.boto3.client", return_value=client) as client_factory:
        result = grant_execution.invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    assert result == {"status": "success"}
    kwargs = client.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "gw"
    assert kwargs["InvocationType"] == "RequestResponse"
    assert "Qualifier" not in kwargs
    payload = json.loads(kwargs["Payload"])
    assert isinstance(payload.pop("deadline_ms"), int)  # additive field
    assert payload == {
        "action": "grant_create",
        "request_id": "req-1",
        "attempt_id": "att-1",
    }
    # Never double-mint: botocore retries must be off on this client.
    config = client_factory.call_args.kwargs["config"]
    assert config.retries["max_attempts"] == 0


def test_a_typed_worker_refusal_raises_grant_worker_refused(monkeypatch):
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")
    client = MagicMock()
    client.invoke.return_value = _lambda_response({"ok": False, "error_code": "tombstoned"})

    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with pytest.raises(grant_execution.GrantWorkerRefused) as raised:
            grant_execution.invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="a")

    assert raised.value.code == "tombstoned"


@pytest.mark.parametrize(
    "response",
    [
        _lambda_response({"ok": True, "result": {}}, status=500),
        _lambda_response({"ok": True, "result": {}}, function_error="Unhandled"),
        _lambda_response({"nonsense": True}),
    ],
)
def test_a_broken_invoke_raises_grant_worker_unavailable(monkeypatch, response):
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")
    client = MagicMock()
    client.invoke.return_value = response

    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with pytest.raises(grant_execution.GrantWorkerUnavailable):
            grant_execution.invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="a")


def test_a_boto_exception_never_leaks_its_text(monkeypatch, caplog):
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")
    client = MagicMock()
    client.invoke.side_effect = RuntimeError("secret-bearing AWS text")

    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with pytest.raises(grant_execution.GrantWorkerUnavailable):
            grant_execution.invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="a")

    assert "secret-bearing" not in caplog.text


def _request():
    return SimpleNamespace(
        request_id="req-1",
        processing_attempt_id="att-1",
        provider_operation_id="op-9",
        cloud_provider="tencent",
        user_email="user@example.com",
        account_id="900000001004",
        permission="ReadOnly",
        provider_principal_id="pid-1",
        provider_permission_id="perm-1",
    )


def test_assign_role_goes_direct_when_the_flag_is_off(monkeypatch):
    monkeypatch.delenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, raising=False)
    calls = []

    def _assign(email, account_id, permission, **kwargs):
        calls.append((email, account_id, permission, kwargs))
        return {"status": "success", "success": True}

    provider = SimpleNamespace(assign_role=_assign)
    result = grant_execution.execute_assign_role(
        provider, _request(), {"provider_principal_id": "pid-1", "provider_permission_id": "perm-1"}
    )

    assert result == {"status": "success", "success": True}
    assert calls == [
        (
            "user@example.com",
            "900000001004",
            "ReadOnly",
            {"provider_principal_id": "pid-1", "provider_permission_id": "perm-1"},
        )
    ]


def test_commercial_aws_still_uses_direct_path_when_grant_worker_is_off(monkeypatch):
    monkeypatch.delenv(GRANT_FLAG_ENV, raising=False)
    monkeypatch.delenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, raising=False)
    request = _request()
    request.cloud_provider = "aws"
    provider = MagicMock()
    provider.assign_role.return_value = {"status": "success", "success": True}

    result = grant_execution.execute_assign_role(provider, request, {"region": None})

    assert result == {"status": "success", "success": True}
    provider.assign_role.assert_called_once_with("user@example.com", "900000001004", "ReadOnly", region=None)


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_access_key_provider_does_not_fall_back_when_grant_worker_is_killed(monkeypatch, caplog, aws_gov_flag_state):
    from src.core import flags

    assert aws_gov_flag_state == "on"
    monkeypatch.setenv("FLAG_PROVIDER_GRANT_VIA_WORKER", "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")
    monkeypatch.setattr(flags, "_killed", lambda name: name == grant_execution.GRANT_WORKER_FLAG)
    request = _request()
    request.cloud_provider = "aws-gov"
    provider = SimpleNamespace(assign_role=lambda *_args, **_kwargs: pytest.fail("direct AWS call"))

    with patch("src.services.grant_execution.boto3.client") as boto_client:
        result = grant_execution.execute_assign_role(provider, request, {})

    assert result == {"status": "pending", "success": False, "error": None}
    assert "operation_id" not in result
    assert "aws-gov" in caplog.text
    assert "grant_worker_required" in caplog.text
    boto_client.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("action", [grant_execution.CHECK_ACTION, grant_execution.VERIFY_ACTION])
def test_read_only_provider_actions_still_use_direct_path_with_provider_flag_off(
    monkeypatch, aws_gov_flag_state, action
):
    monkeypatch.delenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, raising=False)
    request = _request()
    request.cloud_provider = "aws-gov"
    provider = SimpleNamespace(
        check_role_assignment=lambda operation_id: {"status": "success", "operation_id": operation_id},
        verify_role_assignment=lambda **_kwargs: {"verified": True},
    )

    if action == grant_execution.CHECK_ACTION:
        result = grant_execution.execute_check_role_assignment(provider, request)
        assert result == {"status": "success", "operation_id": "op-9"}
    else:
        result = grant_execution.execute_verify_role_assignment(provider, request)
        assert result == {"verified": True}


def test_assign_role_goes_through_the_worker_when_the_flag_is_on(monkeypatch):
    monkeypatch.setenv(GRANT_FLAG_ENV, "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")

    def _must_not_run(*args, **kwargs):
        raise AssertionError("the direct provider call must not run when the seam is on")

    with patch(
        "src.services.grant_execution.invoke_grant_worker",
        return_value={"status": "pending", "operation_id": "op-9"},
    ) as invoke:
        result = grant_execution.execute_assign_role(SimpleNamespace(assign_role=_must_not_run), _request(), {})

    assert result == {"status": "pending", "operation_id": "op-9"}
    invoke.assert_called_once_with(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")


def test_check_goes_through_the_worker_with_the_operation_id(monkeypatch):
    monkeypatch.setenv(GRANT_FLAG_ENV, "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")

    with patch(
        "src.services.grant_execution.invoke_grant_worker", return_value={"status": "success", "success": True}
    ) as invoke:
        result = grant_execution.execute_check_role_assignment(SimpleNamespace(), _request())

    assert result == {"status": "success", "success": True}
    invoke.assert_called_once_with(
        grant_execution.CHECK_ACTION,
        "req-1",
        operation_id="op-9",
        reconciliation_generation=None,
        reconciliation_owner=None,
    )


def test_verify_maps_an_unsupported_worker_refusal_to_not_checked(monkeypatch):
    """ "unsupported" must become None ("not checked"), never False -- only
    False is actionable, and a False here would demote a healthy grant."""
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "gw")

    with patch(
        "src.services.grant_execution.invoke_grant_worker",
        side_effect=grant_execution.GrantWorkerRefused("unsupported"),
    ):
        assert grant_execution.execute_verify_role_assignment(SimpleNamespace(), _request()) is None


def test_verify_returns_none_when_a_direct_provider_cannot_verify(monkeypatch):
    monkeypatch.delenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, raising=False)

    assert grant_execution.execute_verify_role_assignment(SimpleNamespace(), _request()) is None
