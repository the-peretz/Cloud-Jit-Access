import logging

import pytest
from Tea.exceptions import TeaException

import src.config as config
from src.services.providers import alicloud
from src.services.providers.alicloud import ALICLOUD_CREDENTIAL_FAILURE_CODES, AlicloudProvider

NEAR_MISS = [
    "InvalidAccessKeyId.AccessPolicyDenied",
    "Forbidden.RAM",
    "SignatureNonceUsed",
    "EntityNotExists.AccessAssignment",
]


class FakeClient:
    def __init__(self, error=None):
        self.error = error
        self.writes = 0
        self.polls = 0

    def _write(self, _request):
        self.writes += 1
        if self.error is not None:
            raise self.error
        return type("R", (), {"body": type("B", (), {"task": type("T", (), {"task_id": "t1"})()})()})()

    create_access_assignment = _write
    delete_access_assignment = _write

    def get_task_status(self, _request):
        self.polls += 1
        status = type("S", (), {"status": "SUCCESS", "error_message": None})()
        return type("R", (), {"body": type("B", (), {"task_status": status, "task": status})()})()


def tea(code):
    return TeaException({"code": code, "message": "x"})


@pytest.fixture(autouse=True)
def _gate():
    config._gate_stamps.clear()
    yield
    config._gate_stamps.clear()


@pytest.fixture
def invalidated(monkeypatch):
    calls = []
    real = alicloud.invalidate_ssm_secrets
    monkeypatch.setattr(alicloud, "invalidate_ssm_secrets", lambda *a: calls.append(a) or real(*a))
    return calls


def _provider(monkeypatch, *clients, poll=True, rotated=True):
    provider = AlicloudProvider()
    pairs = iter([("old-id", "old-secret")] + [("new-id", "new-secret") if rotated else ("old-id", "old-secret")] * 5)
    monkeypatch.setattr(provider, "_credential_pair", lambda: next(pairs))
    queue = list(clients)
    built = []

    def factory():
        client = queue.pop(0)
        built.append(client)
        return client

    monkeypatch.setattr(provider, "_get_client", factory)
    monkeypatch.setattr(provider, "_get_directory_id", lambda: "d1")
    if poll:
        monkeypatch.setattr(
            provider,
            "_poll_task",
            lambda client, directory_id, task_id: (client.get_task_status(None), {"success": True, "error": None})[1],
        )
    return provider, built


def _delete(provider):
    return provider.revoke_role("a@example.com", "1", "R", provider_principal_id="u", provider_permission_id="p")


def _create(provider):
    return provider.assign_role("a@example.com", "1", "R", provider_principal_id="u", provider_permission_id="p")


@pytest.mark.parametrize("code", sorted(ALICLOUD_CREDENTIAL_FAILURE_CODES))
def test_credential_failure_on_delete_retries_once_on_a_fresh_client_and_polls_it(monkeypatch, invalidated, code):
    first, second = FakeClient(tea(code)), FakeClient()
    provider, _ = _provider(monkeypatch, first, second)
    result = _delete(provider)
    assert result["success"] is True
    assert (first.writes, second.writes) == (1, 1)
    assert (first.polls, second.polls) == (0, 1)
    assert invalidated == [("alicloud", "SSM_ALICLOUD_ACCESS_KEY_ID", "SSM_ALICLOUD_ACCESS_KEY_SECRET")]


@pytest.mark.parametrize("code", sorted(ALICLOUD_CREDENTIAL_FAILURE_CODES))
def test_credential_failure_on_create_retries_once(monkeypatch, code):
    first, second = FakeClient(tea(code)), FakeClient()
    provider, _ = _provider(monkeypatch, first, second)
    result = _create(provider)
    assert result["success"] is True
    assert (first.writes, second.writes) == (1, 1)
    assert (first.polls, second.polls) == (0, 1)


def test_gated_refresh_returns_todays_failure(monkeypatch):
    code = "SignatureDoesNotMatch"
    # The first revoke consumes the gate (its retry fails again); the second is rate limited.
    provider, _ = _provider(monkeypatch, FakeClient(tea(code)), FakeClient(tea(code)))
    _delete(provider)
    third = FakeClient(tea(code))
    provider2, _ = _provider(monkeypatch, third)
    result = _delete(provider2)
    assert third.writes == 1
    assert result == {"success": False, "error": str(tea(code)), "error_code": code}


@pytest.mark.parametrize("code", NEAR_MISS)
def test_near_miss_codes_never_refresh(monkeypatch, invalidated, code):
    client = FakeClient(tea(code))
    provider, _ = _provider(monkeypatch, client)
    result = _delete(provider)
    assert invalidated == []
    assert client.writes == 1
    if code == "EntityNotExists.AccessAssignment":
        assert result["success"] is True or result["error_code"] == code
    else:
        assert result == {"success": False, "error": str(tea(code)), "error_code": code}


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_absent_code_still_idempotent_in_both_flag_states(monkeypatch, flag):
    if flag:
        monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", flag)
    provider, _ = _provider(monkeypatch, FakeClient(tea("EntityNotExists.AccessAssignment")))
    assert _delete(provider) == {"success": True, "error": None}


def test_absent_code_on_the_retried_call_still_applies(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", "true")
    provider, _ = _provider(
        monkeypatch, FakeClient(tea("InvalidAccessKeyId.NotFound")), FakeClient(tea("EntityNotExists.AccessAssignment"))
    )
    assert _delete(provider) == {"success": True, "error": None}


def test_retry_that_fails_again_keeps_todays_create_outcome(monkeypatch):
    first, second = FakeClient(tea("SignatureDoesNotMatch")), FakeClient(tea("SignatureDoesNotMatch"))
    provider, _ = _provider(monkeypatch, first, second)
    assert _create(provider) == {"status": "pending", "success": False, "error": None}
    assert (first.writes, second.writes) == (1, 1)


def test_a_failed_ssm_re_read_keeps_the_original_provider_error(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    provider = AlicloudProvider()
    first = FakeClient(tea("Forbidden.AccessKeyDisabled"))
    gets = []

    def get_client():
        gets.append(1)
        if len(gets) == 1:
            return first
        raise RuntimeError("throttled")

    monkeypatch.setattr(provider, "_get_client", get_client)
    monkeypatch.setattr(provider, "_get_directory_id", lambda: "d1")
    result = _create(provider)
    assert result == {"status": "failure", "success": False, "error": "Provider rejected the access assignment."}
    assert first.writes == 1
    assert "credential_refresh source=alicloud outcome=read_failed exception_class=RuntimeError" in caplog.text


def test_a_rotated_key_logs_changed_and_retries(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    first, second = FakeClient(tea("InvalidAccessKeyId.NotFound")), FakeClient()
    provider, _ = _provider(monkeypatch, first, second)
    _delete(provider)
    assert (first.writes, second.writes) == (1, 1)
    assert "credential_refresh source=alicloud outcome=changed" in caplog.text
    assert "outcome=unchanged" not in caplog.text
    assert "old-id" not in caplog.text and "new-id" not in caplog.text


def test_an_unrotated_key_logs_unchanged_and_does_not_retry(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    first = FakeClient(tea("InvalidAccessKeyId.NotFound"))
    provider, built = _provider(monkeypatch, first, FakeClient(), rotated=False)
    _delete(provider)
    assert first.writes == 1
    assert "credential_refresh source=alicloud outcome=unchanged" in caplog.text
    assert "outcome=changed" not in caplog.text
    assert "old-id" not in caplog.text and "old-secret" not in caplog.text


def test_an_unrotated_key_re_raises_the_original_error(monkeypatch):
    provider, _ = _provider(monkeypatch, rotated=False)
    error = tea("SignatureDoesNotMatch")

    def operation(_client):
        raise error

    with pytest.raises(TeaException) as raised:
        provider._call(FakeClient(), operation)
    assert raised.value is error
