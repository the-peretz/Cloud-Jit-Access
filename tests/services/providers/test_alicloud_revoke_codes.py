import logging

import pytest

from src.services.providers.alicloud import AlicloudProvider


@pytest.fixture(autouse=True)
def _info_level(caplog):
    """These tests read INFO records. They used to get the root INFO level as a side effect of importing
    ``app_grant_worker`` (through ``grant_execution``); nothing here should depend on that."""
    caplog.set_level(logging.INFO)


ABSENT_CODES = [
    ("EntityNotExists.AccessAssignment", "assignment_gone"),
    ("EntityNotExists.User", "principal_gone"),
]


NEVER_ABSENT = [
    "EntityNotExists.AccessConfiguration",
    "EntityNotExists.Directory",
    "EntityNotExists.Account",
    "EntityNotExists.Group",
    "EntityNotExists.Task",
    "EntityNotExists.PermissionPolicy",
    "EntityNotExists.AccessAssignmentX",
    "Other.EntityNotExists.AccessAssignment",
    "OperationConflict.Task",
    "NoPermission",
    "InvalidParameter.TargetId",
    "Throttling.User",
    "ServiceUnavailable",
]


class ProviderError(Exception):
    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def _provider(monkeypatch, error):
    provider = AlicloudProvider()
    client = type("Client", (), {})()

    def delete(_request):
        raise error

    client.delete_access_assignment = delete
    monkeypatch.setattr(provider, "_get_client", lambda: client)
    monkeypatch.setattr(provider, "_get_directory_id", lambda: "directory-1")
    return provider


@pytest.mark.parametrize("code,reason", ABSENT_CODES, ids=["assignment", "principal"])
@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_exact_absent_codes_flag_states(monkeypatch, caplog, code, reason, flag):
    if flag is not None:
        monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", flag)
    result = _provider(monkeypatch, ProviderError(code)).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is True
    if flag:
        records = [r.getMessage() for r in caplog.records if "Alicloud revoke treated as absent" in r.getMessage()]
        assert records == [f"Alicloud revoke treated as absent (reason={reason}, account_id=123, error_code={code})"]
        assert "person@example.com" not in records[0]


@pytest.mark.parametrize("code", NEVER_ABSENT, ids=lambda code: code.rsplit(".", 1)[-1])
@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_near_miss_codes_keep_their_flag_state_behavior(monkeypatch, code, flag):
    if flag is not None:
        monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", flag)
    result = _provider(monkeypatch, ProviderError(code)).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    if flag:
        assert result["success"] is False
        assert result["error_code"] == code
    else:
        assert result["success"] is ("EntityNotExists" in code)
        if not result["success"]:
            assert result["error_code"] == code


def test_killed_flag_behaves_as_off(monkeypatch, caplog):
    from src.core import flags, kill_switches

    flag_name = "revoke.alicloud_exact_absent_codes"
    monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == flag_name)
    kill_switches.reset_cache()
    try:
        result = _provider(monkeypatch, ProviderError("EntityNotExists.Directory")).revoke_role(
            "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
        )
    finally:
        kill_switches.reset_cache()
    assert result == {"success": True, "error": None}
    records = [r.getMessage() for r in caplog.records if "Access assignment not found" in r.getMessage()]
    assert records == ["Access assignment not found for person@example.com on 123 — idempotent success"]


def test_flag_on_matches_the_code_never_the_message(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES", "true")
    result = _provider(monkeypatch, ProviderError("NoPermission", "EntityNotExists.AccessAssignment")).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is False
    assert result["error_code"] == "NoPermission"


def test_flag_off_keeps_legacy_access_assignment_not_exists_rule_and_log(monkeypatch, caplog):
    result = _provider(monkeypatch, ProviderError("OtherCode", "prefix AccessAssignmentNotExists suffix")).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result == {"success": True, "error": None}
    records = [r.getMessage() for r in caplog.records if "idempotent success" in r.getMessage()]
    assert records == ["Access assignment not found for person@example.com on 123 — idempotent success"]
