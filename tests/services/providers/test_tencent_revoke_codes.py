from types import SimpleNamespace

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.services.providers.tencent import TencentProvider


AUTHORIZATION_NOT_FOUND = "ResourceNotFound.RoleConfigurationAuthorizationNotFound"
ABSENT = [
    ("ResourceNotFound.UserNotExist", "principal_gone"),
]
NEVER_ABSENT = [
    "ResourceNotFound.MemberNotExist",
    "ResourceNotFound.UserNotExists",
    "ResourceNotFound.OrganizationMemberNotExist",
    "FailedOperation.OrganizationMemberNotExist",
    "InvalidParameter.RoleConfigurationNotExist",
    "FailedOperation.ZoneIdNotExist",
    "FailedOperation.IdentityCenterNotOpen",
    "InternalError",
    "RequestLimitExceeded",
    "AuthFailure.SignatureFailure",
]


def _provider(monkeypatch, code=None):
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    client = type("Client", (), {})()

    def delete(_request):
        if code:
            raise TencentCloudSDKException(code, "fake failure")

    client.DeleteRoleAssignment = delete
    monkeypatch.setattr(provider, "_get_org_client", lambda: client)
    return provider


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_failure_carries_the_exact_sdk_code(monkeypatch, flag):
    if flag is not None:
        monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", flag)
    result = _provider(monkeypatch, "FailedOperation.ZoneIdNotExist").revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is False
    assert result["error_code"] == "FailedOperation.ZoneIdNotExist"


def _listing(provider, *, rows=(), error=None):
    def list_assignments(_request):
        if error:
            raise error
        return SimpleNamespace(RoleAssignments=list(rows), IsTruncated=False, NextToken=None)

    provider._get_org_client().ListRoleAssignments = list_assignments


PRESENT = SimpleNamespace(PrincipalId="u", PrincipalType="User", TargetUin=123, RoleConfigurationId="p")


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
@pytest.mark.parametrize(
    "listing, closed",
    [({}, True), ({"rows": [PRESENT]}, False), ({"error": RuntimeError("throttled")}, False)],
    ids=["absent", "present", "unreadable"],
)
def test_authorization_not_found_closes_only_when_the_listing_shows_it_gone(monkeypatch, flag, listing, closed):
    if flag:
        monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", flag)
    provider = _provider(monkeypatch, AUTHORIZATION_NOT_FOUND)
    _listing(provider, **listing)
    result = provider.revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    if closed:
        assert result == {"success": True, "error": None}
    else:
        assert result["success"] is False
        assert result["error_code"] == AUTHORIZATION_NOT_FOUND


def test_role_assignment_not_exists_is_success_when_flag_is_on(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    result = _provider(monkeypatch, "FailedOperation.RoleAssignmentNotExists").revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result == {"success": True, "error": None}


@pytest.mark.parametrize("code,reason", ABSENT)
@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_documented_absent_codes_flag_states(monkeypatch, caplog, code, reason, flag):
    if flag:
        monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", flag)
    result = _provider(monkeypatch, code).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    if flag:
        assert result["success"] is True
        records = [r.message for r in caplog.records if "Tencent revoke treated as absent" in r.message]
        assert records == [f"Tencent revoke treated as absent (reason={reason}, account_id=123, error_code={code})"]
        assert "person@example.com" not in records[0]
    else:
        assert result["success"] is False
        assert result["error_code"] == code


@pytest.mark.parametrize("code", NEVER_ABSENT, ids=lambda code: code.rsplit(".", 1)[-1])
def test_a_near_miss_tencent_code_is_never_absent(monkeypatch, code):
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    result = _provider(monkeypatch, code).revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is False
    assert result["error_code"] == code


def test_flag_on_does_not_match_absent_code_in_message(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    provider = _provider(monkeypatch)
    client = provider._get_org_client()
    client.DeleteRoleAssignment = lambda _request: (_ for _ in ()).throw(
        TencentCloudSDKException(
            "FailedOperation.ZoneIdNotExist",
            "ResourceNotFound.RoleConfigurationAuthorizationNotFound",
        )
    )
    result = provider.revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is False
    assert result["error_code"] == "FailedOperation.ZoneIdNotExist"


def test_killed_flag_behaves_as_off(monkeypatch):
    from src.core import flags, kill_switches

    flag_name = "revoke.tencent_absent_codes"
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == flag_name)
    kill_switches.reset_cache()
    try:
        result = _provider(monkeypatch, "ResourceNotFound.UserNotExist").revoke_role(
            "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
        )
    finally:
        kill_switches.reset_cache()
    assert result["success"] is False
    assert result["error_code"] == "ResourceNotFound.UserNotExist"


def test_flag_on_does_not_touch_the_user_lookup_failure(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    monkeypatch.setattr(provider, "_get_user_id", lambda _email: None)
    monkeypatch.setattr(provider, "_get_role_config_id", lambda _role: "permission")
    monkeypatch.setattr("src.services.providers.tencent._notify_user_not_found", lambda *_: None)
    result = provider.revoke_role("person@example.com", "123", "ReadOnly")
    assert result["success"] is False
    assert "not found" in result["error"]


def test_flag_on_does_not_treat_a_lookup_sdk_error_as_delete_absence(monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_TENCENT_ABSENT_CODES", "true")
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    monkeypatch.setattr(
        provider,
        "_get_user_id",
        lambda _email: (_ for _ in ()).throw(
            TencentCloudSDKException("ResourceNotFound.UserNotExist", "lookup failure")
        ),
    )
    monkeypatch.setattr(provider, "_get_role_config_id", lambda _role: "permission")
    result = provider.revoke_role("person@example.com", "123", "ReadOnly")
    assert result["success"] is False
    assert result["error_code"] == "ResourceNotFound.UserNotExist"
