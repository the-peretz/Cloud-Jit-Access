from unittest.mock import patch

from src.core import policies

ACCOUNT_ID = "900000001004"
GROUP_IT_SECURITY = "11111111-1111-1111-1111-111111111111"
GROUP_FINOPS = "22222222-2222-2222-2222-222222222222"


def _account(roles=None, provider="tencent"):
    return {
        "account_id": ACCOUNT_ID,
        "cloud_provider": provider,
        "available_roles": roles if roles is not None else [{"name": "AdminPermissions", "time_limited": False}],
    }


def _rule(*, permission="AdminPermissions", account="*", action="allow", group=GROUP_IT_SECURITY, provider="tencent"):
    principal = {"groups": [group], "users": []} if group else {"everyone": True}
    return {
        "rule_id": f"r_{action}_{permission}",
        "providers": [provider],
        "accounts": [account],
        "permissions": [permission],
        "principal": principal,
        "action": action,
        "enabled": True,
    }


def _install_policy(monkeypatch, rules, group_ids):
    monkeypatch.setattr(
        policies,
        "get_ruleset",
        lambda: {"policy_id": "ruleset", "version": 1, "default_action": "deny", "rules": rules},
    )
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda _email: {"email": "user@example.com", "active": True, "group_ids": group_ids},
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_IT_SECURITY, GROUP_FINOPS})


def _patch_account(monkeypatch, account):
    from src.core import requestable

    monkeypatch.setattr(requestable, "get_account", lambda _account_id: account)
    return requestable


def test_finops_member_gets_nothing_on_dev2(monkeypatch):
    _install_policy(monkeypatch, [_rule()], [GROUP_FINOPS])
    requestable = _patch_account(monkeypatch, _account())
    assert requestable.requestable_permissions("user@example.com", "tencent", ACCOUNT_ID) == []


def test_it_security_member_gets_admin_on_dev2(monkeypatch):
    _install_policy(monkeypatch, [_rule()], [GROUP_IT_SECURITY])
    requestable = _patch_account(monkeypatch, _account())
    assert requestable.requestable_permissions("user@example.com", "tencent", ACCOUNT_ID) == ["AdminPermissions"]


def test_role_the_account_lacks_is_never_offered_even_under_a_wildcard_rule(monkeypatch):
    _install_policy(
        monkeypatch,
        [
            _rule(permission="DevAdministratorAccess", group=None, provider="aws"),
            _rule(permission="AWSReadOnlyAccess", group=None, provider="aws"),
        ],
        [GROUP_FINOPS],
    )
    requestable = _patch_account(monkeypatch, _account([{"name": "AWSReadOnlyAccess", "time_limited": False}], "aws"))
    assert requestable.requestable_permissions("user@example.com", "aws", ACCOUNT_ID) == ["AWSReadOnlyAccess"]


def test_account_scoped_deny_is_respected(monkeypatch):
    _install_policy(
        monkeypatch,
        [_rule(account=ACCOUNT_ID, action="deny", group=None), _rule(account="*", group=GROUP_IT_SECURITY)],
        [GROUP_IT_SECURITY],
    )
    requestable = _patch_account(monkeypatch, _account())
    assert requestable.requestable_permissions("user@example.com", "tencent", ACCOUNT_ID) == []


def test_account_scoped_deny_does_not_apply_to_another_account(monkeypatch):
    other_account_id = "999999999999"
    _install_policy(
        monkeypatch,
        [_rule(account=ACCOUNT_ID, action="deny", group=None), _rule(account="*", group=GROUP_IT_SECURITY)],
        [GROUP_IT_SECURITY],
    )
    requestable = _patch_account(monkeypatch, _account())
    assert requestable.requestable_permissions("user@example.com", "tencent", other_account_id) == ["AdminPermissions"]


def test_missing_account_row_gives_empty(monkeypatch):
    requestable = _patch_account(monkeypatch, None)
    assert requestable.account_role_names("tencent", ACCOUNT_ID) == []


def test_provider_mismatch_gives_empty(monkeypatch):
    requestable = _patch_account(monkeypatch, _account(provider="aws"))
    assert requestable.account_role_names("tencent", ACCOUNT_ID) == []


def test_account_without_available_roles_gives_empty(monkeypatch):
    requestable = _patch_account(monkeypatch, {"account_id": ACCOUNT_ID, "cloud_provider": "tencent"})
    assert requestable.account_role_names("tencent", ACCOUNT_ID) == []


def test_empty_catalog_skips_eligibility_read(monkeypatch):
    requestable = _patch_account(
        monkeypatch, {"account_id": ACCOUNT_ID, "cloud_provider": "tencent", "available_roles": []}
    )
    with patch("src.core.requestable.eligible_permissions") as eligible:
        assert requestable.requestable_permissions("user@example.com", "tencent", ACCOUNT_ID) == []
    eligible.assert_not_called()


def test_missing_account_row_logs_warning_with_account_id_only(monkeypatch, caplog):
    requestable = _patch_account(monkeypatch, None)
    with caplog.at_level("WARNING"):
        assert requestable.account_role_names("tencent", ACCOUNT_ID) == []
    assert ACCOUNT_ID in caplog.text
    assert "user@example.com" not in caplog.text


def test_catalog_validation_warning_includes_error_code(monkeypatch, caplog):
    from src.core import requestable
    from src.services.revocation import RoleCatalogValidationError

    monkeypatch.setattr(requestable, "get_account", lambda _account_id: _account())
    monkeypatch.setattr(
        requestable,
        "validate_account_role_catalog",
        lambda _account, _provider: (_ for _ in ()).throw(
            RoleCatalogValidationError("provider_mismatch", "bad catalog")
        ),
    )
    with caplog.at_level("WARNING"):
        assert requestable.account_role_names("tencent", ACCOUNT_ID) == []
    assert "provider_mismatch" in caplog.text


def test_account_read_exception_gives_empty_and_logs_warning(monkeypatch, caplog):
    from src.core import requestable

    def fail(_account_id):
        raise RuntimeError("read failed")

    monkeypatch.setattr(requestable, "get_account", fail)
    with caplog.at_level("WARNING"):
        assert requestable.account_role_names("tencent", ACCOUNT_ID) == []
    assert "RuntimeError" in caplog.text
    assert ACCOUNT_ID in caplog.text


def test_rule_read_failure_gives_empty(monkeypatch):
    requestable = _patch_account(monkeypatch, _account())
    monkeypatch.setattr(policies, "get_ruleset", lambda: (_ for _ in ()).throw(RuntimeError("rules unavailable")))
    assert requestable.requestable_permissions("user@example.com", "tencent", ACCOUNT_ID) == []


def test_account_role_names_is_sorted_and_unfiltered(monkeypatch):
    requestable = _patch_account(
        monkeypatch,
        _account(
            [{"name": "ZRole", "time_limited": False}, {"name": "ARole", "time_limited": True, "duration_hours": 8}]
        ),
    )
    with patch("src.core.requestable.eligible_permissions", side_effect=AssertionError("must not filter catalog")):
        assert requestable.account_role_names("tencent", ACCOUNT_ID) == ["ARole", "ZRole"]
