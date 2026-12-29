import pytest


@pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws", "aws-gov"])
def test_flag_on_refuses_a_permanent_role(monkeypatch, provider):
    from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

    monkeypatch.setenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", "true")
    account = {
        "cloud_provider": provider,
        "available_roles": [{"name": "PermanentAccess", "time_limited": False}],
    }

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, provider)

    # Only role refused, nothing left: the catalog is empty (role-level refusal, see test_revocation_role_level_refusal).
    assert raised.value.code == "missing_roles"


def test_flag_off_accepts_a_permanent_role_as_today(monkeypatch):
    from src.services.revocation import validate_account_role_catalog

    monkeypatch.delenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", raising=False)
    account = {
        "cloud_provider": "tencent",
        "available_roles": [{"name": "PermanentAccess", "time_limited": False}],
    }

    assert validate_account_role_catalog(account, "tencent") == account["available_roles"]


def test_killed_flag_accepts_a_permanent_role_as_today(monkeypatch):
    from src.core import flags, kill_switches
    from src.services.revocation import validate_account_role_catalog

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "grants.refuse_permanent_roles")
    account = {
        "cloud_provider": "tencent",
        "available_roles": [{"name": "PermanentAccess", "time_limited": False}],
    }

    try:
        assert validate_account_role_catalog(account, "tencent") == account["available_roles"]
    finally:
        kill_switches.reset_cache()


def test_github_is_still_unsupported_provider_not_permanent_role(monkeypatch):
    from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

    monkeypatch.setenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", "true")
    account = {
        "cloud_provider": "github",
        "available_roles": [{"name": "PermanentAccess", "time_limited": False}],
    }

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, "github")

    assert raised.value.code == "unsupported_provider"
