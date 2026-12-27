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

    assert raised.value.code == "permanent_role_forbidden"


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


def test_one_permanent_role_fails_the_whole_account_closed_when_on(monkeypatch):
    from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

    monkeypatch.setenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", "true")
    account = {
        "cloud_provider": "aws",
        "available_roles": [
            {"name": "TemporaryAccess", "time_limited": True, "duration_hours": 8},
            {"name": "PermanentAccess", "time_limited": False},
        ],
    }

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, "aws")

    assert raised.value.code == "permanent_role_forbidden"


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
