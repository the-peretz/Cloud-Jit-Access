"""grants.refuse_permanent_roles refuses the permanent ROLE, not the whole account catalog."""

from unittest.mock import patch

import pytest

from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog, validate_role_policy

FLAG_ENV = "FLAG_GRANTS_REFUSE_PERMANENT_ROLES"
TEMPORARY = {"name": "TemporaryAccess", "time_limited": True, "duration_hours": 8}
PERMANENT = {"name": "PermanentAccess", "time_limited": False}


def _account(*roles, provider="aws"):
    return {"cloud_provider": provider, "account_id": "123456789012", "available_roles": list(roles)}


@pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws", "aws-gov"])
def test_flag_on_mixed_catalog_keeps_the_time_limited_role(monkeypatch, provider):
    monkeypatch.setenv(FLAG_ENV, "true")
    account = _account(TEMPORARY, PERMANENT, provider=provider)

    assert validate_account_role_catalog(account, provider) == [TEMPORARY]


def test_flag_on_permanent_role_listed_first_is_still_skipped(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")

    assert validate_account_role_catalog(_account(PERMANENT, TEMPORARY), "aws") == [TEMPORARY]


def test_flag_off_mixed_catalog_is_unchanged(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "false")
    account = _account(TEMPORARY, PERMANENT)

    assert validate_account_role_catalog(account, "aws") == [TEMPORARY, PERMANENT]


def test_flag_on_request_for_the_permanent_role_is_refused_with_the_existing_code(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")
    account = _account(TEMPORARY, PERMANENT)

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_role_policy(account, "aws", "PermanentAccess")
    assert raised.value.code == "permanent_role_forbidden"
    assert validate_role_policy(account, "aws", "TemporaryAccess") == TEMPORARY


def test_flag_off_request_for_the_permanent_role_is_unchanged(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "false")

    assert validate_role_policy(_account(TEMPORARY, PERMANENT), "aws", "PermanentAccess") == PERMANENT


def test_flag_on_unknown_role_stays_the_plain_no_match_error(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")

    with pytest.raises(ValueError, match="exactly one matching role policy") as raised:
        validate_role_policy(_account(TEMPORARY, PERMANENT), "aws", "Nope")
    assert not isinstance(raised.value, RoleCatalogValidationError)


def test_flag_on_all_permanent_catalog_is_missing_roles(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(_account(PERMANENT), "aws")
    assert raised.value.code == "missing_roles"


def test_flag_on_request_for_the_role_of_an_all_permanent_catalog_is_permanent_role_forbidden(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_role_policy(_account(PERMANENT), "aws", "PermanentAccess")
    assert raised.value.code == "permanent_role_forbidden"


def test_flag_off_all_permanent_catalog_is_unchanged(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "false")

    assert validate_account_role_catalog(_account(PERMANENT), "aws") == [PERMANENT]


@pytest.mark.parametrize("flag_value", ["true", "false"])
@pytest.mark.parametrize("bad", [None, "false", 0])
def test_non_bool_time_limited_is_rejected_regardless_of_the_flag(monkeypatch, flag_value, bad):
    monkeypatch.setenv(FLAG_ENV, flag_value)
    role = {"name": "Odd", "duration_hours": 4}
    if bad is not None:
        role["time_limited"] = bad

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(_account(TEMPORARY, role), "aws")
    assert raised.value.code == "invalid_time_limited"


@pytest.mark.parametrize("flag_value", ["true", "false"])
@pytest.mark.parametrize("provider", ["oci", "gcp"])
def test_oci_and_gcp_refuse_permanent_roles_regardless_of_the_flag(monkeypatch, flag_value, provider):
    monkeypatch.setenv(FLAG_ENV, flag_value)
    account = _account(PERMANENT, provider=provider)

    with patch("src.core.gcp_config.get_config_value", return_value=None):
        with pytest.raises(RoleCatalogValidationError) as raised:
            validate_account_role_catalog(account, provider)
    # Never skipped: flag ON keeps today's whole-catalog refusal, OFF hits the lane's own check.
    assert raised.value.code == ("permanent_role_forbidden" if flag_value == "true" else "invalid_time_limited")
