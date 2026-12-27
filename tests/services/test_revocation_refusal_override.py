import pytest

from src.core.flags import UnknownFlag
from src.services import revocation
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

FLAG_ENV = "FLAG_GRANTS_REFUSE_PERMANENT_ROLES"
UNREGISTERED_FLAG = "not.a.registered.flag"

PERMANENT = [{"name": "PermanentAccess", "time_limited": False}]
TEMPORARY = [{"name": "TemporaryAccess", "time_limited": True, "duration_hours": 8}]


def _account(roles, provider="tencent"):
    return {"cloud_provider": provider, "available_roles": roles}


@pytest.fixture
def flag_read_raises(monkeypatch):
    # Any read of the permanent-role flag now raises UnknownFlag, so a test
    # fails loudly if the validator touches the flag when it must not.
    monkeypatch.setattr(revocation, "REFUSE_PERMANENT_ROLES_FLAG", UNREGISTERED_FLAG)


def test_default_follows_the_flag(monkeypatch):
    account = _account(PERMANENT)

    monkeypatch.setenv(FLAG_ENV, "true")
    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, "tencent")
    assert raised.value.code == "permanent_role_forbidden"

    monkeypatch.setenv(FLAG_ENV, "false")
    assert validate_account_role_catalog(account, "tencent") == PERMANENT


def test_false_ignores_the_flag_when_on(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")
    account = _account(PERMANENT)

    assert validate_account_role_catalog(account, "tencent", refuse_permanent_roles=False) == PERMANENT


def test_true_refuses_when_the_flag_is_off(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "false")
    account = _account(PERMANENT)

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, "tencent", refuse_permanent_roles=True)
    assert raised.value.code == "permanent_role_forbidden"


@pytest.mark.parametrize("override", [False, True])
def test_explicit_override_never_reads_the_flag(monkeypatch, flag_read_raises, override):
    # A permanent role is present, so the only way to avoid UnknownFlag is
    # for the validator to skip the flag read entirely when an override is given.
    account = _account(PERMANENT)

    if override:
        with pytest.raises(RoleCatalogValidationError) as raised:
            validate_account_role_catalog(account, "tencent", refuse_permanent_roles=True)
        assert raised.value.code == "permanent_role_forbidden"
    else:
        assert validate_account_role_catalog(account, "tencent", refuse_permanent_roles=False) == PERMANENT


def test_default_does_not_read_the_flag_without_a_permanent_role(monkeypatch, flag_read_raises):
    # The flag is read only in the time_limited: False branch, not eagerly per call.
    account = _account(TEMPORARY)

    assert validate_account_role_catalog(account, "tencent") == TEMPORARY


def test_default_reads_the_flag_for_a_permanent_role(flag_read_raises):
    # Sentinel check: proves the flag-read path is reached, so the tests above are not vacuous.
    account = _account(PERMANENT)

    with pytest.raises(UnknownFlag):
        validate_account_role_catalog(account, "tencent")


@pytest.mark.parametrize(
    "account, code",
    [
        (_account([]), "missing_roles"),
        (
            _account(
                [
                    {"name": "A", "time_limited": True, "duration_hours": 1},
                    {"name": "A", "time_limited": True, "duration_hours": 1},
                ]
            ),
            "duplicate_role_name",
        ),
        (_account([{"name": "A", "time_limited": True, "duration_hours": 0}]), "invalid_duration"),
    ],
    ids=["missing_roles", "duplicate_role_name", "invalid_duration"],
)
@pytest.mark.parametrize("override", [None, False, True])
@pytest.mark.parametrize("flag_value", ["true", "false"])
def test_other_validation_errors_are_unaffected_by_the_override(monkeypatch, account, code, override, flag_value):
    monkeypatch.setenv(FLAG_ENV, flag_value)

    with pytest.raises(RoleCatalogValidationError) as raised:
        validate_account_role_catalog(account, "tencent", refuse_permanent_roles=override)
    assert raised.value.code == code
