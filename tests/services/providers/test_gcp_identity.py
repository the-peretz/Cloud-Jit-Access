from unittest.mock import patch

import pytest

from src.services.providers import gcp_identity

RID = "0a1b2c3d-0000-4000-8000-000000000001"
CONFIG = {"gcp_role_ids": {"Writer": "roles/writer", "Owner": "roles/owner"}, "gcp_excluded_folder_ids": ["123"]}


@pytest.fixture
def config():
    values = dict(CONFIG)
    with patch.object(gcp_identity, "get_config_value", side_effect=lambda k, **_: values.get(k)):
        yield values


def test_resolve_snapshot_derives_member_and_role(config):
    assert gcp_identity.resolve_snapshot(" A@Acme.Example ", "proj-a", "Writer") == {
        "status": "success",
        "success": True,
        "error": None,
        "provider_principal_id": "user:a@acme.example",
        "provider_permission_id": "roles/writer",
    }


@pytest.mark.parametrize("role", ["Owner", "Nope"])
def test_snapshot_refuses_a_legacy_or_unmapped_role(config, role):
    out = gcp_identity.resolve_snapshot("a@acme.example", "proj-a", role)
    assert out["success"] is False and out["status"] == "failure"


def test_snapshot_with_no_config_fails(config):
    config.clear()
    assert gcp_identity.resolve_snapshot("a@acme.example", "proj-a", "Writer")["success"] is False


def test_verify_user_is_always_true():
    assert gcp_identity.verify_user("anyone@example.com") is True


def test_payloads():
    assert gcp_identity.add_payload(
        account_id="p",
        principal_id="user:a@acme.example",
        permission_id="roles/writer",
        request_id=RID,
        expires_epoch=5,
    ) == {
        "project_id": "p",
        "role": "roles/writer",
        "member": "user:a@acme.example",
        "request_id": RID,
        "expires_epoch": 5,
    }
    assert gcp_identity.remove_payload(
        account_id="p", principal_id="user:a@acme.example", permission_id="roles/writer", request_id=RID
    ) == {"project_id": "p", "request_id": RID}
    assert gcp_identity.members_payload("p") == {"project_id": "p"}
    assert gcp_identity.REPORTS_REMOVAL_OUTCOME is True


def test_accounts_payload_carries_the_excluded_folders(config):
    assert gcp_identity.accounts_payload() == {"excluded_folder_ids": ["123"]}


@pytest.mark.parametrize("bad", ["absent", None, "123", {"a": 1}, [1], [""]])
def test_a_missing_or_malformed_excluded_folder_list_fails_the_sync(config, bad):
    # The host folder is always excluded, so a missing key would list every project, host included.
    if bad == "absent":
        config.pop("gcp_excluded_folder_ids")
    else:
        config["gcp_excluded_folder_ids"] = bad
    with pytest.raises(ValueError, match="gcp_excluded_folder_ids"):
        gcp_identity.accounts_payload()


@pytest.mark.parametrize(
    "limits,permission,expected",
    [
        ({"Writer": {"max_hours": 4, "elevated": False}}, "Writer", False),
        ({"Writer": {"max_hours": 4, "elevated": True}}, "Writer", True),
        ({"Writer": {"max_hours": 4}}, "Writer", True),
        ({}, "Writer", True),
    ],
)
def test_needs_baseline_follows_the_role_limits(limits, permission, expected):
    from types import SimpleNamespace

    request = SimpleNamespace(permission=permission)
    with patch("src.services.providers.gcp_identity.gcp_role_config", return_value=({}, limits)):
        assert gcp_identity.needs_baseline(request) is expected


def test_needs_baseline_raises_on_an_unreadable_config():
    from types import SimpleNamespace

    with patch("src.services.providers.gcp_identity.gcp_role_config", side_effect=RuntimeError("down")):
        with pytest.raises(RuntimeError):
            gcp_identity.needs_baseline(SimpleNamespace(permission="Writer"))
