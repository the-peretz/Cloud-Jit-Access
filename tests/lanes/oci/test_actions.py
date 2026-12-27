import json
import time
from unittest.mock import MagicMock

import pytest

from src.core.lane_contract import ERR_CREDENTIALS_MISSING
from src.lanes.oci import actions
from src.lanes.oci.client import DeadlinePassed, OciApiError

PLACEHOLDER = json.dumps(
    {
        "tenancy_ocid": "t",
        "user_ocid": "u",
        "fingerprint": "f",
        "private_key": "test-placeholder",
        "domain_url": "https://identity.example.invalid",
    }
)


@pytest.fixture
def fake_client(monkeypatch):
    client = MagicMock()
    seen = MagicMock(side_effect=lambda tenancy, deadline: client)
    monkeypatch.setattr(actions, "_client_for", seen)
    client.seen = seen
    return client


def test_list_accounts_missing_expected_tenancy_is_typed_failure(monkeypatch):
    monkeypatch.delenv("OCI_TENANCY_DEFAULT", raising=False)
    monkeypatch.setenv("OCI_TENANCY_TEST", PLACEHOLDER)
    with pytest.raises(actions.LaneRefusal) as info:
        actions.list_accounts({"expected_tenancies": ["DEFAULT", "TEST"]}, deadline=time.monotonic() + 5)
    assert info.value.error_code == ERR_CREDENTIALS_MISSING


@pytest.mark.parametrize("missing", ["tenancy_ocid", "user_ocid", "fingerprint", "private_key", "domain_url"])
def test_list_accounts_incomplete_json_is_typed_failure(monkeypatch, missing):
    data = json.loads(PLACEHOLDER)
    del data[missing]
    monkeypatch.setenv("OCI_TENANCY_DEFAULT", json.dumps(data))
    with pytest.raises(actions.LaneRefusal) as info:
        actions.list_accounts({"expected_tenancies": ["DEFAULT"]}, deadline=time.monotonic() + 5)
    assert info.value.error_code == ERR_CREDENTIALS_MISSING


def test_load_credentials_unparseable_json_is_missing(monkeypatch):
    monkeypatch.setenv("OCI_TENANCY_DEFAULT", "not json")
    with pytest.raises(actions.LaneRefusal):
        actions.load_credentials("DEFAULT")


def test_load_credentials_other_ssm_error_propagates(monkeypatch):
    monkeypatch.setattr(actions, "_get_ssm_secret", MagicMock(side_effect=RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        actions.load_credentials("DEFAULT")


def test_load_credentials_parameter_not_found_is_missing(monkeypatch):
    err = Exception("nf")
    err.response = {"Error": {"Code": "ParameterNotFound"}}
    monkeypatch.setattr(actions, "_get_ssm_secret", MagicMock(side_effect=err))
    with pytest.raises(actions.LaneRefusal) as info:
        actions.load_credentials("DEFAULT")
    assert info.value.error_code == ERR_CREDENTIALS_MISSING


def test_list_accounts_returns_only_expected(monkeypatch):
    out = actions.list_accounts({"expected_tenancies": ["TEST"]}, deadline=time.monotonic() + 5)
    assert out == {"accounts": [{"account_id": "TEST", "account_name": "TEST"}]}


def test_list_users_keys_are_lowercased_and_tenancy_prefixed(fake_client):
    fake_client.iter_users.return_value = iter([{"id": "u1", "userName": "Jane.Doe@Example.com"}])
    out = actions.list_users({"tenancy": "DEFAULT"}, deadline=1.0)
    assert out == {"users": [{"email": "DEFAULT#jane.doe@example.com", "user_id": "u1"}]}


def test_list_users_falls_back_to_work_email(fake_client):
    fake_client.iter_users.return_value = iter(
        [
            {"id": "u1", "userName": "jdoe", "emails": [{"type": "work", "primary": True, "value": "J@x.com"}]},
            {"id": "u2", "userName": "nobody", "emails": [{"type": "home", "value": "h@x.com"}]},
        ]
    )
    out = actions.list_users({"tenancy": "TEST"}, deadline=1.0)
    assert out["users"] == [{"email": "TEST#j@x.com", "user_id": "u1"}]


def test_list_members(fake_client):
    fake_client.list_members.return_value = ["a", "b"]
    assert actions.list_members({"tenancy": "TEST", "group_id": "g"}, deadline=1.0) == {"user_ids": ["a", "b"]}


def test_list_members_errors_are_refusals_never_a_list(fake_client):
    payload = {"tenancy": "TEST", "group_id": "g"}
    for exc, expected in (
        (OciApiError("x", retryable=True), "oracle_unavailable"),
        (DeadlinePassed(), "deadline_passed"),
    ):
        fake_client.list_members.side_effect = exc
        with pytest.raises(actions.LaneRefusal) as info:
            actions.list_members(payload, deadline=1.0)
        assert info.value.error_code == expected


ADD = {"tenancy": "TEST", "group_id": "g1", "user_id": "u1"}


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_add_member_reports_verified_flag(oci_flag_state, fake_client):
    fake_client.get_user.return_value = {"emails": [{"type": "work", "primary": True, "verified": True}]}
    out = actions.add_member({**ADD, "expires_epoch": int(time.time()) + 600}, deadline=1.0)
    assert out == {"added": True, "work_email_verified": True}
    fake_client.add_member.assert_called_once_with("g1", "u1")


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_add_member_verified_none_when_read_fails(oci_flag_state, fake_client):
    fake_client.get_user.side_effect = OciApiError("x", retryable=True)
    out = actions.add_member({**ADD, "expires_epoch": int(time.time()) + 600}, deadline=1.0)
    assert out == {"added": True, "work_email_verified": None}
    fake_client.get_user.side_effect = DeadlinePassed()
    assert (
        actions.add_member({**ADD, "expires_epoch": int(time.time()) + 600}, deadline=1.0)["work_email_verified"]
        is None
    )


@pytest.mark.parametrize("oci_flag_state", ["never_enabled", "killed"], indirect=True)
def test_add_member_refused_when_flag_off_or_killed(oci_flag_state, fake_client):
    with pytest.raises(actions.LaneRefusal) as info:
        actions.add_member({**ADD, "expires_epoch": int(time.time()) + 600}, deadline=1.0)
    assert info.value.error_code == "provider_disabled"
    fake_client.seen.assert_not_called()


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_add_member_refused_after_expires_epoch(oci_flag_state, fake_client):
    with pytest.raises(actions.LaneRefusal) as info:
        actions.add_member({**ADD, "expires_epoch": int(time.time()) - 1}, deadline=1.0)
    assert info.value.error_code == "grant_expired"
    fake_client.seen.assert_not_called()


@pytest.mark.parametrize("oci_flag_state", ["never_enabled", "killed"], indirect=True)
def test_remove_and_list_run_when_flag_off_or_killed(oci_flag_state, fake_client):
    fake_client.remove_member.return_value = True
    fake_client.list_members.return_value = ["u"]
    fake_client.iter_users.return_value = iter([])
    assert actions.remove_member(ADD, deadline=1.0) == {"removed": True}
    fake_client.remove_member.return_value = False
    assert actions.remove_member(ADD, deadline=1.0) == {"absent": True}
    assert actions.list_members(ADD, deadline=1.0) == {"user_ids": ["u"]}
    assert actions.list_users({"tenancy": "TEST"}, deadline=1.0) == {"users": []}
    assert actions.list_accounts({"expected_tenancies": ["TEST"]}, deadline=1.0)


def test_retryable_vs_definitive_error_codes(fake_client):
    def code(exc):
        fake_client.remove_member.side_effect = exc
        with pytest.raises(actions.LaneRefusal) as info:
            actions.remove_member(ADD, deadline=1.0)
        return info.value.error_code

    assert code(OciApiError("x", status=503, retryable=True)) == "oracle_unavailable"
    assert code(OciApiError("x", status=403)) == "oracle_rejected"
    assert code(DeadlinePassed()) == "deadline_passed"


def _users(fake_client, users):
    fake_client.iter_users.return_value = iter(users)
    return actions.list_users({"tenancy": "DEFAULT"}, deadline=1.0)["users"]


def test_list_users_username_beats_email_derived_collision(fake_client, caplog):
    users = [
        {"id": "bob", "userName": "bob", "emails": [{"type": "work", "primary": True, "value": "alice@x.com"}]},
        {"id": "alice", "userName": "alice@x.com"},
    ]
    assert _users(fake_client, users) == [{"email": "DEFAULT#alice@x.com", "user_id": "alice"}]
    # order must not matter
    assert _users(fake_client, users[::-1]) == [{"email": "DEFAULT#alice@x.com", "user_id": "alice"}]


def test_list_users_shared_keys_after_precedence_are_dropped(fake_client, caplog):
    import logging

    users = [
        {"id": "u1", "userName": "Dup@x.com"},
        {"id": "u2", "userName": "dup@x.com"},
        {"id": "u3", "userName": "a", "emails": [{"type": "work", "primary": True, "value": "e@x.com"}]},
        {"id": "u4", "userName": "b", "emails": [{"type": "work", "primary": True, "value": "E@x.com"}]},
        {"id": "u5", "userName": "ok@x.com"},
    ]
    with caplog.at_level(logging.INFO):
        out = _users(fake_client, users)
    assert out == [{"email": "DEFAULT#ok@x.com", "user_id": "u5"}]
    assert "dropped" in caplog.text
    for pii in ("dup@x.com", "e@x.com", "u1", "u3", "u5"):
        assert pii not in caplog.text.lower()
