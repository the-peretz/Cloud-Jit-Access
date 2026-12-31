"""Revoking API keys when SCIM offboards their owner (or their non-person owner's creator)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.api.keys import generate_key
from src.security import api_key_authority
from src.security.api_key_authority import (
    OFFBOARDING_ACTOR,
    authenticate,
    handle,
    revoke_keys_for_owner,
)
from tests.security.test_api_key_authority_roles import admin, event, mint

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def tables(monkeypatch):
    from src.services.dynamo import reset_dynamodb

    reset_dynamodb()
    with mock_aws():
        monkeypatch.setenv("BOUNDARY_API_KEYS_TABLE", "protected-keys")
        monkeypatch.setenv("API_KEYS_TABLE", "legacy-keys")
        db = boto3.resource("dynamodb", region_name="us-east-1")
        for name in ("protected-keys", "legacy-keys"):
            db.create_table(
                TableName=name,
                KeySchema=[{"AttributeName": "key_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "key_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        with patch("src.security.api_key_authority._utc_now", return_value=NOW):
            yield db
    reset_dynamodb()


def seed(tables, table, owner="dana@acme.example", **extra):
    key = generate_key()
    row = {
        "key_id": key.key_id,
        "owner_email": owner,
        "scopes": ["requests:create"],
        "salt": key.salt,
        "hashed_secret": key.hashed_secret,
        "revoked": False,
        "created_at": NOW.isoformat(),
        **extra,
    }
    tables.Table(table).put_item(Item=row)
    return key


def revoked(tables, table, key):
    return tables.Table(table).get_item(Key={"key_id": key.key_id})["Item"]["revoked"]


@pytest.fixture
def audit(monkeypatch):
    calls = []
    monkeypatch.setattr(api_key_authority, "emit", lambda **kw: calls.append(kw))
    return calls


def test_revokes_every_unrevoked_key_of_the_owner_in_both_tables(tables):
    k1 = seed(tables, "protected-keys")
    k2 = seed(tables, "legacy-keys")
    k3 = seed(tables, "protected-keys", owner="other@acme.example")
    assert set(revoke_keys_for_owner("dana@acme.example", reason="deactivated")) == {k1.key_id, k2.key_id}
    assert revoked(tables, "protected-keys", k1) and revoked(tables, "legacy-keys", k2)
    assert revoked(tables, "protected-keys", k3) is False


def test_owner_match_is_casefold_and_strip(tables):
    k = seed(tables, "protected-keys", owner="Dana@Acme.example ")
    assert revoke_keys_for_owner("dana@acme.example", reason="deactivated") == [k.key_id]


def test_already_revoked_keys_are_skipped_and_not_re_audited(tables, audit):
    seed(tables, "protected-keys")
    seed(tables, "legacy-keys")
    assert len(revoke_keys_for_owner("dana@acme.example", reason="deactivated")) == 2
    assert revoke_keys_for_owner("dana@acme.example", reason="deactivated") == []
    assert len(audit) == 2


def test_audit_row_is_api_key_revoked_with_system_actor(tables, audit):
    seed(tables, "protected-keys")
    revoke_keys_for_owner("dana@acme.example", reason="deactivated")
    assert audit[0]["action"] == "api_key.revoked"
    assert audit[0]["actor"] == "scim-deprovision" and audit[0]["actor_type"] == "system"
    assert audit[0]["details"]["reason"] == "owner_offboarded"
    assert audit[0]["details"]["scim_reason"] == "deactivated"


@pytest.mark.parametrize("blank", ["", "   ", None, 7])
def test_blank_email_raises_value_error(tables, blank):
    with pytest.raises(ValueError):
        revoke_keys_for_owner(blank, reason="deactivated")


def test_one_failed_write_still_attempts_the_rest_then_raises(tables, monkeypatch):
    k1 = seed(tables, "protected-keys")
    k2 = seed(tables, "protected-keys")
    real = api_key_authority._revoke_record

    def flaky(table, key_id, **kw):
        if key_id == k1.key_id:
            raise RuntimeError("boom")
        return real(table, key_id, **kw)

    monkeypatch.setattr(api_key_authority, "_revoke_record", flaky)
    with pytest.raises(RuntimeError, match=r"1 API key revoke\(s\) failed"):
        revoke_keys_for_owner("dana@acme.example", reason="deactivated")
    assert revoked(tables, "protected-keys", k2) is True
    assert revoked(tables, "protected-keys", k1) is False


def test_a_reactivated_owner_keeps_revoked_keys_revoked(tables):
    k = seed(tables, "protected-keys")
    revoke_keys_for_owner("dana@acme.example", reason="deactivated")
    assert authenticate(k.full_key) is None
    assert revoked(tables, "protected-keys", k) is True


def test_delete_route_audit_row_is_unchanged(tables, audit):
    key = seed(tables, "protected-keys")
    who = admin()
    response = handle(event("DELETE", path=f"/v1/api-keys/{key.key_id}"), who)
    assert response["statusCode"] == 204
    assert audit == [
        {
            "actor": who.email,
            "actor_type": "user",
            "action": "api_key.revoked",
            "details": {"key_id": key.key_id},
        }
    ]


def test_offboarding_actor_matches_the_worker_actor():
    from src.services.scim_deprovision import DEPROVISION_ACTOR

    assert OFFBOARDING_ACTOR == DEPROVISION_ACTOR


# --- keys the departed user created, whoever owns them ---------------------


def test_departed_creator_with_bot_owner_is_revoked(tables, audit):
    k = seed(tables, "protected-keys", owner="ci-bot@acme.example", created_by="Dana@acme.example")
    assert revoke_keys_for_owner("dana@acme.example", reason="deactivated") == [k.key_id]
    assert audit[0]["details"]["reason"] == "creator_offboarded"
    assert audit[0]["details"]["owner_email"] == "ci-bot@acme.example"


def test_departed_creator_with_active_person_owner_is_revoked(tables):
    k = seed(tables, "legacy-keys", owner="eli@acme.example", created_by="dana@acme.example")
    assert revoke_keys_for_owner("dana@acme.example", reason="deactivated") == [k.key_id]
    assert revoked(tables, "legacy-keys", k) is True


def test_creator_rule_ignores_other_creators_and_missing_created_by(tables):
    seed(tables, "protected-keys", owner="bot@acme.example", created_by="someone@acme.example")
    seed(tables, "protected-keys", owner="bot@acme.example")
    assert revoke_keys_for_owner("dana@acme.example", reason="deactivated") == []


def test_a_failed_protected_scan_does_not_skip_the_legacy_table(tables, caplog):
    k = seed(tables, "legacy-keys")
    real = api_key_authority._all

    def scan(table):
        if table.name == "protected-keys":
            raise RuntimeError("scan down")
        return real(table)

    with patch.object(api_key_authority, "_all", scan), caplog.at_level("ERROR"):
        with pytest.raises(RuntimeError, match=r"1 API key revoke\(s\) failed"):
            revoke_keys_for_owner("dana@acme.example", reason="deactivated")
    assert revoked(tables, "legacy-keys", k) is True
    assert "cloud_access.scim.deprovision_lost stage=api_keys" in caplog.text


# --- the hook, through the real flag --------------------


@pytest.mark.parametrize("api_key_offboarding_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_offboard_hook_obeys_the_flag(tables, api_key_offboarding_flag_state):
    from src.security.directory_ingress import offboard_api_keys

    own = seed(tables, "protected-keys")
    bot = seed(tables, "legacy-keys", owner="ci-bot@acme.example", created_by="dana@acme.example")
    got = offboard_api_keys("dana@acme.example", reason="deactivated")
    if api_key_offboarding_flag_state == "on":
        assert set(got) == {own.key_id, bot.key_id}
        assert revoked(tables, "protected-keys", own) and revoked(tables, "legacy-keys", bot)
    else:
        assert got == []
        assert revoked(tables, "protected-keys", own) is False
        assert revoked(tables, "legacy-keys", bot) is False


@pytest.mark.parametrize("api_key_offboarding_flag_state", ["on"], indirect=True)
def test_offboard_hook_blank_email_raises(tables, api_key_offboarding_flag_state):
    from src.security.directory_ingress import offboard_api_keys

    with pytest.raises(ValueError):
        offboard_api_keys(None, reason="deactivated")


# --- mint refuses a SCIM-inactive caller or owner (flag-gated) ---------------

PRESENT_INACTIVE = {"active": False}
PRESENT_ACTIVE = {"active": True}
TOMBSTONED = "tombstone"


def directory(by_email):
    def lookup(email):
        value = by_email.get(email.strip().casefold())
        if value == TOMBSTONED:
            return None
        if isinstance(value, Exception):
            raise value
        return value

    return lookup


def count_keys(tables):
    return sum(len(tables.Table(t).scan()["Items"]) for t in ("protected-keys", "legacy-keys"))


@pytest.mark.parametrize("api_key_offboarding_flag_state", ["on", "never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize(
    "caller,owner,refused_when_on",
    [
        (PRESENT_INACTIVE, None, True),
        (PRESENT_ACTIVE, PRESENT_INACTIVE, True),
        (None, None, False),  # allowlisted admin and bot owner absent from SCIM
        (PRESENT_ACTIVE, PRESENT_ACTIVE, False),
        (RuntimeError("ddb down"), None, True),
        (PRESENT_ACTIVE, RuntimeError("ddb down"), True),
        (PRESENT_ACTIVE, TOMBSTONED, True),
    ],
    ids=[
        "inactive-caller",
        "inactive-owner",
        "both-absent",
        "both-active",
        "caller-lookup-error",
        "owner-lookup-error",
        "deleted-owner",
    ],
)
def test_mint_obeys_scim_state_only_when_the_flag_is_on(
    tables, api_key_offboarding_flag_state, caller, owner, refused_when_on, audit
):
    who = admin()
    lookup = directory({who.email.casefold(): caller, "bot@acme.example": owner})
    tombstones = {who.email.casefold(): None, "bot@acme.example": owner == TOMBSTONED and {"deleted_at": "x"} or None}
    with (
        patch("src.api.scim.store.get_user_by_email", side_effect=lookup),
        patch("src.api.scim.store.get_user_tombstone", side_effect=lambda e: tombstones[e.strip().casefold()]),
    ):
        response = mint(who, owner="bot@acme.example")
    if api_key_offboarding_flag_state == "on" and refused_when_on:
        assert response["statusCode"] == 403
        assert count_keys(tables) == 0
        assert audit == []
    else:
        assert response["statusCode"] == 201
        assert count_keys(tables) == 1


@pytest.mark.parametrize("api_key_offboarding_flag_state", ["never_enabled"], indirect=True)
def test_flag_off_mint_does_not_consult_the_directory(tables, api_key_offboarding_flag_state):
    with patch("src.api.scim.store.get_user_by_email", side_effect=AssertionError("no lookup")):
        assert mint(admin(), owner="bot@acme.example")["statusCode"] == 201


def test_an_earlier_address_revokes_only_keys_of_the_holders_period(tables):
    mine = seed(tables, "protected-keys", created_at="2026-01-02T00:00:00+00:00")
    theirs = seed(tables, "protected-keys", created_at="2026-01-09T00:00:00+00:00")
    unknown = seed(tables, "protected-keys", created_at="")
    cover = {"2026-01-02T00:00:00+00:00": True, "2026-01-09T00:00:00+00:00": False}
    unclear = []

    revoked_ids = revoke_keys_for_owner("dana@acme.example", reason="deactivated", covers=cover.get, unclear=unclear)

    assert revoked_ids == [mine.key_id]
    assert unclear == [unknown.key_id]
    assert not revoked(tables, "protected-keys", theirs)
