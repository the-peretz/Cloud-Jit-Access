"""Offboarding ends a leaver's temporary GitHub team memberships.

The team store, the revoke queue and the r2b revoke worker are the real ones
(moto). The identity snapshot is the one fake, except where its absence is the
point. Permanent memberships stay.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src import app_github_team_revoke
from src.core import flags, kill_switches
from src.github_jit import followup_nudge
from src.github_jit.team_models import PERMANENT, TEMPORARY, team_grant_id
from src.services import scim_deprovision
from tests.github_jit.test_team_grant import GRANTS, NOW, make_intent
from tests.github_jit.test_team_revoke import RevokeWorld

CATALOG = "github-catalog"
SWITCHES = "CloudAccess-KillSwitches"
ORGANIZATION = "10000001"
# The caller's spelling differs in case from the snapshot's.
LEAVER = "Dana@corp.example"
LOST = "cloud_access.scim.deprovision_lost"
UNREADABLE = "github_jit.team_store.row_unreadable grant_id="
_STATE_NAMES = {"#s": "state"}


@pytest.fixture(autouse=True)
def _no_other_directory_rows():
    """The worker asks who else had the current address; these tests have no directory table."""
    with patch("src.core.scim_store.list_user_records", return_value=[]):
        yield


def _snapshot(_store, *, organization_id):
    assert organization_id == ORGANIZATION
    people = (("dana@corp.example", "42"), ("malice-dana@corp.example", "99"), ("erin@corp.example", None))
    return SimpleNamespace(
        identities=[SimpleNamespace(name_id=name, github_user_id=user) for name, user in people],
    )


@pytest.fixture(autouse=True)
def _no_session_closing(monkeypatch):
    """No token tables here; closing sessions is covered in tests/api/oauth/test_oauth_offboarding.py."""
    monkeypatch.setattr("src.services.tombstones.close_sign_ins", lambda *args, **kwargs: None)


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: None)
    with mock_aws():
        world = RevokeWorld()
        # The shared world has no subject index; offboarding reads it.
        world.dynamodb.update_table(
            TableName=GRANTS,
            AttributeDefinitions=[
                {"AttributeName": "github_user_id", "AttributeType": "S"},
                {"AttributeName": "grant_id", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexUpdates=[
                {
                    "Create": {
                        "IndexName": "subject-index",
                        "KeySchema": [
                            {"AttributeName": "github_user_id", "KeyType": "HASH"},
                            {"AttributeName": "grant_id", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "KEYS_ONLY"},
                    }
                }
            ],
        )
        world.dynamodb.create_table(
            TableName=CATALOG,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        world.sqs = boto3.client("sqs", region_name="us-east-1")
        world.queue_url = world.sqs.create_queue(QueueName="cloud-access-bot-github-team-revoke")["QueueUrl"]
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("GITHUB_TEAM_REVOKE_QUEUE_URL", world.queue_url)
        monkeypatch.setenv("GITHUB_TEAM_ENTITLEMENTS_TABLE", GRANTS)
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", CATALOG)
        monkeypatch.setattr(app_github_team_revoke, "_build_wiring", lambda: world.revoke_wiring())
        yield world


@pytest.fixture
def published():
    with patch("src.github_jit.identity.read_identity_snapshot", side_effect=_snapshot):
        yield


def _seed(world, intent_id: str, team: int, mode=TEMPORARY, state: str | None = None, damage: str | None = None):
    """A reserved grant on its own team, then forced into ``state``."""
    intent = make_intent(intent_id, mode, team_id=str(team))
    world.real_store.reserve(intent=intent, hours=4 if mode == TEMPORARY else None, now=NOW)
    key = {"pk": {"S": intent.entitlement_key()}, "sk": {"S": "GRANT#" + team_grant_id(intent_id)}}
    if state:
        world.dynamodb.update_item(
            TableName=GRANTS,
            Key=key,
            UpdateExpression="SET #s = :s",
            ExpressionAttributeNames=_STATE_NAMES,
            ExpressionAttributeValues={":s": {"S": state}},
        )
    if damage:
        extra = {"ExpressionAttributeValues": {":v": {"S": "junk"}}} if ":v" in damage else {}
        world.dynamodb.update_item(TableName=GRANTS, Key=key, UpdateExpression=damage, **extra)
    return intent


def _queued(world) -> list[dict]:
    bodies = []
    while True:
        messages = world.sqs.receive_message(QueueUrl=world.queue_url, MaxNumberOfMessages=10).get("Messages")
        if not messages:
            return bodies
        for message in messages:
            bodies.append(json.loads(message["Body"]))
            world.sqs.delete_message(QueueUrl=world.queue_url, ReceiptHandle=message["ReceiptHandle"])


def _offboard(*, reason: str = "deactivated") -> dict:
    """The whole de-provision worker, with every other subsystem quiet."""
    with (
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=0),
        patch.object(scim_deprovision, "_tombstone_token_families_for_email", return_value=0),
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
        patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([], None)),
    ):
        return scim_deprovision.process_scim_deprovision(
            {"user_scim_id": "u-1", "reason": reason, "email": LEAVER}, client=Mock()
        )


def _messages(caplog, needle: str) -> list[str]:
    return [record.getMessage() for record in caplog.records if needle in record.getMessage()]


def test_only_temporary_memberships_are_queued(world, published):
    wanted = []
    for team, state in enumerate(("reserved", "adding", "active", "removing"), start=1):
        intent = _seed(world, f"t-{state}", team, state=state)
        wanted.append((intent.entitlement_key(), team_grant_id(f"t-{state}")))
    for team, state in enumerate(("superseded", "ended", "failed"), start=10):
        _seed(world, f"t-{state}", team, state=state)
    states = ("reserved", "adding", "active", "removing", "unclear", "ended", "failed", "superseded")
    for team, state in enumerate(states, start=20):
        _seed(world, f"p-{state}", team, PERMANENT, state=state)

    assert scim_deprovision.enqueue_github_team_cleanup(email=LEAVER) == len(wanted)

    bodies = _queued(world)
    assert all(set(body) == {"action", "entitlement_key", "grant_id"} for body in bodies)
    assert {body["action"] for body in bodies} == {"deprovision_team_grant"}
    assert sorted((body["entitlement_key"], body["grant_id"]) for body in bodies) == sorted(wanted)


def test_someone_with_no_github_link_has_nothing_queued(world, published):
    _seed(world, "t-one", 1)

    assert scim_deprovision.enqueue_github_team_cleanup(email="erin@corp.example") == 0
    assert scim_deprovision.enqueue_github_team_cleanup(email="nobody@corp.example") == 0
    assert _queued(world) == []


def test_an_unset_queue_url_is_an_error(world, published, monkeypatch):
    monkeypatch.delenv("GITHUB_TEAM_REVOKE_QUEUE_URL")

    with pytest.raises(RuntimeError, match="queue URL"):
        scim_deprovision.enqueue_github_team_cleanup(email=LEAVER)


@pytest.mark.parametrize("failing", ["enqueue_github_team_cleanup", "enqueue_github_jit_cleanup"])
def test_repository_cleanup_still_runs_when_teams_fail(caplog, failing):
    other = ({"enqueue_github_team_cleanup", "enqueue_github_jit_cleanup"} - {failing}).pop()
    stage, flag, other_flag = (
        ("github_team_cleanup", "github_team_cleanup_failed", "github_cleanup_failed")
        if failing == "enqueue_github_team_cleanup"
        else ("github_cleanup", "github_cleanup_failed", "github_team_cleanup_failed")
    )
    with (
        caplog.at_level(logging.ERROR),
        patch.object(scim_deprovision, failing, side_effect=RuntimeError("down")),
        patch.object(scim_deprovision, other, return_value=1) as still_runs,
    ):
        result = _offboard()

    still_runs.assert_called_once_with(email=LEAVER)
    assert (result[flag], result[other_flag]) == (True, False)
    [line] = _messages(caplog, LOST)
    assert f"stage={stage} reason=deactivated" in line
    assert LEAVER.lower() not in line.lower()


def test_losing_one_group_does_not_touch_team_memberships():
    with patch.object(scim_deprovision, "enqueue_github_team_cleanup") as enqueue:
        result = _offboard(reason="group_membership_removed")

    enqueue.assert_not_called()
    assert result["github_team_cleanup_failed"] is False


def test_a_missing_identity_snapshot_is_an_error(world, caplog):
    with pytest.raises(LookupError):
        scim_deprovision.enqueue_github_team_cleanup(email=LEAVER)

    with caplog.at_level(logging.ERROR), patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0):
        result = _offboard()

    assert result["github_team_cleanup_failed"] is True
    [line] = _messages(caplog, LOST)
    assert "stage=github_team_cleanup" in line


def test_a_skipped_row_is_never_a_complete_offboarding(world, published, caplog):
    _seed(world, "t-good", 1)
    _seed(world, "t-unreadable", 2, damage="REMOVE intent_id")
    _seed(world, "t-unknown", 3, damage="SET grant_mode = :v")

    with caplog.at_level(logging.INFO), patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0):
        result = _offboard()

    assert result["github_team_cleanup_failed"] is True
    assert [body["grant_id"] for body in _queued(world)] == [team_grant_id("t-good")]
    assert sorted(_messages(caplog, UNREADABLE)) == sorted(
        UNREADABLE + team_grant_id(name) for name in ("t-unreadable", "t-unknown")
    )
    [line] = _messages(caplog, LOST)
    assert "stage=github_team_cleanup" in line
    assert LEAVER.lower() not in caplog.text.lower()


def test_a_skipped_row_raises_after_the_good_ones_are_queued(world, published):
    _seed(world, "t-good", 1)
    _seed(world, "t-unreadable", 2, damage="REMOVE intent_id")

    with pytest.raises(RuntimeError, match="could not be read"):
        scim_deprovision.enqueue_github_team_cleanup(email=LEAVER)

    assert [body["grant_id"] for body in _queued(world)] == [team_grant_id("t-good")]


def test_a_leaver_loses_a_grant_that_was_still_being_added(world, published):
    intent = world.reserved()
    key, grant_id = intent.entitlement_key(), team_grant_id(intent.intent_id)
    assert scim_deprovision.enqueue_github_team_cleanup(email=LEAVER) == 1
    [body] = _queued(world)
    delivery = {"Records": [{"messageId": "m1", "body": json.dumps(body)}]}

    # Still reserved: the worker asks for the message again.
    assert app_github_team_revoke.lambda_handler(delivery, None) == {"batchItemFailures": [{"itemIdentifier": "m1"}]}
    assert world.broker.calls == []

    world.real_store.record_schedule(key, grant_id, schedule_name="s", now=NOW)
    world.real_store.mark_adding(key, grant_id, observed_absent=True, now=NOW)
    world.real_store.record_active(key, grant_id, now=NOW)
    world.clock.value = NOW + timedelta(seconds=360)

    assert app_github_team_revoke.lambda_handler(delivery, None) == {"batchItemFailures": []}
    grant = world.grant()
    assert (grant.state, grant.expires_at > world.clock.value) == ("ended", True)


def test_cleanup_runs_with_the_flag_killed(world, published, monkeypatch):
    monkeypatch.setenv("KILL_SWITCHES_TABLE", SWITCHES)
    for name in list(os.environ):
        if name.startswith("FLAG_"):
            monkeypatch.delenv(name)
    world.dynamodb.create_table(
        TableName=SWITCHES,
        KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    for name in (str(name) for name in flags.FLAGS):
        if "github" in name:
            world.dynamodb.put_item(TableName=SWITCHES, Item={"flag_name": {"S": name}, "killed": {"BOOL": True}})
    kill_switches.reset_cache()
    _seed(world, "t-one", 1)

    assert scim_deprovision.enqueue_github_team_cleanup(email=LEAVER) == 1
    assert len(_queued(world)) == 1
    kill_switches.reset_cache()


def _failing_second_send(monkeypatch) -> list[str]:
    """The real SQS client, except that the second send fails. Returns the grant
    ids of every send that was attempted."""
    attempted: list[str] = []
    real_client = boto3.client

    def client(service, *args, **kwargs):
        made = real_client(service, *args, **kwargs)
        if service == "sqs":
            send = made.send_message

            def send_message(**message):
                attempted.append(json.loads(message["MessageBody"])["grant_id"])
                if len(attempted) == 2:
                    raise ClientError({"Error": {"Code": "InternalError", "Message": LEAVER}}, "SendMessage")
                return send(**message)

            made.send_message = send_message
        return made

    monkeypatch.setattr(scim_deprovision.boto3, "client", client)
    return attempted


def _not_sent(caplog) -> list:
    return [r for r in caplog.records if r.getMessage().startswith("GitHub team cleanup message not sent")]


def test_a_failed_send_does_not_stop_the_others(world, published, monkeypatch, caplog):
    for team in (1, 2, 3):
        _seed(world, f"t-{team}", team)
    attempted = _failing_second_send(monkeypatch)

    with caplog.at_level(logging.INFO), pytest.raises(RuntimeError, match="1 GitHub team cleanup message"):
        scim_deprovision.enqueue_github_team_cleanup(email=LEAVER)

    assert sorted(attempted) == sorted(team_grant_id(f"t-{team}") for team in (1, 2, 3))
    assert sorted(body["grant_id"] for body in _queued(world)) == sorted((attempted[0], attempted[2]))
    [record] = _not_sent(caplog)
    assert record.getMessage() == (
        f"GitHub team cleanup message not sent (grant_id={attempted[1]}, exception_class=ClientError)"
    )
    assert record.levelno == logging.ERROR and record.exc_info is None
    assert LEAVER.lower() not in caplog.text.lower()


def test_a_failed_send_and_a_skipped_row_are_both_reported(world, published, monkeypatch, caplog):
    for team in (1, 2, 3):
        _seed(world, f"t-{team}", team)
    _seed(world, "t-unreadable", 4, damage="REMOVE intent_id")
    attempted = _failing_second_send(monkeypatch)

    with caplog.at_level(logging.INFO), patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0):
        result = _offboard()

    assert result["github_team_cleanup_failed"] is True
    assert len(_queued(world)) == 2 and len(attempted) == 3
    assert len(_not_sent(caplog)) == 1
    assert _messages(caplog, UNREADABLE) == [UNREADABLE + team_grant_id("t-unreadable")]
    [line] = _messages(caplog, LOST)
    assert "stage=github_team_cleanup" in line and "exception_class=RuntimeError" in line


def test_the_team_step_gives_up_on_a_call_quickly(world, monkeypatch):
    """It runs before the cloud revokes, so a hang here would delay them."""
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    _seed(world, "t-one", 1)
    configs: list[tuple[str, object]] = []
    real_client = boto3.client

    def client(service, *args, **kwargs):
        made = real_client(service, *args, **kwargs)
        configs.append((service, made.meta.config))
        return made

    def snapshot(store, *, organization_id):
        configs.append(("catalog", store.table.meta.client.meta.config))
        return _snapshot(store, organization_id=organization_id)

    monkeypatch.setattr(scim_deprovision.boto3, "client", client)
    with patch("src.github_jit.identity.read_identity_snapshot", side_effect=snapshot):
        assert scim_deprovision.enqueue_github_team_cleanup(email=LEAVER) == 1

    assert {"catalog", "dynamodb", "sqs"} <= {name for name, _config in configs}
    for name, config in configs:
        assert (config.connect_timeout, config.read_timeout) == (3, 5), name
        assert config.retries == {"mode": "standard", "total_max_attempts": 2}, name
