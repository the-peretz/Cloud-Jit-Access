"""``cloud-access-bot-github-team-revoke-worker``: the queue adapter."""

from __future__ import annotations

import json
import logging
import os
from datetime import timedelta

import pytest
from botocore.exceptions import ReadTimeoutError
from moto import mock_aws

from src import app_github_team_revoke
from src.core import flags, kill_switches
from src.github_jit import followup_nudge
from src.github_jit.team_entitlement_store import TeamStateConflict
from src.github_jit.team_models import PERMANENT, team_grant_id
from tests.github_jit.test_team_grant import GRANT, KEY, NOW, invoke_error
from tests.github_jit.test_team_revoke import (
    ACTIONS,
    ALERT,
    BROKER,
    DEPROVISION,
    EXPIRE,
    LATER,
    REMOVE,
    RevokeWorld,
    store_refusals,
)
from tests.terraform._hcl import TERRAFORM_DIR, block, no_comments

SWITCHES = "CloudAccess-KillSwitches"
# The world fixture replaces it.
BUILD_WIRING = app_github_team_revoke._build_wiring


@pytest.fixture
def nudges(monkeypatch):
    seen: list[str] = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: seen.append(intent_id))
    return seen


@pytest.fixture
def world(monkeypatch, nudges):
    with mock_aws():
        world = RevokeWorld()
        monkeypatch.setattr(app_github_team_revoke, "_build_wiring", lambda: world.revoke_wiring())
        yield world


def _send(*bodies) -> list[str]:
    records = [
        {"messageId": f"m{number}", "body": body if isinstance(body, str) else json.dumps(body)}
        for number, body in enumerate(bodies)
    ]
    response = app_github_team_revoke.lambda_handler({"Records": records}, None)
    return [failure["itemIdentifier"] for failure in response["batchItemFailures"]]


def _message(action=EXPIRE, grant_id=GRANT, **extra) -> dict:
    return {"action": action, "entitlement_key": KEY, "grant_id": grant_id, **extra}


def test_the_scheduled_message_removes(world):
    world.active()
    world.clock.value = LATER
    scheduled = _message(schema_version=1, expires_at="2000-01-01T00:00:00+00:00")

    assert _send(scheduled) == []
    assert world.grant().state == "ended"


def test_the_stored_expiry_decides_not_the_message(world):
    world.active()

    assert _send(_message(expires_at="2000-01-01T00:00:00+00:00")) == []
    assert world.grant().state == "active"


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[]",
        "null",
        {},
        {"action": EXPIRE, "grant_id": GRANT},
        {"action": EXPIRE, "entitlement_key": KEY},
        {"action": EXPIRE, "entitlement_key": "", "grant_id": GRANT},
        {"action": EXPIRE, "entitlement_key": KEY, "grant_id": 5},
        {"action": "add_team_member", "entitlement_key": KEY, "grant_id": GRANT},
        {"action": [EXPIRE], "entitlement_key": KEY, "grant_id": GRANT},
        {"entitlement_key": KEY, "grant_id": GRANT},
        {"action": EXPIRE, "entitlement_key": KEY, "grant_id": GRANT, "early": True},
    ],
)
def test_an_unreadable_message_is_reported(world, body):
    assert _send(body) == ["m0"]
    assert world.broker.calls == []
    assert world.rows() == []


def test_an_aws_error_before_the_removal_starts_is_reported(world, caplog):
    world.active()
    world.clock.value = LATER
    world.store.fail["begin_removal"] = [invoke_error("InternalServerError")]

    with caplog.at_level(logging.INFO):
        assert _send(_message()) == ["m0"]

    assert world.grant().state == "active"
    assert world.broker.calls == []
    assert "exception_class=ClientError" in caplog.text
    assert "SENTINEL" not in caplog.text


@pytest.mark.parametrize("bad", ["junk", "raises"])
def test_one_failed_item_does_not_stop_the_next(world, bad):
    world.active()
    world.clock.value = LATER
    first = "junk"
    if bad == "raises":
        first = _message()
        world.store.fail["begin_removal"] = [invoke_error("InternalServerError")]

    assert _send(first, _message()) == ["m0"]
    assert world.grant().state == "ended"


def test_removal_runs_with_every_flag_killed(world, monkeypatch):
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
    names = [str(name) for name in flags.FLAGS]
    github = [name for name in names if "github" in name]
    assert "github_jit.team_requests" in github
    for name in github:
        item = {"flag_name": {"S": name}, "killed": {"BOOL": True}}
        world.dynamodb.put_item(TableName=SWITCHES, Item=item)
    kill_switches.reset_cache()
    world.active()
    world.clock.value = LATER

    assert _send(_message()) == []
    assert world.grant().state == "ended"
    kill_switches.reset_cache()


# -- every refusal ------------------------------------------------------------


def _seed(world, reason: str, action: str) -> None:
    """Put the rows in the shape that makes ``begin_removal`` give ``reason``."""
    world.clock.value = LATER
    if reason == "not_found":
        return
    if reason == "permanent":
        world.active(mode=PERMANENT)
        return
    if reason == "wrong_state":
        world.reserved()
        return
    if reason == "not_due":
        # A running add is waited for even by a deprovision.
        world.adding()
        world.clock.value = NOW
        return
    world.active()
    if reason == "superseded":
        world.active("gh_two", PERMANENT)
    elif reason == "already_finished":
        world.clock.value = LATER
        world.real_store.begin_removal(KEY, GRANT, reason="x", early=True, now=NOW)
        world.real_store.record_ended(KEY, GRANT, reason="removed", now=NOW)
    elif reason == "add_running":
        world.reserved("gh_two", PERMANENT)
    elif reason == "removal_running":
        world.force("CURRENT", "SET busy_grant_id = :g, busy_kind = :k", g=team_grant_id("gh_two"), k="remove")
    elif reason == "contention":
        world.store.fail["begin_removal"] = [TeamStateConflict("contention")]
    elif reason == "unknown_mode":
        world.force_grant("SET grant_mode = :m", m="weird")
    elif reason == "not_observed_absent":
        world.force_grant("REMOVE observed_absent_at")


DROPPED = ("superseded", "not_found", "already_finished")
WAIT = ("not_due", "wrong_state", "add_running", "removal_running", "contention")
ALERTED = ("permanent", "unknown_mode", "not_observed_absent")


def test_the_refusal_table_covers_the_store():
    assert store_refusals() == {*DROPPED, *WAIT, *ALERTED}


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("reason", [*DROPPED, *WAIT, *ALERTED])
def test_every_refusal_is_handled(world, caplog, nudges, reason, action):
    _seed(world, reason, action)
    before = world.rows()

    with caplog.at_level(logging.INFO):
        reported = _send(_message(action))

    retry = reason in WAIT and action == DEPROVISION
    assert reported == (["m0"] if retry else [])
    outcome = "retry" if retry else "dropped"
    assert f"outcome={outcome} reason={reason}" in caplog.text
    assert (ALERT in caplog.text) == (reason in ALERTED)
    assert world.broker.calls == []
    assert world.rows() == before
    # A nudge lost after the end was recorded is made up here.
    assert nudges == (["gh_one"] if reason == "already_finished" else [])


def test_the_replay_nudge_uses_the_stored_intent_id(world, nudges):
    _seed(world, "already_finished", EXPIRE)
    world.force_grant("SET intent_id = :i", i="gh_stored")

    assert _send(_message()) == []
    assert nudges == ["gh_stored"]


def test_an_unreadable_finished_grant_is_still_dropped(world, nudges, caplog):
    _seed(world, "already_finished", EXPIRE)
    world.store.fail["read_grant"] = [invoke_error("InternalServerError")]

    with caplog.at_level(logging.INFO):
        assert _send(_message()) == []

    assert "outcome=dropped reason=already_finished" in caplog.text
    assert "SENTINEL" not in caplog.text
    assert nudges == []


def test_a_leaver_is_removed_after_a_running_add(world):
    world.reserved()
    message = _message(DEPROVISION)
    assert _send(message) == ["m0"]

    world.real_store.record_schedule(KEY, GRANT, schedule_name="s", now=NOW)
    world.real_store.mark_adding(KEY, GRANT, observed_absent=True, now=NOW)
    assert _send(message) == ["m0"]
    assert world.broker.calls == []

    world.real_store.record_active(KEY, GRANT, now=NOW)
    world.clock.value = NOW + timedelta(seconds=360)

    assert _send(message) == []
    grant = world.grant()
    assert (grant.state, grant.expires_at > world.clock.value) == ("ended", True)


def test_an_overdue_removal_message_is_handled(world):
    world.adding()
    world.clock.value = LATER

    assert _send(_message(REMOVE)) == []
    assert world.grant().state == "ended"


def test_no_email_or_raw_answer_reaches_a_log_line(world, caplog):
    world.active()
    world.broker.answer = ("removed", None)
    world.clock.value = LATER

    with caplog.at_level(logging.DEBUG, logger="src.app_github_team_revoke"):
        with caplog.at_level(logging.DEBUG, logger="src.github_jit"):
            _send(_message())

    assert "dana@corp.example" not in caplog.text
    assert "Payload" not in caplog.text


def _wiring_environment(monkeypatch):
    for name, value in {
        "GITHUB_TEAM_ENTITLEMENTS_TABLE": "team-grants",
        "GITHUB_TEAM_REVOKE_BROKER_FUNCTION_NAME": BROKER,
        "AWS_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)


def test_a_hung_call_is_tried_twice_whatever_the_image_sets(monkeypatch):
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    _wiring_environment(monkeypatch)
    # A request is signed before it is sent.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    client = BUILD_WIRING()["store"]._client
    sent = []

    def hang(**_):
        sent.append(1)
        raise ReadTimeoutError(endpoint_url="https://aws.invalid")

    client.meta.events.register_first("before-send", hang)

    with pytest.raises(ReadTimeoutError):
        client.get_item(TableName="t", Key={"pk": {"S": "a"}, "sk": {"S": "b"}})

    assert len(sent) == 2


def test_the_production_wiring(monkeypatch):
    _wiring_environment(monkeypatch)
    wiring = BUILD_WIRING()

    client = wiring["store"]._client
    assert (client.meta.config.connect_timeout, client.meta.config.read_timeout) == (3, 5)
    config = wiring["lambda_client"].meta.config
    assert (config.connect_timeout, config.read_timeout) == (3, 46)
    # One attempt only: a second removal must wait for the lease.
    assert config.retries["total_max_attempts"] == 1
    assert wiring["store"]._table_name == "team-grants"
    assert wiring["broker_function_name"] == BROKER
    assert set(wiring) == {"store", "lambda_client", "broker_function_name", "clock", "sleep"}


# -- the cleanup alert ---------------------------------------------------------


def test_the_cleanup_alarm_matches_the_line_the_code_logs(world, caplog):
    text = no_comments((TERRAFORM_DIR / "github_jit.tf").read_text())
    filter_block = block(text, "aws_cloudwatch_log_metric_filter", "github_team_revoke_cleanup")
    [token] = [line.split('"\\"')[1].split('\\""')[0] for line in filter_block.splitlines() if "pattern" in line]
    world.active(mode=PERMANENT)

    with caplog.at_level(logging.INFO):
        _send(_message())

    [line] = [record.getMessage() for record in caplog.records if token in record.getMessage()]
    assert line.startswith(token + " ")
    assert token == ALERT
