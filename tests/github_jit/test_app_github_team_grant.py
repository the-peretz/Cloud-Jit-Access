"""``cloud-access-bot-github-team-grant-worker``: the queue adapter and the flags.

Flag states are set through the ``FLAG_*`` variables and a real kill row.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import timedelta

import pytest
from botocore.exceptions import ReadTimeoutError
from moto import mock_aws

from src import app_github_team_grant
from src.core import kill_switches
from src.github_jit import followup_nudge
from tests.github_jit.test_team_grant import BROKER, NOW, PERMANENT, World, invoke_error, make_intent
from tests.terraform._hcl import TERRAFORM_DIR, block, no_comments

SWITCHES = "CloudAccess-KillSwitches"
TEAM_FLAG = "github_jit.team_requests"
GRANT_FLAG = "github_jit.grant_enabled"
LOGGER = "src.app_github_team_grant"
# The world fixture replaces it.
BUILD_WIRING = app_github_team_grant._build_wiring


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("KILL_SWITCHES_TABLE", SWITCHES)
    monkeypatch.setenv("FLAG_GITHUB_JIT_TEAM_REQUESTS", "true")
    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: True)
    kill_switches.reset_cache()
    with mock_aws():
        world = World()
        world.dynamodb.create_table(
            TableName=SWITCHES,
            KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(app_github_team_grant, "_build_wiring", lambda: world.add_wiring())
        yield world
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam(world):
    yield


def _kill(world, name: str) -> None:
    item = {"flag_name": {"S": name}, "killed": {"BOOL": True}}
    world.dynamodb.put_item(TableName=SWITCHES, Item=item)
    kill_switches.reset_cache()


def _send(*bodies) -> list[str]:
    records = [
        {"messageId": f"m{number}", "body": body if isinstance(body, str) else json.dumps(body)}
        for number, body in enumerate(bodies)
    ]
    response = app_github_team_grant.lambda_handler({"Records": records}, None)
    return [failure["itemIdentifier"] for failure in response["batchItemFailures"]]


def _add(token) -> dict:
    return {"action": "add_team_member", "authorization": token}


VERIFY = {"action": "verify_team_grant", "intent_id": "gh_one"}


def test_an_add_is_delivered_and_the_message_deleted(world):
    intent = world.authorize()

    assert _send(_add(world.token(intent))) == []
    assert world.grant().state == "active"


@pytest.mark.parametrize("flag", [TEAM_FLAG, GRANT_FLAG])
@pytest.mark.parametrize("state", ["on", "never_enabled", "killed"])
def test_the_flag(world, monkeypatch, caplog, flag, state):
    variable = "FLAG_" + flag.replace(".", "_").upper()
    if state == "never_enabled":
        monkeypatch.delenv(variable)
    if state == "killed":
        _kill(world, flag)
    intent = world.authorize()

    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert _send(_add(world.token(intent))) == []

    assert ("reserve" in world.order) == (state == "on")
    assert bool(world.rows()) == (state == "on")
    assert ("github_jit.team_grant_handler.disabled" in caplog.text) == (state != "on")


@pytest.mark.parametrize("state", ["on", "never_enabled", "killed"])
def test_verifying_runs_whatever_the_flags_say(world, monkeypatch, state):
    world.broker.answers["add"] = ("unknown", None)
    intent = world.authorize(make_intent(mode=PERMANENT))
    _send(_add(world.token(intent)))
    assert world.grant().state == "adding"
    if state == "never_enabled":
        monkeypatch.delenv("FLAG_GITHUB_JIT_TEAM_REQUESTS")
        monkeypatch.delenv("FLAG_GITHUB_JIT_GRANT_ENABLED")
    if state == "killed":
        _kill(world, TEAM_FLAG)
        _kill(world, GRANT_FLAG)
    world.clock.value = NOW + timedelta(seconds=180)

    assert _send(VERIFY) == []
    assert world.grant().state == "active"


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[]",
        {},
        {"action": "remove_team_grant", "intent_id": "gh_one"},
        {"action": "add_team_member"},
        {"action": "add_team_member", "authorization": ""},
        {"action": "add_team_member", "authorization": 5},
        {"action": "add_team_member", "authorization": "x", "extra": "y"},
        {"action": "verify_team_grant", "authorization": "x"},
        {"action": ["verify_team_grant"], "intent_id": "gh_one"},
    ],
)
def test_an_unreadable_message_is_reported(world, body):
    assert _send(body) == ["m0"]
    assert world.rows() == []
    assert world.broker.calls == []


def test_an_add_that_raises_is_not_redelivered(world, caplog):
    """A redelivery comes after the envelope has expired."""
    intent = world.authorize()
    token = world.token(intent)
    world.store.fail["reserve"] = [invoke_error("InternalServerError")]

    with caplog.at_level(logging.INFO):
        assert _send(_add(token)) == []

    assert "github_jit.team_grant_handler.failed" in caplog.text
    assert "exception_class=ClientError" in caplog.text
    assert "SENTINEL" not in caplog.text
    assert token not in caplog.text


def test_a_verification_that_raises_is_delivered_again(world, caplog):
    world.broker.answers["add"] = ("unknown", None)
    intent = world.authorize(make_intent(mode=PERMANENT))
    _send(_add(world.token(intent)))
    world.clock.value = NOW + timedelta(seconds=180)
    world.broker.answers["verify"] = ("absent", None)
    world.store.fail["defer"] = [invoke_error("InternalServerError")]

    with caplog.at_level(logging.INFO):
        assert _send(VERIFY) == ["m0"]

    assert "SENTINEL" not in caplog.text


def test_one_failed_record_does_not_stop_the_next(world):
    intent = world.authorize()

    assert _send("junk", _add(world.token(intent))) == ["m0"]
    assert world.grant().state == "active"


def test_no_token_reaches_a_log_line(world, caplog):
    intent = world.authorize()
    token = world.token(intent)

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        with caplog.at_level(logging.DEBUG, logger="src.github_jit"):
            _send(_add(token))

    assert token not in caplog.text
    assert "dana@corp.example" not in caplog.text


def _wiring_environment(monkeypatch):
    for name, value in {
        "GITHUB_AUTHORITY_TABLE": "authority",
        "GITHUB_AUTHORITY_AUDIT_TABLE": "audit",
        "GITHUB_TEAM_ENTITLEMENTS_TABLE": "team-grants",
        "GITHUB_AUTHORIZATION_KEY_ID": "key-1",
        "GITHUB_TEAM_GRANT_BROKER_FUNCTION_NAME": BROKER,
        "GITHUB_TEAM_REVOKE_QUEUE_ARN": "queue-arn",
        "GITHUB_TEAM_EXPIRY_SCHEDULER_ROLE_ARN": "role-arn",
        "AWS_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)


def test_the_production_wiring(monkeypatch):
    _wiring_environment(monkeypatch)
    wiring = BUILD_WIRING()

    # A hung call must not use up the function: the stores, KMS and Scheduler
    # give up early, so that there is time to try again.
    for client in (
        wiring["kms_client"],
        wiring["scheduler_client"],
        wiring["store"]._client,
        wiring["authority_store"]._client,
        wiring["authority_store"]._table.meta.client,
        wiring["authority_store"]._audit_table.meta.client,
    ):
        assert (client.meta.config.connect_timeout, client.meta.config.read_timeout) == (3, 5), client
    config = wiring["lambda_client"].meta.config
    assert config.connect_timeout == 3
    assert config.read_timeout == 46
    # One attempt only: a second add could land after the first was given up on.
    assert config.retries["total_max_attempts"] == 1
    assert wiring["authority_store"]._accept_teams is True
    assert wiring["store"]._table_name == "team-grants"
    assert wiring["broker_function_name"] == BROKER
    assert (wiring["revoke_queue_arn"], wiring["scheduler_role_arn"], wiring["key_id"]) == (
        "queue-arn",
        "role-arn",
        "key-1",
    )


_GET = {"TableName": "t", "Key": {"pk": {"S": "a"}, "sk": {"S": "b"}}}


@pytest.mark.parametrize(
    ("client_of", "operation", "arguments"),
    [
        (lambda w: w["store"]._client, "get_item", _GET),
        (lambda w: w["authority_store"]._client, "get_item", _GET),
        (lambda w: w["authority_store"]._table.meta.client, "get_item", {"TableName": "t", "Key": {"pk": "a"}}),
        (lambda w: w["authority_store"]._audit_table.meta.client, "put_item", {"TableName": "t", "Item": {"pk": "a"}}),
        (
            lambda w: w["kms_client"],
            "verify",
            {"KeyId": "k", "Message": b"m", "Signature": b"s", "SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256"},
        ),
        (lambda w: w["scheduler_client"], "get_schedule", {"Name": "n"}),
    ],
    ids=["store", "authority", "authority_table", "audit_table", "kms", "scheduler"],
)
def test_a_hung_call_is_tried_twice_whatever_the_image_sets(monkeypatch, client_of, operation, arguments):
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    _wiring_environment(monkeypatch)

    assert _attempts(client_of(BUILD_WIRING()), operation, arguments) == 2


def _attempts(client, operation: str, arguments: dict) -> int:
    """How often a call that gets no answer is sent."""
    sent = []

    def hang(**_):
        sent.append(1)
        raise ReadTimeoutError(endpoint_url="https://aws.invalid")

    client.meta.events.register_first("before-send", hang)
    with pytest.raises(ReadTimeoutError):
        getattr(client, operation)(**arguments)
    return len(sent)


# -- the alarm for an add that cannot work ------------------------------------


def _add_failed_terms() -> list[str]:
    text = no_comments((TERRAFORM_DIR / "github_jit.tf").read_text())
    filter_block = block(text, "aws_cloudwatch_log_metric_filter", "github_team_grant_add_failed")
    pattern = re.search(r'pattern\s*=\s*"((?:[^"\\]|\\.)*)"', filter_block).group(1).replace('\\"', '"')
    terms = re.findall(r'\?"([^"]+)"', pattern)
    assert pattern == " ".join(f'?"{term}"' for term in terms), "every term must be an OR term"
    return terms


def _raise(error):
    def fail(*args, **kwargs):
        raise error

    return fail


def _break(world, monkeypatch, how: str) -> str:
    """Deliver one add that fails in the named way and answer the token."""
    intent = world.authorize()
    token = world.token(intent)
    if how == "store":
        world.store.fail["reserve"] = [invoke_error("AccessDeniedException")]
    elif how == "schedule":
        world.scheduler.fail["create_schedule"] = [invoke_error("AccessDeniedException")]
    elif how == "broker_refused":
        world.broker.answers["add"] = invoke_error("AccessDeniedException")
    elif how == "broker_silent":
        world.broker.answers["add"] = ReadTimeoutError(endpoint_url="x")
    elif how == "kms":
        monkeypatch.setattr(world.kms, "verify", _raise(invoke_error("AccessDeniedException")))
    elif how == "expired":
        world.clock.value = NOW + timedelta(seconds=120)
    elif how == "garbled":
        token = "not-an-envelope"
    return token


@pytest.mark.parametrize(
    ("how", "term"),
    [
        ("store", "github_jit.team_grant_handler.failed"),
        ("schedule", "github_jit.team_grant.schedule_failed"),
        ("broker_refused", "github_jit.team_grant.broker_invoke_failed"),
        ("broker_silent", "github_jit.team_grant.broker_invoke_failed"),
        ("kms", "github_jit.team_grant.envelope_refused reason=invalid_signature"),
        ("expired", None),
        ("garbled", None),
        ("nothing", None),
    ],
)
def test_the_add_alarm_matches_the_lines_the_code_logs(world, monkeypatch, caplog, how, term):
    terms = _add_failed_terms()
    assert len(terms) == 4
    token = _break(world, monkeypatch, how)

    with caplog.at_level(logging.INFO):
        _send(_add(token))

    ours = [record.getMessage() for record in caplog.records if record.name.startswith("src.")]
    matched = {t for t in terms for line in ours if t in line}
    assert matched == ({term} if term else set()), ours
    if how in ("expired", "garbled"):
        assert any("envelope_refused reason=" in line for line in ours), ours
