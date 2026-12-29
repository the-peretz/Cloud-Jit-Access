"""The team grant worker: what it records, in what order, and what it asks the
broker to do.

The real stores, envelope signing and scheduler run against moto; the grant
broker is a fake behind ``lambda_client.invoke``.
"""

from __future__ import annotations

import ast
import dataclasses
import io
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ProxyConnectionError,
    ReadTimeoutError,
    SSLError,
)
from moto import mock_aws
from src.github_jit import followup_nudge, team_grant
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.signing import AuthorizationSigner
from src.github_jit.team_entitlement_store import TeamEntitlementStore, TeamStateConflict
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id
from src.github_jit.team_signing import TeamExecutionAuthorization, sign_team_authorization

ROOT = Path(__file__).resolve().parents[2]
ORG = "10000001"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
AUTHORITY, AUDIT, GRANTS = "authority", "audit", "team-grants"
BROKER = "cloud-access-bot-github-team-broker-grant"
QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:cloud-access-bot-github-team-revoke"
ROLE_ARN = "arn:aws:iam::123456789012:role/cloud-access-bot-github-team-expiry-scheduler"
EMAIL = "dana@corp.example"
LOGGER = "src.github_jit.team_grant"
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref=f"saml:{EMAIL}")


def make_intent(intent_id="gh_one", mode=TEMPORARY, team_id="7") -> TeamIntent:
    return TeamIntent(
        intent_id=intent_id,
        identity=IDENTITY,
        actor_id="U1",
        organization_id=ORG,
        team_id=team_id,
        grant_mode=mode,
        requested_duration_hours=4 if mode == TEMPORARY else None,
        justification="need it",
        requested_at=NOW,
    )


KEY = make_intent().entitlement_key()
GRANT = team_grant_id("gh_one")


class Clock:
    def __init__(self):
        self.value = NOW
        self.slept: list[float] = []

    def __call__(self) -> datetime:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


class Broker:
    """``lambda_client`` for the grant broker. ``answers[action]`` is a
    ``(outcome, reason)`` pair, a raw response dict, an exception, or a callable
    giving one of those."""

    def __init__(self, order: list):
        self.order = order
        self.calls: list[tuple[str, str]] = []
        self.answers: dict = {"check": ("clear", None), "add": ("added", None), "verify": ("member", None)}

    def invoke(self, *, FunctionName, InvocationType, Payload):
        assert (FunctionName, InvocationType) == (BROKER, "RequestResponse")
        event = json.loads(Payload)
        assert set(event) == {"action", "intent_id"}
        self.calls.append((event["action"], event["intent_id"]))
        self.order.append(event["action"])
        answer = self.answers[event["action"]]
        if callable(answer):
            answer = answer()
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, tuple):
            answer = raw_response({"outcome": answer[0], "reason": answer[1]})
        return answer

    def actions(self) -> list[str]:
        return [action for action, _ in self.calls]


def raw_response(body, *, status=200, **extra) -> dict:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return {"StatusCode": status, "Payload": io.BytesIO(data), **extra}


def invoke_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "SENTINEL-message"}}, "Invoke")


class Recorder:
    """Passes everything on to ``real``, noting the named calls in ``order``."""

    def __init__(self, real, order: list, names: dict[str, str]):
        self._real = real
        self._order = order
        self._names = names
        self.fail: dict[str, list] = {}

    def __getattr__(self, name):
        real = getattr(self._real, name)
        if name not in self._names:
            return real

        def call(*args, **kwargs):
            failures = self.fail.get(name)
            if failures:
                raise failures.pop(0)
            result = real(*args, **kwargs)
            self._order.append(self._names[name])
            return result

        return call


class World:
    def __init__(self):
        self.dynamodb = boto3.client("dynamodb", region_name="us-east-1")
        for name in (AUTHORITY, AUDIT, GRANTS):
            self.dynamodb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        self.kms = boto3.client("kms", region_name="us-east-1")
        self.key_id = self.kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_2048")["KeyMetadata"]["KeyId"]
        self.signer = AuthorizationSigner(kms_client=self.kms, key_id=self.key_id)
        scheduler = boto3.client("scheduler", region_name="us-east-1")
        scheduler.create_schedule_group(Name="cloud-access-bot")

        self.order: list[str] = []
        self.clock = Clock()
        self.broker = Broker(self.order)
        self.real_scheduler = scheduler
        self.scheduler = Recorder(
            scheduler, self.order, {"create_schedule": "create_schedule", "get_schedule": "read_schedule"}
        )
        self.authority = AuthorityStore(
            table_name=AUTHORITY, audit_table_name=AUDIT, region_name="us-east-1", accept_teams=True
        )
        self.real_store = TeamEntitlementStore(table_name=GRANTS, dynamodb_client=self.dynamodb)
        steps = ("reserve", "record_schedule", "mark_adding", "record_active", "record_failed", "record_unclear")
        self.store = Recorder(self.real_store, self.order, {name: name for name in (*steps, "defer", "record_refused")})

    # -- the authority's side ------------------------------------------------

    def authorize(self, intent: TeamIntent | None = None, *, generation=1, nonce="n-1", **evidence) -> TeamIntent:
        intent = intent or make_intent()
        self.authority.save_intent(intent, now=NOW)
        values = {
            "decision": {"decision": "approve"},
            "authorization": {
                "generation": generation,
                "nonce": nonce,
                "grant_deadline": (NOW + timedelta(hours=8)).isoformat(),
            },
            **evidence,
        }
        for evidence_id, payload in values.items():
            if payload is not None:
                self.authority.save_evidence(intent.intent_id, evidence_id=evidence_id, payload=payload, now=NOW)
        return intent

    def token(self, intent: TeamIntent | None = None, **changes) -> str:
        intent = intent or make_intent()
        values = {
            "schema_version": 1,
            "audience": "github-team-grant-worker",
            "action": "add_team_member",
            "request_id": intent.intent_id,
            "organization_id": ORG,
            "installation_id": "9911",
            "team_id": intent.team_id,
            "user_id": intent.identity.github_user_id,
            "grant_mode": intent.grant_mode,
            "approved_duration_hours": 4 if intent.grant_mode == TEMPORARY else None,
            "policy_version": "8",
            "operation_generation": 1,
            "nonce": "n-1",
            "issued_at": self.clock.value,
            "expires_at": self.clock.value + timedelta(seconds=120),
            **changes,
        }
        if values["grant_mode"] == PERMANENT:
            values["approved_duration_hours"] = None
        return sign_team_authorization(self.signer, TeamExecutionAuthorization(**values))

    # -- the worker ----------------------------------------------------------

    def wiring(self) -> dict:
        return {
            "authority_store": self.authority,
            "store": self.store,
            "lambda_client": self.broker,
            "broker_function_name": BROKER,
            "clock": self.clock,
            "sleep": self.clock.sleep,
        }

    def add_wiring(self) -> dict:
        return {
            **self.wiring(),
            "kms_client": self.kms,
            "key_id": self.key_id,
            "scheduler_client": self.scheduler,
            "revoke_queue_arn": QUEUE_ARN,
            "scheduler_role_arn": ROLE_ARN,
        }

    def add(self, token: str):
        return team_grant.execute_team_grant(token, **self.add_wiring())

    def verify(self, intent_id: str = "gh_one"):
        return team_grant.verify_team_grant(intent_id, **self.wiring())

    def run(self, mode=TEMPORARY, intent_id="gh_one"):
        """Authorize and deliver one request."""
        intent = self.authorize(make_intent(intent_id, mode))
        return self.add(self.token(intent))

    # -- what is stored ------------------------------------------------------

    def grant(self, grant_id=GRANT, key=KEY):
        return self.real_store.read_grant(key, grant_id)

    def current(self):
        return self.real_store.read_current(KEY)

    def rows(self) -> list:
        return sorted(self.dynamodb.scan(TableName=GRANTS)["Items"], key=repr)

    def audit_events(self) -> list[dict]:
        table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUDIT)
        return [item["event"] for item in table.scan()["Items"]]

    def schedules(self) -> list[str]:
        listed = self.real_scheduler.list_schedules(GroupName="cloud-access-bot")
        return [schedule["Name"] for schedule in listed["Schedules"]]


@pytest.fixture
def nudges(monkeypatch):
    seen: list[str] = []
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: seen.append(intent_id))
    return seen


@pytest.fixture
def world(nudges):
    with mock_aws():
        yield World()


# -- adding -------------------------------------------------------------------


def test_temporary_happy_path_order(world, nudges):
    result = world.run()

    assert result == team_grant.TeamGrantResult("active", None, "gh_one")
    assert world.order == [
        "reserve",
        "check",
        "create_schedule",
        "read_schedule",
        "record_schedule",
        "mark_adding",
        "add",
        "record_active",
    ]
    grant = world.grant()
    assert (grant.state, grant.expires_at) == ("active", NOW + timedelta(hours=4))
    assert grant.observed_absent_at is not None
    assert grant.schedule_name == "github-team-expiry-g-gh_one"
    assert nudges == ["gh_one"]


def test_the_expiry_schedule_sends_the_removal_to_the_team_revoke_queue(world):
    world.run()

    schedule = world.real_scheduler.get_schedule(Name="github-team-expiry-g-gh_one", GroupName="cloud-access-bot")
    assert schedule["ScheduleExpression"] == "at(2026-12-22T16:00:00)"
    assert schedule["ActionAfterCompletion"] == "DELETE"
    assert (schedule["Target"]["Arn"], schedule["Target"]["RoleArn"]) == (QUEUE_ARN, ROLE_ARN)
    assert json.loads(schedule["Target"]["Input"]) == {
        "schema_version": 1,
        "action": "expire_team_grant",
        "entitlement_key": KEY,
        "grant_id": GRANT,
        "expires_at": "2026-12-22T16:00:00+00:00",
    }


def test_a_real_schedule_name_fits_the_scheduler_limit():
    """Neither botocore nor moto enforces EventBridge Scheduler's 64."""
    name = team_grant.expiry_schedule_name(team_grant_id("gh_" + "a" * 32))

    assert len(name) <= 64


@pytest.mark.parametrize("failure", ["create_fails", "read_back_differs", "read_fails", "record_fails"])
def test_no_schedule_means_no_add(world, failure):
    intent = world.authorize()
    if failure == "create_fails":
        world.scheduler.fail["create_schedule"] = [invoke_error("InternalServerException")]
    elif failure == "read_fails":
        world.scheduler.fail["get_schedule"] = [ReadTimeoutError(endpoint_url="x")]
    elif failure == "record_fails":
        world.store.fail["record_schedule"] = [invoke_error("ProvisionedThroughputExceededException")]
    else:
        world.real_scheduler.create_schedule(
            Name="github-team-expiry-g-gh_one",
            GroupName="cloud-access-bot",
            ScheduleExpression="at(2027-01-01T00:00:00)",
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={"Arn": QUEUE_ARN, "RoleArn": ROLE_ARN, "Input": "{}"},
        )

    result = world.add(world.token(intent))

    assert (result.outcome, result.reason) == ("failed", "schedule_failed")
    assert world.broker.actions() == ["check"]
    grant = world.grant()
    assert (grant.state, grant.reason, grant.due_at) == ("failed", "schedule_failed", None)
    assert "busy_grant_id" not in world.current()


def test_an_expiry_already_past_is_never_added(world):
    intent = world.authorize()
    token = world.token(intent)
    world.real_store.reserve(intent=intent, hours=4, now=NOW - timedelta(hours=5))

    result = world.add(token)

    assert (result.outcome, result.reason) == ("failed", "schedule_failed")
    assert world.schedules() == []


@pytest.mark.parametrize("answer", [("refused", "team_blocked"), ("unknown", None)])
def test_a_check_that_is_not_clear_fails_the_grant(world, nudges, answer):
    world.broker.answers["check"] = answer

    result = world.run()

    reason = answer[1] or "check_unknown"
    assert (result.outcome, result.reason) == ("failed", reason)
    assert (world.grant().state, world.grant().reason) == ("failed", reason)
    assert world.broker.actions() == ["check"]
    assert world.schedules() == []
    assert nudges == ["gh_one"]


def test_permanent_creates_no_schedule(world):
    result = world.run(PERMANENT)

    assert result.outcome == "active"
    assert world.order == ["reserve", "check", "mark_adding", "add", "record_active"]
    grant = world.grant()
    assert (grant.state, grant.expires_at, grant.due_at, grant.observed_absent_at is not None) == (
        "active",
        None,
        None,
        True,
    )
    assert world.schedules() == []


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
@pytest.mark.parametrize(
    "answer",
    [
        ("unknown", None),
        ReadTimeoutError(endpoint_url="x"),
        ConnectionClosedError(endpoint_url="x"),
        invoke_error("ServiceException"),
        # Either can come after the request went out.
        SSLError(endpoint_url="x", error="eof"),
        ProxyConnectionError(proxy_url="x", error="reset"),
    ],
    ids=["unknown", "timeout", "dropped", "service_error", "tls", "proxy"],
)
def test_unknown_add(world, nudges, mode, answer):
    world.broker.answers["add"] = answer

    result = world.run(mode)

    assert result.outcome == "pending"
    grant = world.grant()
    assert (grant.state, grant.due_at) == ("adding", NOW + timedelta(seconds=180))
    assert world.current()["busy_grant_id"] == GRANT
    assert world.broker.actions() == ["check", "add"]
    assert nudges == []


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
@pytest.mark.parametrize(
    ("answer", "reason"),
    [(("not_sent", "github_unavailable"), "github_unavailable")]
    + [
        (invoke_error(code), "broker_invoke_refused")
        for code in (
            "TooManyRequestsException",
            "AccessDeniedException",
            "ResourceNotFoundException",
            "ResourceConflictException",
        )
    ]
    # The function was never reached.
    + [
        (ConnectTimeoutError(endpoint_url="x"), "broker_unreachable"),
        (EndpointConnectionError(endpoint_url="x"), "broker_unreachable"),
    ],
    ids=["broker", "throttled", "denied", "missing", "not_ready", "connect_timeout", "no_endpoint"],
)
def test_not_sent_is_failed_at_once(world, mode, answer, reason):
    world.broker.answers["add"] = answer

    result = world.run(mode)

    assert (result.outcome, result.reason) == ("failed", reason)
    grant = world.grant()
    assert (grant.state, grant.reason, grant.due_at) == ("failed", reason, None)
    assert "busy_grant_id" not in world.current()
    # A person who is added by hand afterwards is never removed.
    with pytest.raises(TeamStateConflict) as refusal:
        world.real_store.begin_removal(KEY, GRANT, reason="x", early=True, now=NOW + timedelta(days=1))
    assert refusal.value.reason == ("already_finished" if mode == TEMPORARY else "permanent")


ADD_OUTCOMES = [
    # outcome, temporary (state, result), permanent (state, result)
    ("added", ("active", "active"), ("active", "active")),
    ("refused", ("failed", "failed"), ("failed", "failed")),
    ("not_sent", ("failed", "failed"), ("failed", "failed")),
    ("rejected", ("failed", "failed"), ("failed", "failed")),
    ("invitation_cancelled", ("failed", "failed"), ("failed", "failed")),
    ("invitation_open", ("adding", "pending"), ("unclear", "failed")),
    ("unknown", ("adding", "pending"), ("adding", "pending")),
]


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
@pytest.mark.parametrize(("outcome", "temporary", "permanent"), ADD_OUTCOMES)
def test_each_add_outcome(world, caplog, outcome, temporary, permanent, mode):
    world.broker.answers["add"] = (outcome, None if outcome == "added" else "some_reason")
    state, result_outcome = temporary if mode == TEMPORARY else permanent

    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = world.run(mode)

    assert (world.grant().state, result.outcome) == (state, result_outcome)
    if outcome == "invitation_open" and mode == TEMPORARY:
        assert result.reason == "some_reason"  # never put down as unclear
    assert ("github_jit.team_grant.invitation_detected" in caplog.text) == outcome.startswith("invitation_")
    assert ("github_jit.team_grant.unclear" in caplog.text) == (state == "unclear")
    [event] = world.audit_events()
    assert (event["event"], event["outcome"], event["grant_id"]) == ("github_jit.team_add", outcome, GRANT)
    assert EMAIL not in json.dumps(event, default=str)
    assert EMAIL not in caplog.text


@pytest.mark.parametrize(
    "answer",
    [
        raw_response({"outcome": "added", "reason": None, "token": "ghs_SENTINEL"}),
        raw_response({"outcome": "added"}),
        raw_response({"outcome": "clear", "reason": None}),
        raw_response({"outcome": ["added"], "reason": None}),
        raw_response({"outcome": "added", "reason": 3}),
        raw_response(["added", None]),
        raw_response(b"ghs_SENTINEL not json"),
        raw_response({"outcome": "added", "reason": None}, FunctionError="Unhandled"),
        raw_response({"outcome": "added", "reason": None}, status=500),
        {},
    ],
    ids=[
        "extra_key",
        "missing_key",
        "other_actions_outcome",
        "outcome_not_a_string",
        "reason_not_a_string",
        "not_an_object",
        "not_json",
        "function_error",
        "bad_status",
        "empty",
    ],
)
def test_an_add_answer_that_cannot_be_trusted_is_no_answer(world, caplog, answer):
    world.broker.answers["add"] = answer

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        result = world.run()

    assert (result.outcome, world.grant().state) == ("pending", "adding")
    assert "SENTINEL" not in caplog.text


@pytest.mark.parametrize(
    "answer",
    [
        raw_response({"outcome": "added", "reason": None}),
        raw_response(b"not json"),
        ReadTimeoutError(endpoint_url="x"),
        invoke_error("TooManyRequestsException"),
    ],
    ids=["wrong_outcome", "not_json", "timeout", "throttled"],
)
def test_no_check_answer_fails_the_grant(world, answer):
    world.broker.answers["check"] = answer

    result = world.run()

    assert (result.outcome, result.reason) == ("failed", "broker_no_answer")
    assert world.grant().state == "failed"
    assert world.broker.actions() == ["check"]


def test_a_free_text_reason_reaches_no_log_line(world, caplog):
    world.broker.answers["add"] = ("refused", "ghs_SENTINEL leaked text")

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        result = world.run()

    assert (result.outcome, result.reason) == ("failed", "unrecognised_reason")
    assert "SENTINEL" not in caplog.text


@pytest.mark.parametrize(
    "conflict",
    [invoke_error("TransactionConflict"), invoke_error("ThrottlingException"), ReadTimeoutError(endpoint_url="x")],
    ids=["conflict", "throttle", "read_timeout"],
)
def test_record_active_is_tried_again(world, conflict):
    world.store.fail["record_active"] = [conflict, conflict]

    result = world.run()

    assert result.outcome == "active"
    assert world.grant().state == "active"
    assert world.broker.actions() == ["check", "add"]
    assert len(world.clock.slept) == 2


def test_record_active_that_always_fails_leaves_the_grant_adding(world):
    world.store.fail["record_active"] = [invoke_error("TransactionConflict") for _ in range(10)]

    result = world.run()

    assert (result.outcome, result.reason) == ("pending", "record_active_failed")
    assert world.grant().state == "adding"
    assert len(world.store.fail["record_active"]) == 10 - 4
    assert sum(world.clock.slept) <= 2
    assert world.broker.actions() == ["check", "add"]


@pytest.mark.parametrize(
    "errors",
    [
        [invoke_error("TransactionConflict"), invoke_error("ThrottlingException")],
        [ReadTimeoutError(endpoint_url="x"), ConnectionClosedError(endpoint_url="x")],
    ],
    ids=["aws_error", "read_timeout"],
)
@pytest.mark.parametrize("outcome", ["refused", "not_sent", "rejected", "invitation_cancelled"])
def test_a_failed_add_is_recorded_despite_a_transient_error(world, outcome, errors):
    """A temporary row left ``adding`` would be cleaned up, which removes a
    person who had joined by hand."""
    world.broker.answers["add"] = (outcome, "already_direct_member")
    world.store.fail["record_failed"] = list(errors)

    result = world.run()

    assert (result.outcome, result.reason) == ("failed", "already_direct_member")
    assert world.grant().state == "failed"
    assert len(world.clock.slept) == 2
    assert world.broker.actions() == ["check", "add"]


def test_a_failed_add_that_cannot_be_recorded_stays_adding(world, nudges):
    world.broker.answers["add"] = ("refused", "already_direct_member")
    world.store.fail["record_failed"] = [invoke_error("TransactionConflict") for _ in range(10)]

    result = world.run()

    assert (result.outcome, result.reason) == ("pending", "record_failed_failed")
    assert world.grant().state == "adding"
    assert len(world.store.fail["record_failed"]) == 10 - 4
    assert sum(world.clock.slept) <= 2
    assert nudges == []


@pytest.mark.parametrize("step", ["record_active", "add"])
def test_a_failed_audit_write_changes_nothing(world, monkeypatch, step):
    def broken(**kwargs):
        raise invoke_error("ProvisionedThroughputExceededException")

    monkeypatch.setattr(world.authority, "append_audit_event", broken)

    assert world.run().outcome == "active"


def test_a_delivery_that_fell_behind_changes_nothing(world):
    def overtaken():
        world.real_store.record_schedule(KEY, GRANT, schedule_name="s", now=NOW)
        world.real_store.mark_adding(KEY, GRANT, observed_absent=True, now=NOW)
        return "refused", "wrong_state"

    world.broker.answers["check"] = overtaken

    result = world.run()

    assert result.outcome == "pending"
    assert world.grant().state == "adding"
    assert world.current()["busy_grant_id"] == GRANT
    assert world.broker.actions() == ["check"]


def test_a_redelivered_reserved_row_continues_from_check(world):
    """The first delivery stopped after the schedule was made: nothing has been
    sent to GitHub, and the identical schedule is accepted."""
    intent = world.authorize()
    token = world.token(intent)
    world.store.fail["mark_adding"] = [invoke_error("InternalServerError")]
    with pytest.raises(ClientError):
        world.add(token)
    assert (world.grant().state, len(world.schedules())) == ("reserved", 1)
    world.clock.value = NOW + timedelta(seconds=30)

    result = world.add(token)

    assert result.outcome == "active"
    assert world.grant().expires_at == NOW + timedelta(hours=4)
    assert world.broker.actions() == ["check", "check", "add"]


@pytest.mark.parametrize("elapsed", [timedelta(seconds=30), timedelta(minutes=10)], ids=["soon", "later"])
def test_a_reserved_row_longer_than_the_new_approval_is_failed(world, nudges, elapsed):
    """The rules were tightened between the two deliveries."""
    intent = world.authorize()
    world.real_store.reserve(intent=intent, hours=4, now=NOW)
    world.clock.value = NOW + elapsed

    result = world.add(world.token(intent, approved_duration_hours=1))

    assert (result.outcome, result.reason) == ("failed", "approval_shortened")
    grant = world.grant()
    assert (grant.state, grant.reason) == ("failed", "approval_shortened")
    assert "busy_grant_id" not in world.current()
    assert world.broker.calls == []
    assert world.schedules() == []
    assert nudges == ["gh_one"]


@pytest.mark.parametrize(
    "elapsed", [timedelta(0), timedelta(seconds=30), timedelta(minutes=10)], ids=["at_once", "soon", "later"]
)
def test_a_reserved_row_with_the_same_approval_continues(world, elapsed):
    intent = world.authorize()
    world.real_store.reserve(intent=intent, hours=4, now=NOW)
    world.clock.value = NOW + elapsed

    result = world.add(world.token(intent))

    assert result.outcome == "active"
    assert world.grant().expires_at == NOW + timedelta(hours=4)


def test_a_reserved_permanent_row_has_no_approval_to_outlast(world):
    intent = world.authorize(make_intent(mode=PERMANENT))
    world.real_store.reserve(intent=intent, hours=None, now=NOW)
    world.clock.value = NOW + timedelta(minutes=10)

    assert world.add(world.token(intent)).outcome == "active"


@pytest.mark.parametrize("state", ["adding", "active", "failed"])
def test_a_redelivered_add_never_calls_github_twice(world, state):
    intent = world.authorize()
    token = world.token(intent)
    if state == "adding":
        world.broker.answers["add"] = ("unknown", None)
    if state == "failed":
        world.broker.answers["add"] = ("refused", "team_blocked")
    world.add(token)
    assert world.grant().state == state
    before, calls = world.rows(), list(world.broker.calls)

    result = world.add(token)

    assert result.outcome == "pending"
    assert (world.rows(), world.broker.calls) == (before, calls)


def test_two_temporary_requests_approved_back_to_back(world, nudges):
    world.run(intent_id="gh_one")
    first, slot = world.grant(), world.current()
    world.broker.calls.clear()
    nudges.clear()

    result = world.run(intent_id="gh_two")

    assert (result.outcome, result.reason) == ("failed", "temporary_active")
    second = world.grant(team_grant_id("gh_two"))
    assert (second.state, second.reason) == ("failed", "temporary_active")
    assert world.broker.calls == []
    assert nudges == ["gh_two"]
    assert (world.grant(), world.current()) == (first, slot)


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
def test_an_add_already_running_is_left_to_be_sent_again(world, mode):
    world.broker.answers["add"] = ("unknown", None)
    world.run(intent_id="gh_one")
    world.broker.calls.clear()

    result = world.run(mode, intent_id="gh_two")

    assert (result.outcome, result.reason) == ("pending", "add_running")
    assert world.broker.calls == []
    assert world.grant(team_grant_id("gh_two")) is None


def test_permanent_over_temporary(world):
    world.run()
    world.broker.calls.clear()

    result = world.run(PERMANENT, intent_id="gh_two")

    assert result.outcome == "active"
    assert world.broker.actions() == ["check", "add"]
    assert world.grant().state == "superseded"
    permanent = world.grant(team_grant_id("gh_two"))
    assert (permanent.state, permanent.observed_absent_at) == ("active", None)


def test_permanent_waits_for_a_running_removal(world):
    world.run()
    later = NOW + timedelta(hours=5)
    world.real_store.begin_removal(KEY, GRANT, reason="x", early=False, now=later)
    intent = world.authorize(make_intent("gh_two", PERMANENT))
    world.clock.value = later
    world.broker.calls.clear()
    token = world.token(intent)

    result = world.add(token)

    assert (result.outcome, result.reason) == ("pending", "removal_running")
    assert world.broker.calls == []

    world.real_store.record_ended(KEY, GRANT, reason="removed", now=later)
    result = world.add(token)

    assert result.outcome == "active"
    assert world.broker.actions() == ["check", "add"]


# -- the envelope -------------------------------------------------------------


def _refused_without_a_trace(world, token) -> str:
    result = world.add(token)
    assert result.outcome == "refused"
    assert world.rows() == []
    assert world.broker.calls == []
    assert world.schedules() == []
    assert world.audit_events() == []
    return result.reason


def test_a_kms_outage_writes_nothing(world, monkeypatch):
    intent = world.authorize()

    def outage(**kwargs):
        raise invoke_error("KMSInternalException")

    with monkeypatch.context() as patched:
        patched.setattr(world.kms, "verify", outage)
        assert _refused_without_a_trace(world, world.token(intent)) == "invalid_signature"

    assert world.add(world.token(intent)).outcome == "active"


def test_an_expired_envelope_is_refused(world):
    intent = world.authorize()
    token = world.token(intent)
    world.clock.value = NOW + timedelta(seconds=120)

    assert _refused_without_a_trace(world, token) == "authorization_expired"


def test_a_repository_envelope_is_refused(world):
    world.authorize()
    token = world.signer.sign(
        {
            "schema_version": 1,
            "audience": "github-grant-worker",
            "action": "grant_repository_access",
            "request_id": "gh_one",
            "organization_id": ORG,
            "installation_id": "9911",
            "repository_id": "7",
            "user_id": "42",
            "role": "read",
            "approved_duration_hours": 4,
            "policy_version": "8",
            "operation_generation": 1,
            "nonce": "n-1",
            "issued_at": int(NOW.timestamp()),
            "expires_at": int((NOW + timedelta(seconds=120)).timestamp()),
        }
    )

    _refused_without_a_trace(world, token)


@pytest.mark.parametrize(
    ("evidence", "reason"),
    [
        ({"cancellation": {"reason": "denied"}}, "intent_cancelled"),
        ({"decision": {"decision": "deny"}}, "not_approved"),
        ({"decision": None}, "not_approved"),
        ({"authorization": None}, "no_authorization_issued"),
        ({"authorization": {"generation": 2, "nonce": "n-1", "grant_deadline": "2027-01-01T00:00:00+00:00"}},
         "authorization_superseded"),
        ({"authorization": {"generation": 1, "nonce": "n-2", "grant_deadline": "2027-01-01T00:00:00+00:00"}},
         "authorization_superseded"),
        ({"authorization": {"generation": 1, "nonce": "n-1"}}, "no_grant_deadline"),
        ({"authorization": {"generation": 1, "nonce": "n-1", "grant_deadline": "2026-12-22T12:00:00+00:00"}},
         "grant_deadline_passed"),
    ],
    ids=[
        "cancel_evidence",
        "denied",
        "undecided",
        "never_authorized",
        "old_generation",
        "old_nonce",
        "no_deadline",
        "deadline_passed",
    ],
)  # fmt: skip
def test_stored_state_that_refuses(world, evidence, reason):
    intent = world.authorize(**evidence)

    assert _refused_without_a_trace(world, world.token(intent)) == reason


def test_a_cancelled_intent_is_refused(world):
    intent = world.authorize()
    world.authority.cancel_intent(intent.intent_id, reason="x", now=NOW)

    assert _refused_without_a_trace(world, world.token(intent)) == "intent_cancelled"


def test_an_unknown_intent_is_refused(world):
    assert _refused_without_a_trace(world, world.token()) == "unknown_intent"


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("request_id", None),
        ("team_id", {"team_id": "8"}),
        ("user_id", {"user_id": "43"}),
        ("grant_mode", {"grant_mode": PERMANENT}),
    ],
)
def test_changed_request_fields_are_refused(world, field, change):
    intent = world.authorize()
    if change is None:  # the stored row names another request
        world.dynamodb.update_item(
            TableName=AUTHORITY,
            Key={"pk": {"S": "INTENT#gh_one"}, "sk": {"S": "INTENT"}},
            UpdateExpression="SET intent_id = :other",
            ExpressionAttributeValues={":other": {"S": "gh_other"}},
        )

    assert _refused_without_a_trace(world, world.token(intent, **(change or {}))) == "request_mismatch"


def _stored_repository_request(world) -> None:
    intent = GrantIntent(
        intent_id="gh_one",
        identity=IDENTITY,
        actor_id="U1",
        organization_id=ORG,
        repository_id="7",
        role="read",
        requested_duration_hours=4,
        justification="need it",
        requested_at=NOW,
    )
    world.authority.save_intent(intent, now=NOW)


def test_a_team_envelope_for_a_repository_request_is_refused(world):
    _stored_repository_request(world)

    assert _refused_without_a_trace(world, world.token()) == "wrong_target"


def test_verifying_a_repository_request_is_refused(world):
    _stored_repository_request(world)

    result = world.verify()

    assert (result.outcome, result.reason) == ("refused", "wrong_target")
    assert world.broker.calls == []
    assert world.rows() == []


# -- verifying ----------------------------------------------------------------

DUE = NOW + timedelta(seconds=180)


def _unconfirmed(world, mode=PERMANENT):
    """A grant whose add got no answer, at its due time."""
    world.broker.answers["add"] = ("unknown", None)
    world.run(mode)
    world.broker.calls.clear()
    world.clock.value = DUE


def _reads(world, count: int):
    """``count`` verifications, each at the due time the last one set."""
    result = None
    for _ in range(count):
        world.clock.value = world.grant().due_at
        result = world.verify()
    return result


@pytest.mark.parametrize("cancel_at", ["before", "during", "evidence", "none"])
def test_lost_promotion_answer_cannot_supersede_temporary_membership(world, cancel_at):
    world.run()
    world.broker.answers["add"] = ("unknown", None)
    world.run(PERMANENT, intent_id="gh_two")
    grant_id = team_grant_id("gh_two")
    world.clock.value = world.grant(grant_id).due_at

    def cancel():
        world.authority.cancel_intent("gh_two", reason="withdrawn", now=world.clock())

    def verify():
        if cancel_at == "during":
            cancel()
        return "member", None

    if cancel_at == "before":
        cancel()
    elif cancel_at == "evidence":
        world.authority.save_evidence(
            "gh_two", evidence_id="cancellation", payload={"reason": "denied"}, now=world.clock()
        )
    world.broker.answers["verify"] = verify
    result = world.verify("gh_two")
    assert result.outcome == "failed"
    assert result.reason == ("unclear" if cancel_at == "none" else "intent_cancelled")
    assert world.verify("gh_two").reason == "nothing_to_verify"
    assert world.grant().state == "active"
    assert world.current()["temporary_grant_id"] == GRANT
    assert "permanent_grant_id" not in world.current()
    assert "busy_grant_id" not in world.current()
    world.real_store.begin_removal(KEY, GRANT, reason="expiry", early=False, now=world.grant().expires_at)


def test_promotion_write_retry_rechecks_cancellation(world, monkeypatch):
    world.run()
    world.store.fail["record_active"] = [ReadTimeoutError(endpoint_url="x")]

    def cancel(_delay):
        world.authority.cancel_intent("gh_two", reason="withdrawn", now=world.clock())

    monkeypatch.setattr(world.clock, "sleep", cancel)
    result = world.run(PERMANENT, intent_id="gh_two")
    assert result.reason == "intent_cancelled"
    world.clock.value = world.grant(team_grant_id("gh_two")).due_at
    assert world.verify("gh_two").reason == "intent_cancelled"
    assert world.grant().state == "active"
    assert world.current()["temporary_grant_id"] == GRANT


def test_verify_member(world, nudges):
    _unconfirmed(world)

    result = world.verify()

    assert result == team_grant.TeamGrantResult("active", None, "gh_one")
    assert world.grant().state == "active"
    assert nudges == ["gh_one"]


def test_verify_outcomes_unknown_is_unclear_on_the_twelfth_read(world, caplog):
    _unconfirmed(world)
    world.broker.answers["verify"] = ("unknown", "github_unavailable")

    result = _reads(world, 11)

    assert result.outcome == "pending"
    grant = world.grant()
    assert (grant.state, grant.attempts, grant.reason) == ("adding", 11, None)
    assert grant.due_at == world.clock.value + timedelta(minutes=5)

    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _reads(world, 1)

    assert (result.outcome, result.reason) == ("failed", "unclear")
    assert world.grant().state == "unclear"
    assert "busy_grant_id" not in world.current()
    assert "github_jit.team_grant.unclear" in caplog.text
    assert len(world.broker.calls) == 12


def test_unclear_names_the_temporary_grant_that_still_ends(world, caplog):
    world.run()
    world.broker.answers["add"] = ("invitation_open", "invitation_pending")

    with caplog.at_level(logging.INFO, logger=LOGGER):
        world.run(PERMANENT, intent_id="gh_two")

    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith("github_jit.team_grant.unclear")]
    assert f"temporary_grant_id={GRANT}" in line
    assert "temporary_expires_at=2026-12-22T16:00:00+00:00" in line


class Killed(BaseException):
    """The function dies: nothing catches it."""


def _unclear_on(world, path: str):
    """Arrange a permanent add over a temporary grant that will end ``unclear``,
    and answer the step that ends it."""
    world.run()
    if path == "add":
        world.broker.answers["add"] = ("invitation_open", "invitation_pending")
        return lambda: world.run(PERMANENT, intent_id="gh_two")
    world.broker.answers.update(add=("unknown", None), verify=("unknown", "github_unavailable"))
    world.run(PERMANENT, intent_id="gh_two")
    for _ in range(11):
        world.clock.value = world.grant(team_grant_id("gh_two")).due_at
        world.verify("gh_two")
    world.clock.value = world.grant(team_grant_id("gh_two")).due_at
    return lambda: world.verify("gh_two")


@pytest.mark.parametrize("path", ["add", "verify"])
def test_the_unclear_alert_is_logged_before_the_row_is_written(world, caplog, path):
    step = _unclear_on(world, path)
    world.store.fail["record_unclear"] = [Killed()]

    with caplog.at_level(logging.INFO, logger=LOGGER):
        with pytest.raises(Killed):
            step()

    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith("github_jit.team_grant.unclear")]
    assert line == (
        f"github_jit.team_grant.unclear intent_id=gh_two grant_id={team_grant_id('gh_two')} "
        f"temporary_grant_id={GRANT} temporary_expires_at=2026-12-22T16:00:00+00:00"
    )
    assert world.grant(team_grant_id("gh_two")).state == "adding"


@pytest.mark.parametrize("path", ["add", "verify"])
def test_an_unclear_write_that_is_overtaken_stays_pending(world, path):
    step = _unclear_on(world, path)
    world.store.fail["record_unclear"] = [TeamStateConflict("contention")]

    result = step()

    assert (result.outcome, result.reason) == ("pending", "contention")


def test_one_absent_read_does_not_fail_a_grant(world):
    _unconfirmed(world)
    world.broker.answers["verify"] = ("absent", None)

    assert world.verify().outcome == "pending"
    grant = world.grant()
    assert (grant.state, grant.reason, grant.due_at) == ("adding", "absent_once", DUE + timedelta(minutes=5))

    world.clock.value = grant.due_at - timedelta(seconds=1)
    assert world.verify().outcome == "pending"
    assert len(world.broker.calls) == 1

    world.clock.value = grant.due_at
    result = world.verify()

    assert (result.outcome, result.reason) == ("failed", "absent")
    assert (world.grant().state, world.grant().reason) == ("failed", "absent")
    assert "busy_grant_id" not in world.current()


def test_absent_on_the_twelfth_read_still_waits_for_a_second(world):
    _unconfirmed(world)
    world.broker.answers["verify"] = ("unknown", None)
    _reads(world, 11)
    world.broker.answers["verify"] = ("absent", None)

    _reads(world, 1)

    assert (world.grant().state, world.grant().reason) == ("adding", "absent_once")


def test_absent_after_unknown_is_still_the_first(world):
    _unconfirmed(world)
    world.broker.answers["verify"] = ("unknown", None)
    _reads(world, 1)
    world.broker.answers["verify"] = ("absent", None)

    assert _reads(world, 1).outcome == "pending"
    assert world.grant().state == "adding"
    assert _reads(world, 1).outcome == "failed"


def test_an_unknown_between_two_absent_reads_keeps_the_first(world):
    _unconfirmed(world)
    for answer in ("absent", "unknown", "absent"):
        world.broker.answers["verify"] = (answer, None)
        result = _reads(world, 1)

    assert result.outcome == "failed"


def test_no_verify_answer_counts_as_unknown(world):
    _unconfirmed(world)
    world.broker.answers["verify"] = invoke_error("TooManyRequestsException")

    assert world.verify().outcome == "pending"
    assert (world.grant().state, world.grant().attempts) == ("adding", 1)


def test_a_crash_between_the_reads_keeps_the_wait(world):
    _unconfirmed(world)
    world.broker.answers["verify"] = ("absent", None)
    before = world.rows()
    world.store.fail["defer"] = [invoke_error("InternalServerError")]

    with pytest.raises(ClientError):
        world.verify()

    assert world.rows() == before
    assert world.verify().outcome == "pending"
    assert world.grant().reason == "absent_once"
    # The message is delivered again after a crash right after ``defer``.
    calls = len(world.broker.calls)
    assert world.verify().outcome == "pending"
    assert len(world.broker.calls) == calls


def test_the_wait_starts_after_the_answer(world):
    _unconfirmed(world)

    def slow():
        world.clock.value += timedelta(seconds=40, microseconds=1)
        return "absent", None

    world.broker.answers["verify"] = slow

    world.verify()

    assert world.grant().due_at >= world.clock.value + timedelta(minutes=5)


def test_verify_before_the_due_time_asks_nothing(world):
    _unconfirmed(world)
    world.clock.value = DUE - timedelta(seconds=1)

    assert world.verify().outcome == "pending"
    assert world.broker.calls == []


@pytest.mark.parametrize("state", ["reserved", "active", "missing"])
def test_verify_of_a_row_that_is_not_adding_asks_nothing(world, state):
    intent = world.authorize(make_intent(mode=PERMANENT))
    if state != "missing":
        world.real_store.reserve(intent=intent, hours=None, now=NOW)
    if state == "active":
        world.real_store.mark_adding(KEY, GRANT, observed_absent=True, now=NOW)
        world.real_store.record_active(KEY, GRANT, now=NOW)
    before = world.rows()
    world.clock.value = NOW + timedelta(days=1)

    assert world.verify().outcome == "pending"
    assert (world.broker.calls, world.rows()) == ([], before)


@pytest.mark.parametrize("state", ["reserved", "adding", "active", "failed", "unclear", "superseded", "missing"])
def test_verify_of_a_finished_row_nudges_again(world, nudges, state):
    """A nudge lost after the write is made up by the next verification."""
    intent = world.authorize(make_intent(mode=PERMANENT))
    if state != "missing":
        world.real_store.reserve(intent=intent, hours=None, now=NOW)
        world.dynamodb.update_item(
            TableName=GRANTS,
            Key={"pk": {"S": KEY}, "sk": {"S": "GRANT#" + GRANT}},
            UpdateExpression="SET #s = :s, intent_id = :i",
            ExpressionAttributeNames={"#s": "state"},
            ExpressionAttributeValues={":s": {"S": state}, ":i": {"S": "gh_stored"}},
        )
    before = world.rows()

    result = world.verify()

    reason = "not_due" if state == "adding" else "nothing_to_verify"
    assert result == team_grant.TeamGrantResult("pending", reason, "gh_one")
    assert nudges == (["gh_stored"] if state in ("active", "failed") else [])
    assert (world.broker.calls, world.rows()) == ([], before)


def test_a_temporary_grant_is_left_to_cleanup(world):
    """Its due time is what the removal waits on; verifying must not move it."""
    _unconfirmed(world, TEMPORARY)
    before = world.rows()

    assert world.verify().outcome == "pending"
    assert (world.broker.calls, world.rows()) == ([], before)


def test_verify_of_an_unknown_intent_is_refused(world):
    result = world.verify("gh_nobody")

    assert (result.outcome, result.reason) == ("refused", "unknown_intent")
    assert world.broker.calls == []


def test_a_verification_that_fell_behind_changes_nothing(world):
    _unconfirmed(world)

    def overtaken():
        world.real_store.record_unclear(KEY, GRANT, now=DUE)
        return "absent", None

    world.broker.answers["verify"] = overtaken

    assert world.verify().outcome == "pending"
    assert world.grant().state == "unclear"


# -- the worker holds no GitHub client ----------------------------------------


@pytest.mark.parametrize("module", ["github_jit/team_grant.py", "app_github_team_grant.py"])
def test_the_worker_has_no_github_client(module):
    imported: set[str] = set()
    for node in ast.walk(ast.parse((ROOT / "src" / module).read_text())):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    assert any(name.startswith("src.github_jit") for name in imported), "the scan has gone blind"
    leaves = {name.rsplit(".", 1)[-1] for name in imported}
    assert not leaves & {"client", "broker", "team_client", "team_broker"}, imported


def test_the_result_is_a_value():
    assert dataclasses.is_dataclass(team_grant.TeamGrantResult)


# -- a write that lands and then answers with an error -------------------------


def _landing(world, monkeypatch, name: str, error: BaseException, *, then=None) -> None:
    """The next ``name`` write is made, and then raises ``error``."""
    real = getattr(world.real_store, name)
    errors = [error]

    def write(*args, **kwargs):
        result = real(*args, **kwargs)
        if errors:
            if then is not None:
                then()
            raise errors.pop()
        return result

    monkeypatch.setattr(world.real_store, name, write)


def _absent_read_once(world) -> None:
    """The next verification may fail the grant."""
    _unconfirmed(world)
    world.broker.answers["verify"] = ("absent", None)
    world.verify()
    world.broker.calls.clear()
    world.clock.value = world.grant().due_at


def _deliver(world, path: str, monkeypatch, name: str, error: BaseException, *, then=None):
    """Reach the write that ends a grant on ``path``, with ``name`` landing."""
    if path == "add":
        if name == "record_failed":
            world.broker.answers["add"] = ("refused", "team_blocked")
        _landing(world, monkeypatch, name, error, then=then)
        return world.run()
    if name == "record_failed":
        _absent_read_once(world)
    else:
        _unconfirmed(world)
    _landing(world, monkeypatch, name, error, then=then)
    return world.verify()


WRITES = [
    ("add", "record_active", "active", None),
    ("verify", "record_active", "active", None),
    ("add", "record_failed", "failed", "team_blocked"),
    ("verify", "record_failed", "failed", "absent"),
]
WRITE_IDS = ["add_active", "verify_active", "add_failed", "verify_failed"]


@pytest.mark.parametrize(("path", "name", "outcome", "reason"), WRITES, ids=WRITE_IDS)
def test_a_write_that_landed_without_an_answer_is_reported(world, nudges, monkeypatch, path, name, outcome, reason):
    result = _deliver(world, path, monkeypatch, name, ReadTimeoutError(endpoint_url="x"))

    assert result == team_grant.TeamGrantResult(outcome, reason, "gh_one")
    assert world.grant().state == outcome
    assert nudges == ["gh_one"]
    assert world.broker.actions() == (["check", "add"] if path == "add" else ["verify"])


@pytest.mark.parametrize(("path", "name", "outcome", "reason"), WRITES, ids=WRITE_IDS)
def test_a_conflict_on_the_first_attempt_is_somebody_elses(world, nudges, monkeypatch, path, name, outcome, reason):
    result = _deliver(world, path, monkeypatch, name, TeamStateConflict("wrong_state"))

    assert (result.outcome, result.reason) == ("pending", "wrong_state")
    assert nudges == []


@pytest.mark.parametrize(("path", "name", "outcome", "reason"), WRITES, ids=WRITE_IDS)
def test_a_landed_write_that_cannot_be_read_back_stays_pending(world, nudges, monkeypatch, path, name, outcome, reason):
    def unreadable():
        def broken(*args, **kwargs):
            raise ReadTimeoutError(endpoint_url="x")

        monkeypatch.setattr(world.real_store, "read_grant", broken)

    result = _deliver(world, path, monkeypatch, name, ReadTimeoutError(endpoint_url="x"), then=unreadable)

    assert (result.outcome, result.reason) == ("pending", "wrong_state")
    assert nudges == []


@pytest.mark.parametrize("name", ["record_active", "record_failed"])
def test_a_conflict_over_another_state_stays_pending(world, nudges, name):
    if name == "record_failed":
        world.broker.answers["add"] = ("refused", "team_blocked")
    world.store.fail[name] = [ReadTimeoutError(endpoint_url="x"), TeamStateConflict("wrong_state")]

    result = world.run()

    assert (result.outcome, result.reason) == ("pending", "wrong_state")
    assert world.grant().state == "adding"
    assert nudges == []


def test_an_absent_grant_that_cannot_be_failed_is_left_to_the_queue(world, nudges):
    _absent_read_once(world)
    world.store.fail["record_failed"] = [invoke_error("TransactionConflict") for _ in range(10)]

    with pytest.raises(ClientError):
        world.verify()

    assert world.grant().state == "adding"
    assert len(world.store.fail["record_failed"]) == 10 - 4
    assert nudges == []


# -- clocks that differ --------------------------------------------------------


@pytest.mark.parametrize(
    "behind", [timedelta(milliseconds=1), timedelta(seconds=1), timedelta(seconds=59)], ids=["1ms", "1s", "59s"]
)
def test_a_reading_clock_behind_does_not_shorten_an_approval(world, behind):
    intent = world.authorize()
    world.real_store.reserve(intent=intent, hours=4, now=NOW)
    world.clock.value = NOW - behind

    assert world.add(world.token(intent)).outcome == "active"


@pytest.mark.parametrize("behind", [timedelta(0), timedelta(seconds=59)], ids=["at_once", "59s"])
def test_one_hour_less_is_still_shorter_on_a_clock_behind(world, behind):
    intent = world.authorize()
    world.real_store.reserve(intent=intent, hours=4, now=NOW)
    world.clock.value = NOW - behind

    result = world.add(world.token(intent, approved_duration_hours=3))

    assert (result.outcome, result.reason) == ("failed", "approval_shortened")
