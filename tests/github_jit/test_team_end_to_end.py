"""A team request from creation to its end, over the real modules on moto.

Faked: GitHub's HTTP side, Slack's gateway (a recording WebClient behind the
real ``SlackGateway``), delivery between the Lambdas (``boto3.client("lambda")``
and the SQS event source call the real handlers) and EventBridge Scheduler's
firing (moto holds the schedule; the test delivers its input when it is due).

Also stood in: the clock (one controlled value, years from any run date), the
SCIM group read (``tests/conftest.py``), the requester's linked GitHub identity
at creation, and the gateway of the Submit click, so only the Approve click's
message coordinate is checked.

Not covered here, and where it is:

- The Slack form's submit path, ``handle_github_team_submission``: this file
  calls ``dispatch_submission`` instead.
  ``tests/security/test_team_modal_flow.py``.
- Automatic approval: ``tests/github_jit/test_team_policy_evaluation.py`` and
  ``tests/github_jit/test_app_authority_teams.py``.
- Denial and approval expiry: ``tests/security/test_team_boundary_wiring.py``.
- Offboarding: ``tests/services/test_scim_deprovision_teams.py``.
"""

from __future__ import annotations

import collections
import dataclasses
import io
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import boto3
import pytest
from moto import mock_aws

import src.app_identity_boundary as boundary
from src import (
    app_github_authority,
    app_github_reconcile,
    app_github_team_broker,
    app_github_team_grant,
    app_github_team_revoke,
)
from src.core import kill_switches
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit import followup_nudge, inputs, team_authority
from src.github_jit.client import GitHubApiClient
from src.github_jit.team_broker import ADD_PERMISSIONS
from src.github_jit.team_catalog import read_team_snapshot
from src.github_jit.team_models import PERMANENT, TEMPORARY, team_grant_id
from src.security import decision_dispatch, evidence, submission_dispatch
from src.security.deadline import Deadline
from src.security.policy_authority import AUTO_APPROVE_KEY, DURATION_CATALOG_PREFIX, RULESET_KEY
from src.security.slack_gateway import SlackGateway
from src.services.dynamo import reset_dynamodb
from tests.github_jit import test_app_authority_teams as authority_harness
from tests.github_jit.test_broker import (
    _secret_payload,
    rsa_key,  # noqa: F401 -- fixture
)
from tests.github_jit.test_client import http_error, json_response
from tests.github_jit.test_team_broker import APP_ID, TOKEN, FakeGitHub, invitation
from tests.github_jit.test_team_catalog import FakeGitHub as CatalogGitHub
from tests.github_jit.test_team_catalog import run as sync_team_list
from tests.github_jit.test_team_catalog import standard_members, standard_teams, team_row
from tests.github_jit.test_team_grant import EMAIL, GRANTS, IDENTITY, ORG
from tests.github_jit.test_team_policy_evaluation import TEAM_CATALOG, _rule
from tests.security import test_team_boundary_wiring as boundary_harness
from tests.security.test_github_followup_teams import CHANNEL, Slack
from tests.security.test_team_modal_flow import _subject_index

#: Far from any date this suite runs on: a read of the real clock anywhere in
#: the flow would see every deadline as not yet reached and fail the test.
START = datetime(2031, 3, 3, 10, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)
HOURS = 4
TEAM = authority_harness.TEAM
TEAM_ID = int(TEAM)
USER_ID = int(IDENTITY.github_user_id)
APPROVER = authority_harness.APPROVER
REQUESTER = IDENTITY.actor_id
FIRST, SECOND = "gh_one", "gh_two"
TEAM_FLAG_NAME = "github_jit.team_requests"
GROUP = "cloud-access-bot"

_REAL_DATETIME = datetime
_REAL_LOAD_INPUTS = inputs.load_policy_inputs
_REAL_NUDGE = followup_nudge.nudge
# Modules on the flow that read the clock through their own ``datetime`` name.
_CLOCKED = (
    "src.app_github_authority",
    "src.app_github_team_grant",
    "src.app_github_team_revoke",
    "src.app_github_reconcile",
    "src.app_identity_boundary",
    "src.github_jit.broker",
    "src.github_jit.team_broker",
    "src.handlers.github_jit",
    "src.services.scheduler",
    "tests.github_jit.test_app_authority_teams",
    "tests.security.test_team_boundary_wiring",
)


def _controlled_datetime(clock):
    """``datetime`` whose ``now`` is the test's clock."""

    class Meta(type(_REAL_DATETIME)):
        def __instancecheck__(cls, value):
            return isinstance(value, _REAL_DATETIME)

    class Controlled(_REAL_DATETIME, metaclass=Meta):
        @classmethod
        def now(cls, tz=None):
            return clock.value if tz else clock.value.replace(tzinfo=None)

    return Controlled


class GitHub(FakeGitHub):
    """The broker tests' fake, with a token that expires on the test's clock,
    invitations that exist until cancelled, and three ways to fail."""

    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.teams = {row["id"]: row for row in standard_teams()}
        #: The PUT is applied and its answer never arrives.
        self.lose_put_answer = False
        #: No write token is issued, so the add stops before the PUT.
        self.refuse_write_token = False
        self.cancel_fails = False

    def _token(self, path, body):
        if self.refuse_write_token and body["permissions"] == ADD_PERMISSIONS:
            return http_error(502)
        expires = (self.clock.value + HOUR).isoformat()
        return json_response(201, {"token": TOKEN, "expires_at": expires, "permissions": body["permissions"]})

    def _put(self, path, body):
        answer = super()._put(path, body)
        if self.put_state == "pending":
            self.invitations = [invitation()]
        return TimeoutError("lost") if self.lose_put_answer else answer

    def _cancel(self, path, body):
        if self.cancel_fails:
            return http_error(502)
        cancelled = int(path.rsplit("/", 1)[1])
        self.invitations = [row for row in self.invitations if row["id"] != cancelled]
        return super()._cancel(path, body)


class _Context:
    def __init__(self, number: int) -> None:
        self.aws_request_id = f"req-{number}"

    def get_remaining_time_in_millis(self) -> int:
        return 200_000


class Lambdas:
    """``boto3.client("lambda")``: a request is answered by the real handler and
    an ``Event`` waits in ``events`` until it is delivered."""

    def __init__(self):
        self.events: collections.deque[tuple[str, dict]] = collections.deque()
        self.calls: list[tuple[str, str]] = []

    def invoke(self, *, FunctionName, InvocationType="RequestResponse", Payload, Qualifier=None):
        event = json.loads(Payload)
        self.calls.append((FunctionName, event.get("action", "")))
        if InvocationType == "Event":
            self.events.append((FunctionName, event))
            return {"StatusCode": 202}
        handler = {
            "grant-broker": app_github_team_broker.grant_lambda_handler,
            "revoke-broker": app_github_team_broker.revoke_lambda_handler,
        }[FunctionName]
        body = json.dumps(handler(event, None)).encode()
        return {"StatusCode": 200, "Payload": io.BytesIO(body)}


class Flow(boundary_harness.Boundary):
    """The boundary and authority harness, with every worker behind it."""

    def __init__(self, monkeypatch, clock, pem):
        # The authority reads the protected documents itself.
        super().__init__(monkeypatch)
        monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", _REAL_LOAD_INPUTS)
        monkeypatch.setattr(followup_nudge, "nudge", _REAL_NUDGE)
        self.clock = clock
        self.world.clock = clock
        self.github = GitHub(clock)
        self.slack = Slack()
        self.lambdas = Lambdas()
        self.invocations = 0
        self.statuses: dict[str, str] = {}
        self._retries: list[tuple[str, str]] = []
        self._seed_documents()
        self._add_tables(pem)
        monkeypatch.setattr(GitHubApiClient, "_build_default_opener", lambda client: self.github)
        real_client = boto3.client
        monkeypatch.setattr(
            boto3,
            "client",
            lambda service, *a, **k: self.lambdas if service == "lambda" else real_client(service, *a, **k),
        )
        gateway = SlackGateway(slack_client=self.slack, protected_store=self.stores()["protected_store"])
        monkeypatch.setattr(boundary, "_get_gateway", lambda: gateway)
        monkeypatch.setattr(boundary, "_followup_lookup_gateway", lambda: gateway)
        monkeypatch.setattr(boundary, "_get_ack_lambda_client", lambda: self.lambdas)

    def _seed_documents(self):
        ruleset = {
            "policy_id": "ruleset",
            "version": 8,
            "default_action": "deny",
            "rules": [_rule(accounts=[TEAM])],
        }
        for key, value in (
            (RULESET_KEY, ruleset),
            (AUTO_APPROVE_KEY, False),
            (f"{DURATION_CATALOG_PREFIX}{GITHUB_TEAM_RULE_PROVIDER}", TEAM_CATALOG),
        ):
            self.policy.put(key, value, expected_version=None, updated_by="admin", now=self.clock.value)

    def _add_tables(self, pem):
        dynamodb = boto3.client("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName="test-config",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
        )
        dynamodb.put_item(
            TableName="test-config", Item={"config_key": {"S": "approval_channel"}, "config_value": {"S": CHANNEL}}
        )
        _subject_index()
        for table, name, hash_key, range_key, range_type in (
            (GRANTS, "due-index", "due_shard", "due_at", "N"),
            ("entitlements", "due-index", "due_shard", "due_at", "N"),
            ("authority", "pending-index", "pending_shard", "pending_due_at", "S"),
        ):
            dynamodb.update_table(
                TableName=table,
                AttributeDefinitions=[
                    {"AttributeName": hash_key, "AttributeType": "S"},
                    {"AttributeName": range_key, "AttributeType": range_type},
                ],
                GlobalSecondaryIndexUpdates=[
                    {
                        "Create": {
                            "IndexName": name,
                            "KeySchema": [
                                {"AttributeName": hash_key, "KeyType": "HASH"},
                                {"AttributeName": range_key, "KeyType": "RANGE"},
                            ],
                            "Projection": {"ProjectionType": "KEYS_ONLY"},
                        }
                    }
                ],
            )
        secret = boto3.client("secretsmanager", region_name="us-east-1").create_secret(
            Name="github-app-key", SecretString=json.dumps(_secret_payload(pem))
        )
        self.team_revoke_queue = self.sqs.create_queue(QueueName="team-revoke")["QueueUrl"]
        repository_revoke = self.sqs.create_queue(QueueName="repository-revoke")["QueueUrl"]
        for name, value in {
            "GITHUB_APPS": f"{ORG}:{APP_ID}:{secret['ARN']}",
            "GITHUB_TEAM_REVOKE_QUEUE_URL": self.team_revoke_queue,
            "GITHUB_TEAM_REVOKE_QUEUE_ARN": "arn:aws:sqs:us-east-1:123456789012:team-revoke",
            "GITHUB_TEAM_EXPIRY_SCHEDULER_ROLE_ARN": "arn:aws:iam::123456789012:role/team-expiry",
            "GITHUB_TEAM_GRANT_BROKER_FUNCTION_NAME": "grant-broker",
            "GITHUB_TEAM_REVOKE_BROKER_FUNCTION_NAME": "revoke-broker",
            "GITHUB_REVOKE_QUEUE_URL": repository_revoke,
            "GITHUB_AUTHORITY_FUNCTION_NAME": "authority",
            "SLACK_GATEWAY_FUNCTION_NAME": "gateway",
            "AWS_LAMBDA_FUNCTION_NAME": "gateway",
        }.items():
            self.monkeypatch.setenv(name, value)

    # -- the person and the approver -----------------------------------------

    def publish_teams(self):
        """The list as the sync would publish it from GitHub now."""
        teams = list(self.github.teams.values())
        members = standard_members(teams)
        members[TEAM_ID] += sorted(self.github.direct)
        outcome = sync_team_list(self.catalog, CatalogGitHub(teams, members), now=self.clock.value).outcome
        assert outcome.value == "published"

    def request(self, mode=TEMPORARY, intent_id=FIRST):
        """Created, confirmed and posted for approval."""
        self.publish_teams()
        intent = team_authority.create_team_request(
            store=self.store,
            team_store=self.world.real_store,
            snapshot=read_team_snapshot(self.catalog),
            config=app_github_authority._config(),
            verified_actor_id=REQUESTER,
            identity=IDENTITY,
            team_id=TEAM,
            grant_mode=mode,
            requested_duration_hours=HOURS if mode == TEMPORARY else None,
            justification="on call",
            inputs=inputs.load_policy_inputs(role="member", requester_email=EMAIL, provider=GITHUB_TEAM_RULE_PROVIDER),
            now=self.clock.value,
            requester_email=EMAIL,
            requester_slack_user_id=REQUESTER,
            intent_id=intent_id,
        ).intent
        assert self.submit(intent).route == "approval"
        boundary._invoke_followup(intent_id, Deadline.start())
        self.pump()
        return intent

    def submit(self, intent):
        stores = self.stores()
        return submission_dispatch.dispatch_submission(
            self.evidence(intent, evidence.Action.SUBMIT, actor=REQUESTER),
            authority_store=stores["authority_store"],
            replay_store=stores["replay_store"],
            gateway=Mock(),
            request_policy=stores["request_policy"],
            accepting=lambda: True,
            now=self.clock.value,
        )

    def approve(self, intent):
        stores = self.stores()
        self.advance(MINUTE)
        # A click on the card the follow-up posted.
        card = self.store.read_evidence(intent.intent_id, "slack_approval")
        click = dataclasses.replace(
            self.evidence(intent, evidence.Action.APPROVE, actor=APPROVER),
            channel_id=card["channel"],
            message_ts=card["ts"],
            replay_key=f"approve-{intent.intent_id}",
        )
        decision_dispatch.dispatch_decision(
            click,
            authority_store=stores["authority_store"],
            replay_store=stores["replay_store"],
            gateway=boundary._get_gateway(),
            policy_authority=stores["policy_authority"],
            request_policy=stores["request_policy"],
            now=self.clock.value,
        )
        boundary._invoke_followup(intent.intent_id, Deadline.start())
        boundary._invoke_authority_if_budget_allows(intent.intent_id, Deadline.start())

    def approved(self, mode=TEMPORARY, intent_id=FIRST):
        intent = self.request(mode, intent_id)
        self.approve(intent)
        self.pump()
        return intent

    def kill(self, name):
        boto3.client("dynamodb", region_name="us-east-1").put_item(
            TableName="switches", Item={"flag_name": {"S": name}, "killed": {"BOOL": True}}
        )
        kill_switches.reset_cache()

    # -- delivery ------------------------------------------------------------

    def advance(self, delta: timedelta):
        self.clock.value += delta
        self.now = self.clock.value

    def _context(self):
        self.invocations += 1
        return _Context(self.invocations)

    def _run_event(self, function, event):
        if function == "authority":
            app_github_authority.lambda_handler(event, self._context())
        else:
            assert (function, event["action"]) == ("gateway", "github_jit_followup")
            result = boundary.handle_github_jit_followup(event)
            self.statuses[event["intent_id"]] = result["status"]

    def _queues(self):
        return (
            (self.team_queue, app_github_team_grant.lambda_handler),
            (self.team_revoke_queue, app_github_team_revoke.lambda_handler),
        )

    def _deliver(self, handler, body):
        records = [{"messageId": "m", "body": body}]
        return not handler({"Records": records}, self._context())["batchItemFailures"]

    def run_events(self):
        """The ``Event`` invokes only: what they queue stays queued."""
        while self.lambdas.events:
            self._run_event(*self.lambdas.events.popleft())

    def pump(self):
        """Deliver everything that is waiting, and what that sends in turn. A
        message the handler reports comes back on the next call."""
        retries, self._retries = self._retries, []
        for queue, body in retries:
            handler = dict(self._queues())[queue]
            if not self._deliver(handler, body):
                self._retries.append((queue, body))
        for _ in range(50):
            moved = False
            if self.lambdas.events:
                self.run_events()
                moved = True
            for queue, handler in self._queues():
                for message in self.sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages", []):
                    self.sqs.delete_message(QueueUrl=queue, ReceiptHandle=message["ReceiptHandle"])
                    if not self._deliver(handler, message["Body"]):
                        self._retries.append((queue, message["Body"]))
                    moved = True
            if not moved:
                return
        raise AssertionError("the deliveries never settle")

    def schedules(self) -> list[dict]:
        listed = self.world.real_scheduler.list_schedules(GroupName=GROUP)["Schedules"]
        return [self.world.real_scheduler.get_schedule(Name=row["Name"], GroupName=GROUP) for row in listed]

    def fire_due_schedules(self):
        for schedule in self.schedules():
            at = datetime.fromisoformat(schedule["ScheduleExpression"][3:-1]).replace(tzinfo=UTC)
            if at <= self.clock.value:
                self.world.real_scheduler.delete_schedule(Name=schedule["Name"], GroupName=GROUP)
                assert self._deliver(app_github_team_revoke.lambda_handler, schedule["Target"]["Input"])
                self.pump()

    def sweep(self):
        app_github_reconcile.lambda_handler({}, self._context())
        self.pump()

    def run_for(self, duration: timedelta, *, step: timedelta = 5 * MINUTE, each=None):
        """Time passes: due schedules fire and the sweep runs at every step."""
        end = self.clock.value + duration
        while self.clock.value < end:
            self.advance(min(step, end - self.clock.value))
            self.fire_due_schedules()
            self.sweep()
            if each:
                each()

    def thirty_days(self):
        self.run_for(6 * HOUR)
        self.run_for(30 * DAY, step=12 * HOUR)

    # -- what there is to see ------------------------------------------------

    @property
    def members(self) -> set[int]:
        return self.github.direct

    def messages(self) -> list[str]:
        """Every direct message the person got, in order."""
        return self.slack.dms()

    def grant(self, intent_id=FIRST):
        key = f"team/{ORG}/{TEAM}/{IDENTITY.github_user_id}"
        return self.world.real_store.read_grant(key, team_grant_id(intent_id))

    def closed_reason(self, intent_id=FIRST) -> str | None:
        return self.raw_row(intent_id).get("closed_reason")

    def stored(self, intent_id=FIRST) -> tuple[str | None, str, str]:
        """The grant row's state, the request's status as the last follow-up
        derived it, and the phase of the request's own row."""
        grant = self.grant(intent_id)
        state = None if grant is None else grant.state
        return state, self.statuses[intent_id], self.raw_row(intent_id)["phase"]


@pytest.fixture
def flow(monkeypatch, rsa_key):  # noqa: F811 -- the imported fixture
    clock = SimpleNamespace(value=START)
    controlled = _controlled_datetime(clock)
    for name in _CLOCKED:
        monkeypatch.setattr(f"{name}.datetime", controlled)
    kill_switches.reset_cache()
    # src.services.dynamo keeps its boto3 resource for the whole process; one
    # built earlier with no credentials would not work on this mock.
    reset_dynamodb()
    with mock_aws():
        yield Flow(monkeypatch, clock, rsa_key[1])
    reset_dynamodb()
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


APPROVED = "Your request to join `team7` was approved. Applying it now."
# Approved a minute after ``START``, for four hours.
UNTIL = "You're now a member of `team7` until 3 Mar 2031, 14:01 UTC; removed automatically."
ENDED = "Your membership in `team7` has ended."
PERMANENT_MEMBER = "You're now a permanent member of `team7`."
CHECKING = "Your request to join `team7` could not be confirmed yet; it is being checked."
UNDONE = (
    "Your request to join `team7` was not granted: The change could not be confirmed, so it was undone. "
    "Please ask again."
)


def test_temporary_approved_then_expired(flow):
    flow.approved()
    assert flow.members == {USER_ID}
    assert flow.messages() == [APPROVED, UNTIL]

    flow.run_for(3 * HOUR + 55 * MINUTE)
    assert flow.members == {USER_ID}

    flow.run_for(10 * MINUTE)
    assert flow.members == set()
    flow.thirty_days()

    assert flow.messages() == [APPROVED, UNTIL, ENDED]
    assert flow.stored() == ("ended", "access_ended", "closed")
    assert flow.github.writes() == ["put", "delete"]


def test_permanent_is_never_removed(flow):
    flow.approved(PERMANENT)
    assert flow.schedules() == []

    flow.thirty_days()

    assert flow.members == {USER_ID}
    assert flow.messages() == [APPROVED, PERMANENT_MEMBER]
    assert flow.stored() == ("active", "granted", "closed")
    assert flow.github.writes() == ["put"]
    assert ("revoke-broker", "remove") not in flow.lambdas.calls


def test_permanent_approved_during_temporary_outlasts_the_old_schedule(flow):
    flow.approved()
    flow.advance(HOUR)
    flow.approved(PERMANENT, intent_id=SECOND)
    assert len(flow.schedules()) == 1

    flow.run_for(4 * HOUR)
    assert flow.schedules() == []  # it fired
    flow.thirty_days()

    assert flow.members == {USER_ID}
    assert flow.messages() == [APPROVED, UNTIL, APPROVED, PERMANENT_MEMBER]
    assert flow.stored(FIRST) == ("superseded", "access_ended", "closed")
    assert flow.stored(SECOND) == ("active", "granted", "closed")
    assert flow.github.writes() == ["put"]
    assert ("revoke-broker", "remove") not in flow.lambdas.calls


def test_a_temporary_add_with_a_lost_answer_is_removed(flow):
    flow.github.lose_put_answer = True
    flow.approved()
    assert flow.members == {USER_ID}
    assert flow.grant().state == "adding"

    flow.run_for(HOUR)

    assert flow.members == set()
    flow.thirty_days()
    assert flow.messages() == [APPROVED, CHECKING, UNDONE]
    assert flow.stored() == ("ended", "not_granted", "closed")
    assert flow.github.writes() == ["put", "delete"]


def test_a_permanent_add_with_a_lost_answer_is_recorded_by_verify(flow):
    flow.github.lose_put_answer = True
    flow.approved(PERMANENT)
    assert flow.grant().state == "adding"

    flow.run_for(HOUR)

    assert ("grant-broker", "verify") in flow.lambdas.calls
    flow.thirty_days()
    assert flow.members == {USER_ID}
    assert flow.messages() == [APPROVED, CHECKING, PERMANENT_MEMBER]
    assert flow.stored() == ("active", "granted", "closed")
    assert flow.github.writes() == ["put"]


def test_an_add_that_stops_before_the_put_leaves_a_hand_added_member(flow):
    flow.github.refuse_write_token = True
    flow.approved()
    assert flow.grant().state == "failed"
    assert len(flow.schedules()) == 1  # made before the add, and still to fire

    flow.members.add(USER_ID)  # by hand
    flow.thirty_days()

    assert flow.schedules() == []
    assert flow.members == {USER_ID}
    assert flow.messages() == [
        APPROVED,
        "Your request to join `team7` was not granted: GitHub could not be checked, so nothing was changed. Please ask again.",
    ]
    assert flow.stored() == ("failed", "not_granted", "closed")
    assert flow.github.writes() == []


def test_an_open_invitation_is_cancelled_before_the_grant_is_closed(flow):
    flow.github.put_state = "pending"
    flow.github.cancel_fails = True
    flow.approved()
    assert flow.members == set()
    assert flow.grant().state == "adding"

    def still_open():
        assert flow.github.invitations != []
        assert flow.grant().state in ("adding", "removing")

    flow.run_for(2 * HOUR, each=still_open)
    removals = flow.lambdas.calls.count(("revoke-broker", "remove"))
    assert removals > 1

    flow.github.cancel_fails = False
    flow.run_for(HOUR)

    assert flow.github.invitations == []
    assert flow.lambdas.calls.count(("revoke-broker", "remove")) == removals + 1
    flow.thirty_days()
    assert flow.members == set()
    assert flow.messages() == [APPROVED, CHECKING, UNDONE]
    assert flow.stored() == ("ended", "not_granted", "closed")


@pytest.mark.parametrize("when", ["before_dispatch", "before_the_worker"])
def test_the_flag_killed_after_approval_adds_nobody(flow, when):
    intent = flow.request()
    flow.approve(intent)
    if when == "before_the_worker":
        flow.run_events()  # the authority signs and queues the add
    flow.kill(TEAM_FLAG_NAME)

    flow.pump()
    flow.run_for(HOUR)
    flow.thirty_days()

    assert flow.members == set()
    assert flow.messages() == [APPROVED, "Your request to join `team7` expired: granting paused."]
    assert flow.stored() == (None, "expired", "closed")
    assert flow.closed_reason() == "granting_paused"
    assert flow.github.writes() == []


def test_the_flag_killed_while_temporary_still_removes_at_expiry(flow):
    flow.approved()
    flow.kill(TEAM_FLAG_NAME)

    flow.run_for(3 * HOUR + 55 * MINUTE)
    assert flow.members == {USER_ID}
    flow.run_for(10 * MINUTE)

    assert flow.members == set()
    flow.thirty_days()
    assert flow.messages() == [APPROVED, UNTIL, ENDED]
    assert flow.stored() == ("ended", "access_ended", "closed")


@pytest.mark.parametrize("team_list", ["synced", "not_yet_synced"])
def test_a_team_blocked_after_approval_adds_nobody(flow, team_list):
    intent = flow.request()
    flow.approve(intent)
    flow.github.teams[TEAM_ID] = team_row(TEAM_ID, privacy="secret")
    if team_list == "synced":
        flow.publish_teams()  # the authority refuses; otherwise the broker does

    flow.pump()
    flow.run_for(HOUR)
    flow.thirty_days()

    assert flow.members == set()
    assert flow.github.writes() == []
    if team_list == "synced":
        assert flow.messages() == [
            APPROVED,
            "Your request to join `team7` was not granted: not eligible under the access rules.",
        ]
        assert flow.stored() == (None, "not_granted", "closed")
        assert flow.closed_reason() == "team_blocked"
    else:
        assert flow.messages() == [
            APPROVED,
            "Your request to join `team7` was not granted: This team can't be requested through the bot.",
        ]
        assert flow.stored() == ("failed", "not_granted", "closed")
