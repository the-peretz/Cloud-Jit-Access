"""The authority Lambda on team requests: what it checks, signs and sends.

The stores, signing key, published team list, queues and the team grant worker
are the real ones, on moto. Flag states come from the ``FLAG_*`` variables and a
real kill row. Only the policy documents are handed over as values.
"""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src import app_github_authority, app_github_team_grant
from src.core import kill_switches
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit import authority, followup_nudge, team_authority
from src.github_jit import pending as pending_mod
from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.authority import AUTHORITY_APPROVER, AUTHORIZATION_EVIDENCE_ID
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.catalog import CATALOG_POINTER_PK, CatalogStore, SnapshotLayout
from src.github_jit.requester_ids import web_actor_id
from src.github_jit.team_models import PERMANENT, TEMPORARY, team_grant_id
from src.github_jit.team_signing import verify_team_authorization
from src.security.policy_authority import PolicyAuthorityStore

from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_teams, team_row
from tests.github_jit.test_team_grant import AUDIT, AUTHORITY, EMAIL, GRANTS, IDENTITY, ORG, World
from tests.github_jit.test_team_policy_evaluation import REPO_CATALOG, _inputs, _rule

POLICY, CATALOG, SWITCHES = "policy", "catalog", "switches"
TEAM = "7"
REPOSITORY_ID = "R_1"
INTENT = "gh_one"
REPO_INTENT = "gh_repo"
APPROVER = "U0APPROVER"
TEAM_FLAG = "FLAG_GITHUB_JIT_TEAM_REQUESTS"
GRANT_FLAG = "FLAG_GITHUB_JIT_GRANT_ENABLED"


class _Context:
    aws_request_id = "req-1"


def _table(name: str, *keys: str) -> None:
    boto3.client("dynamodb", region_name="us-east-1").create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": key, "KeyType": kind} for key, kind in zip(keys, ("HASH", "RANGE"), strict=False)],
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in keys],
    )


class Lane:
    """One deployment: the authority's tables, queues and documents."""

    def __init__(self, monkeypatch):
        self.monkeypatch = monkeypatch
        self.now = datetime.now(UTC)
        self.world = World()
        self.world.clock.value = self.now
        self.store = self.world.authority
        _table(POLICY, "authority_key")
        _table(CATALOG, "pk", "sk")
        _table(SWITCHES, "flag_name")
        # A sweep has reported a clean backlog, which a repository dispatch requires.
        _table("CloudAccess-GitHubEntitlements", "pk", "sk")
        EntitlementStore(table_name="CloudAccess-GitHubEntitlements", region_name="us-east-1").publish_cleanup_status(
            overdue_count=0, now=self.now
        )
        self.sqs = boto3.client("sqs", region_name="us-east-1")
        self.team_queue = self.sqs.create_queue(QueueName="team-grant")["QueueUrl"]
        self.repository_queue = self.sqs.create_queue(QueueName="repository-grant")["QueueUrl"]
        for name, value in {
            "AWS_REGION": "us-east-1",
            "GITHUB_AUTHORITY_TABLE": AUTHORITY,
            "GITHUB_AUTHORITY_AUDIT_TABLE": AUDIT,
            "GITHUB_TEAM_ENTITLEMENTS_TABLE": GRANTS,
            "GITHUB_CATALOG_TABLE": CATALOG,
            "POLICY_AUTHORITY_TABLE": POLICY,
            "KILL_SWITCHES_TABLE": SWITCHES,
            "GITHUB_ORGANIZATIONS": f"{ORG}:acmesecurity",
            "GITHUB_GRANT_QUEUE_URL": self.repository_queue,
            "GITHUB_TEAM_GRANT_QUEUE_URL": self.team_queue,
            "GITHUB_AUTHORIZATION_KEY_ID": self.world.key_id,
            GRANT_FLAG: "true",
            TEAM_FLAG: "true",
        }.items():
            monkeypatch.setenv(name, value)
        self.policy = PolicyAuthorityStore(table_name=POLICY, region_name="us-east-1")
        self.policy.put(
            f"github_installation#{ORG}",
            {"organization_id": ORG, "installation_id": "9911"},
            expected_version=None,
            updated_by="admin",
            now=self.now,
        )
        self.catalog = CatalogStore(table_name=CATALOG, region_name="us-east-1")

        self.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])])
        self.loaded: list[dict] = []
        monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", self._load_inputs)
        monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: True)

        #: Which decision functions ran, by intent.
        self.calls: list[tuple[str, str]] = []
        for owner, name in (
            (AuthorityStore, "claim_intent_for_execution"),
            (AuthorityStore, "issue_authorization_generation"),
        ):
            self._spy(owner, name, lambda args, kwargs: args[1])
        for owner, name in ((authority, "authorize_execution"), (team_authority, "authorize_team_execution")):
            self._spy(owner, name, lambda args, kwargs: kwargs["intent"].intent_id)

    def _spy(self, owner, name, intent_of):
        real = getattr(owner, name)

        def call(*args, **kwargs):
            self.calls.append((name, intent_of(args, kwargs)))
            return real(*args, **kwargs)

        self.monkeypatch.setattr(owner, name, call)

    def _load_inputs(self, **kwargs):
        self.loaded.append(kwargs)
        if kwargs.get("provider") == GITHUB_TEAM_RULE_PROVIDER:
            return self.team_inputs
        return _inputs(
            rules=[_rule(providers=["github"], accounts=[REPOSITORY_ID], permissions=["*"])], catalog=REPO_CATALOG
        )

    def publish(self, *teams, at=None):
        github = FakeGitHub(teams=list(teams)) if teams else None
        assert run(self.catalog, github, now=at or self.now).outcome.value == "published"

    # -- requests ------------------------------------------------------------

    def request(self, mode=TEMPORARY, *, actor="U1"):
        """A stored team request, waiting for a decision."""
        from src.github_jit.team_catalog import read_team_snapshot

        if self.catalog.read_pointer("TEAMS", layout=_layout()) is None:
            self.publish()
        identity = dataclasses.replace(IDENTITY, actor_id=actor)
        return team_authority.create_team_request(
            store=self.store,
            team_store=self.world.real_store,
            snapshot=read_team_snapshot(self.catalog),
            config=app_github_authority._config(),
            verified_actor_id=actor,
            identity=identity,
            team_id=TEAM,
            grant_mode=mode,
            requested_duration_hours=4 if mode == TEMPORARY else None,
            justification="need it",
            inputs=self.team_inputs,
            now=self.now,
            requester_email=EMAIL,
            requester_slack_user_id="U1",
            intent_id=INTENT,
        ).intent

    def repository_request(self):
        return authority.create_request(
            store=self.store,
            verified_actor_id="U1",
            identity=IDENTITY,
            organization_id=ORG,
            repository_id=REPOSITORY_ID,
            role="write",
            requested_duration_hours=4,
            justification="need it",
            inputs=self._load_inputs(),
            intent_id=REPO_INTENT,
            requester_email=EMAIL,
            now=self.now,
        ).intent

    def approve(self, intent_id=INTENT, *, hours=4, approver=APPROVER, approver_email=None, kind="team"):
        """The submission, decision and dispatch row the boundary leaves."""
        decision = {"decision": "approve", "approver_id": approver, "policy_version": "8"}
        decision["approved_duration_hours"] = hours
        if approver_email:
            decision["approver_email"] = approver_email
        self.store.save_evidence(intent_id, evidence_id="submission", payload={"route": "approval"}, now=self.now)
        self.store.save_evidence(intent_id, evidence_id="decision", payload=decision, now=self.now)
        put = pending_mod.dispatch_put_from_submit(
            AUTHORITY,
            intent_id,
            now=self.now - timedelta(seconds=1),
            approved_at=self.now,
            target_kind=kind,
        )
        self.world.dynamodb.transact_write_items(TransactItems=[put])

    def approved(self, mode=TEMPORARY, **changes):
        intent = self.request(mode)
        self.approve(**{"hours": 4 if mode == TEMPORARY else None, **changes})
        return intent

    def dispatch(self, intent_id=INTENT, **event):
        return app_github_authority.lambda_handler({"intent_id": intent_id, **event}, _Context())

    # -- what is left behind ---------------------------------------------------

    def row(self, intent_id=INTENT) -> dict:
        table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY)
        return table.get_item(Key={"pk": f"INTENT#{intent_id}", "sk": "PENDING"})["Item"]

    def sent(self, queue) -> list[dict]:
        messages = self.sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages", [])
        for message in messages:
            self.sqs.delete_message(QueueUrl=queue, ReceiptHandle=message["ReceiptHandle"])
        return [json.loads(message["Body"]) for message in messages]

    def envelope(self):
        (message,) = self.sent(self.team_queue)
        return verify_team_authorization(
            message["authorization"], kms_client=self.world.kms, key_id=self.world.key_id, now=datetime.now(UTC)
        )

    def cancellation(self, intent_id=INTENT):
        row = self.store.read_evidence(intent_id, "cancellation")
        return None if row is None else row["reason"]

    def assert_nothing_signed(self, intent_id=INTENT):
        assert self.sent(self.team_queue) == []
        assert self.sent(self.repository_queue) == []
        assert self.store.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID) is None
        assert ("authorize_team_execution", intent_id) not in self.calls
        assert ("issue_authorization_generation", intent_id) not in self.calls


def _layout():
    return SnapshotLayout(ORG)


@pytest.fixture
def lane(monkeypatch):
    kill_switches.reset_cache()
    with mock_aws():
        yield Lane(monkeypatch)
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


def _closed(lane, reason, intent_id=INTENT):
    row = lane.row(intent_id)
    assert (row["phase"], row["closed_reason"]) == ("closed", reason)
    if intent_id == INTENT:
        assert row["target_kind"] == "team"


# -- routing -------------------------------------------------------------------


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
def test_a_team_request_goes_only_to_the_team_queue(lane, mode):
    lane.approved(mode)

    result = lane.dispatch()

    assert result["outcome"] == "proceed", result
    assert result["approved_duration_hours"] == (4 if mode == TEMPORARY else None)
    assert lane.sent(lane.repository_queue) == []
    (message,) = lane.sent(lane.team_queue)
    assert set(message) == {"action", "authorization"}
    assert message["action"] == "add_team_member"
    row = lane.row()
    assert (row["target_kind"], row["phase"], row["last_reason"]) == ("team", "dispatch", "sent")
    assert int(row["sent_generation"]) == 1
    assert lane.loaded == [{"role": "member", "requester_email": EMAIL, "provider": GITHUB_TEAM_RULE_PROVIDER}]


def test_a_repository_request_goes_only_to_the_repository_queue(lane):
    lane.repository_request()
    lane.approve(REPO_INTENT, kind="repository")

    assert lane.dispatch(REPO_INTENT)["outcome"] == "proceed"

    assert lane.sent(lane.team_queue) == []
    (message,) = lane.sent(lane.repository_queue)
    assert set(message) == {"authorization", "intent_id", "generation"}


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
def test_the_team_grant_worker_accepts_the_message(lane, mode):
    intent = lane.approved(mode)
    lane.dispatch()
    (message,) = lane.sent(lane.team_queue)
    lane.world.clock.value = datetime.now(UTC)
    lane.monkeypatch.setattr(app_github_team_grant, "_build_wiring", lane.world.add_wiring)

    response = app_github_team_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps(message)}]}, None
    )

    assert response == {"batchItemFailures": []}
    grant = lane.world.real_store.read_grant(intent.entitlement_key(), team_grant_id(INTENT))
    assert grant.state == "active"


def test_the_stored_type_decides(lane):
    lane.approved()
    lane.repository_request()
    lane.approve(REPO_INTENT, kind="repository")

    assert lane.dispatch(target_kind="repository")["outcome"] == "proceed"
    assert lane.dispatch(REPO_INTENT, target_kind="team")["outcome"] == "proceed"

    assert len(lane.sent(lane.team_queue)) == 1
    assert len(lane.sent(lane.repository_queue)) == 1
    by_intent = {intent: [name for name, seen in lane.calls if seen == intent] for intent in (INTENT, REPO_INTENT)}
    assert by_intent == {
        INTENT: ["claim_intent_for_execution", "authorize_team_execution", "issue_authorization_generation"],
        REPO_INTENT: ["claim_intent_for_execution", "authorize_execution", "issue_authorization_generation"],
    }


# -- the decision --------------------------------------------------------------


@pytest.mark.parametrize("by", ["slack_id", "email"])
def test_self_approval_is_refused_for_teams(lane, by):
    if by == "slack_id":
        lane.request()
        lane.approve(approver="U1")
    else:
        lane.request(actor=web_actor_id(EMAIL))
        lane.approve(approver=APPROVER, approver_email=EMAIL.upper())

    assert lane.dispatch() == {"outcome": "deny", "reason": "self_approval"}

    lane.assert_nothing_signed()
    _closed(lane, "self_approval")


def test_an_undecided_team_request_is_refused(lane):
    lane.request()
    lane.store.save_evidence(INTENT, evidence_id="submission", payload={}, now=lane.now)
    put = pending_mod.dispatch_put_from_submit(
        AUTHORITY, INTENT, now=lane.now, approved_at=lane.now, target_kind="team"
    )
    lane.world.dynamodb.transact_write_items(TransactItems=[put])

    assert lane.dispatch() == {"outcome": "deny", "reason": "not_approved"}

    lane.assert_nothing_signed()
    _closed(lane, "not_approved")


@pytest.mark.parametrize("hours", [None, 4], ids=["without_hours", "with_hours"])
def test_permanent_without_a_human_decision_is_refused(lane, hours):
    lane.approved(PERMANENT, approver=AUTHORITY_APPROVER, hours=hours)

    assert lane.dispatch() == {"outcome": "deny", "reason": "not_approved"}

    lane.assert_nothing_signed()
    _closed(lane, "not_approved")


def test_a_temporary_request_may_be_approved_automatically(lane):
    lane.approved(approver=AUTHORITY_APPROVER)

    assert lane.dispatch()["outcome"] == "proceed"


@pytest.mark.parametrize(
    ("mode", "hours"), [(PERMANENT, 4), (PERMANENT, 0), (TEMPORARY, None)], ids=["permanent", "zero", "temporary"]
)
def test_hours_that_do_not_fit_the_mode_are_refused(lane, mode, hours):
    lane.approved(mode, hours=hours)

    assert lane.dispatch() == {"outcome": "deny", "reason": "no_approved_duration"}

    lane.assert_nothing_signed()
    _closed(lane, "no_approved_duration")


def _paged(caplog, reason):
    return f"github_jit.authority.dispatch_failed reason={reason} intent_id={INTENT}" in caplog.text


@pytest.mark.parametrize(("mode", "hours"), [(PERMANENT, 4), (TEMPORARY, None)], ids=["permanent", "temporary"])
def test_hours_that_do_not_fit_page_an_operator(lane, caplog, mode, hours):
    lane.approved(mode, hours=hours)

    lane.dispatch()

    assert _paged(caplog, "no_approved_duration")


def test_a_team_decision_without_a_policy_version_pages_an_operator(lane, caplog):
    lane.request()
    lane.store.save_evidence(INTENT, evidence_id="submission", payload={}, now=lane.now)
    decision = {"decision": "approve", "approver_id": APPROVER, "approved_duration_hours": 4}
    lane.store.save_evidence(INTENT, evidence_id="decision", payload=decision, now=lane.now)
    put = pending_mod.dispatch_put_from_submit(
        AUTHORITY, INTENT, now=lane.now - timedelta(seconds=1), approved_at=lane.now, target_kind="team"
    )
    lane.world.dynamodb.transact_write_items(TransactItems=[put])

    assert lane.dispatch() == {"outcome": "deny", "reason": "no_policy_version"}

    assert _paged(caplog, "no_policy_version")


def test_a_repository_request_without_hours_does_not_page(lane, caplog):
    lane.repository_request()
    lane.approve(REPO_INTENT, hours=None, kind="repository")

    assert lane.dispatch(REPO_INTENT) == {"outcome": "deny", "reason": "no_approved_duration"}

    assert "dispatch_failed" not in caplog.text


def test_the_approval_gate_closes_the_row_of_the_event(lane):
    """Not the row named inside the stored request: the lease is held on the event's."""
    lane.request()
    lane.approve(approver="")
    table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY)
    key = {"pk": f"INTENT#{INTENT}", "sk": "INTENT"}
    table.put_item(Item={**table.get_item(Key=key)["Item"], "intent_id": "gh_other"})

    assert lane.dispatch() == {"outcome": "deny", "reason": "approver_unverified"}

    _closed(lane, "approver_unverified")


def test_the_signed_hours_come_from_the_verdict(lane):
    lane.approved(hours=169)

    result = lane.dispatch()

    assert result["approved_duration_hours"] == 168
    assert lane.envelope().approved_duration_hours == 168


# -- a grant that already exists -----------------------------------------------


def _set_grant_state(lane, intent, state, reason=None):
    lane.world.real_store.reserve(intent=intent, hours=4, now=lane.now)
    grant_id = team_grant_id(INTENT)
    (item,) = [
        item
        for item in lane.world.dynamodb.scan(TableName=GRANTS)["Items"]
        if item.get("grant_id", {}).get("S") == grant_id and "state" in item
    ]
    item["state"] = {"S": state}
    if reason:
        item["reason"] = {"S": reason}
    lane.world.dynamodb.put_item(TableName=GRANTS, Item=item)
    assert lane.world.real_store.read_grant(intent.entitlement_key(), grant_id).state == state


@pytest.mark.parametrize(
    ("state", "reason", "outcome", "closed", "cancelled"),
    [
        *[
            (state, None, "skip", "handed_to_reconcile", None)
            for state in ("active", "removing", "ended", "superseded", "adding", "unclear")
        ],
        ("failed", "broker_no_answer", "deny", "grant_failed", "grant_failed"),
        ("failed", "temporary_active", "deny", "grant_failed", "grant_failed"),
        ("reserved", None, "proceed", None, None),
        (None, None, "proceed", None, None),
    ],
)
def test_the_grant_states(lane, state, reason, outcome, closed, cancelled):
    intent = lane.approved()
    assert lane.dispatch()["outcome"] == "proceed"
    lane.sent(lane.team_queue)
    pending = app_github_authority._pending_store(lane.store)
    pending.record_sent_generation(INTENT, 1, datetime.now(UTC) - timedelta(seconds=1))
    if state is not None:
        _set_grant_state(lane, intent, state, reason)

    result = lane.dispatch()

    assert result["outcome"] == outcome, result
    assert lane.cancellation() == cancelled
    if closed is None:
        assert lane.envelope().operation_generation == 2
    else:
        assert result["reason"] == closed
        assert lane.sent(lane.team_queue) == []
        _closed(lane, closed)


def test_the_dispatch_gates_apply_to_teams(lane):
    lane.approved()
    lane.dispatch()
    lane.sent(lane.team_queue)

    assert lane.dispatch() == {"outcome": "skip", "reason": "already_sent"}
    assert lane.sent(lane.team_queue) == []


@pytest.mark.parametrize("gate", ["dispatch_expired", "dispatch_exhausted"])
def test_the_window_and_the_attempts_end_a_team_request(lane, gate):
    lane.approved()
    key = {"pk": f"INTENT#{INTENT}", "sk": "PENDING"}
    table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY)
    name, value = (
        ("approved_at", pending_mod.iso(lane.now - timedelta(hours=25)))
        if gate == "dispatch_expired"
        else ("attempts", pending_mod.MAX_DISPATCH_ATTEMPTS)
    )
    table.update_item(
        Key=key,
        UpdateExpression="SET #n = :v",
        ExpressionAttributeNames={"#n": name},
        ExpressionAttributeValues={":v": value},
    )

    assert lane.dispatch() == {"outcome": "deny", "reason": gate}

    lane.assert_nothing_signed()
    assert lane.cancellation() == gate
    _closed(lane, gate)


# -- the switches ----------------------------------------------------------------


@pytest.mark.parametrize("state", ["on", "never_enabled", "killed"])
@pytest.mark.parametrize(
    ("flag", "name"), [(TEAM_FLAG, "github_jit.team_requests"), (GRANT_FLAG, "github_jit.grant_enabled")]
)
def test_flag_states(lane, state, flag, name):
    lane.approved()
    lane.repository_request()
    lane.approve(REPO_INTENT, kind="repository")
    if state == "never_enabled":
        lane.monkeypatch.delenv(flag)
    elif state == "killed":
        item = {"flag_name": {"S": name}, "killed": {"BOOL": True}}
        lane.world.dynamodb.put_item(TableName=SWITCHES, Item=item)
        kill_switches.reset_cache()

    result = lane.dispatch()

    if state == "on":
        assert result["outcome"] == "proceed"
    else:
        assert result == {"outcome": "deny", "reason": "granting_paused"}
        lane.assert_nothing_signed()
        assert lane.cancellation() == "granting_paused"
        _closed(lane, "granting_paused")
    repository = lane.dispatch(REPO_INTENT)
    # The team switch never reaches a repository request.
    expected = "proceed" if state == "on" or flag == TEAM_FLAG else "deny"
    assert repository["outcome"] == expected, repository


# -- refusals at execution -----------------------------------------------------


def _list_pointer(lane) -> dict:
    key = {"pk": {"S": CATALOG_POINTER_PK}, "sk": {"S": _layout().pointer_sk("TEAMS")}}
    return lane.world.dynamodb.get_item(TableName=CATALOG, Key=key)["Item"]


def _no_list(lane):
    pointer = _list_pointer(lane)
    lane.world.dynamodb.delete_item(TableName=CATALOG, Key={"pk": pointer["pk"], "sk": pointer["sk"]})


def _stale_list(lane):
    pointer = _list_pointer(lane)
    pointer["published_at"] = {"S": (lane.now - timedelta(minutes=11)).isoformat()}
    lane.world.dynamodb.put_item(TableName=CATALOG, Item=pointer)


def _team_gone(lane):
    lane.publish(*[row for row in standard_teams() if row["id"] != int(TEAM)], at=lane.now + timedelta(seconds=1))


def _no_installation(lane):
    lane.world.dynamodb.delete_item(TableName=POLICY, Key={"authority_key": {"S": f"github_installation#{ORG}"}})


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (_no_list, "team_unavailable"),
        (_stale_list, "team_unavailable"),
        (_team_gone, "team_unavailable"),
        (_no_installation, "installation_unconfigured"),
    ],
)
def test_a_configuration_refusal_keeps_the_request(lane, break_it, reason):
    lane.approved()
    break_it(lane)
    before = datetime.now(UTC)

    assert lane.dispatch() == {"outcome": "deny", "reason": reason}

    lane.assert_nothing_signed()
    assert lane.cancellation() is None
    row = lane.row()
    assert (row["phase"], row["last_reason"], row["target_kind"]) == ("dispatch", reason, "team")
    assert row["pending_due_at"] >= pending_mod.iso(before + timedelta(minutes=10))


def test_a_missing_duration_catalog_cancels(lane):
    lane.approved()
    lane.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], catalog=None)

    assert lane.dispatch() == {"outcome": "deny", "reason": "duration_catalog_unconfigured"}

    lane.assert_nothing_signed()
    assert lane.cancellation() == "reevaluation_denied"
    _closed(lane, "duration_catalog_unconfigured")


def test_a_team_blocked_since_approval_is_cancelled(lane):
    lane.approved()
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    lane.publish(*others, team_row(int(TEAM), privacy="secret"), at=lane.now + timedelta(seconds=1))

    assert lane.dispatch() == {"outcome": "deny", "reason": "team_blocked"}

    lane.assert_nothing_signed()
    assert lane.cancellation() == "ineligible_request"
    _closed(lane, "team_blocked")


def test_a_cancelled_team_request_is_not_claimed(lane):
    lane.approved()
    authority.record_cancellation(
        store=lane.store, intent_id=INTENT, reason="granting_paused", actor_id="test", now=lane.now
    )

    assert lane.dispatch() == {"outcome": "deny", "reason": "cancelled"}

    lane.assert_nothing_signed()
    _closed(lane, "cancelled")
