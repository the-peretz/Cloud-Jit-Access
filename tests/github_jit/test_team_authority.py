"""The authority's decisions on team requests: create, approve, re-evaluate, sign.

The stores, the signing key and the team grant worker are the real ones, on moto.
"""

from __future__ import annotations

import dataclasses
from datetime import timedelta
from types import MappingProxyType, SimpleNamespace
from unittest.mock import Mock, patch

import boto3
import pytest
from moto import mock_aws
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit import authority, followup_nudge, team_authority, team_grant
from src.github_jit.authority import AUTHORITY_APPROVER, GitHubRequestPolicy
from src.github_jit.catalog import SnapshotIncomplete, SnapshotNotPublished
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.policy import PolicyBlocked
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.github_jit.team_catalog import CatalogTeam, TeamSnapshot
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID, TeamFacts
from src.github_jit.team_signing import verify_team_authorization
from src.security.policy_authority import BaselineMissing
from src.security.store import EvidenceReplayStore

from tests.github_jit.test_team_grant import NOW, World
from tests.github_jit.test_team_policy_evaluation import REPO_CATALOG, _inputs, _rule, _workflow

EMAIL = "dana@example.com"
SLACK_ID = "U1"
TEAM = "16000001"
PARENT = 16000002
USER = "42"
REPLAY = "replay"
CONFIG = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
ACTORS = {"slack": SLACK_ID, "web": web_actor_id(EMAIL), "mcp": mcp_actor_id(EMAIL)}

BLOCKED_TEXT = "This team can't be requested through the bot."
UNAVAILABLE_TEXT = "That team isn't available. Pick one from the list."


def facts(team_id=int(TEAM), name="Builders", *, privacy="closed", parent_id=None) -> TeamFacts:
    return TeamFacts(team_id, name, name.lower(), privacy, "organization", parent_id)


def snapshot(*teams, members=(), published_at=NOW) -> TeamSnapshot:
    rows = {team.team_id: CatalogTeam(team, None, frozenset(members)) for team in teams or (facts(),)}
    return TeamSnapshot(MappingProxyType(rows), True, published_at)


BLOCKED_SNAPSHOTS = {
    "renamed": lambda: snapshot(facts(name="Team-X")),
    "moved_under_blocked": lambda: snapshot(facts(parent_id=PARENT), facts(PARENT, "team-parent")),
    "made_secret": lambda: snapshot(facts(privacy="secret")),
}


def identity(surface="slack", *, github_user_id=USER, email=EMAIL):
    return VerifiedGitHubIdentity(
        actor_id=ACTORS[surface], github_user_id=github_user_id, github_login="dana", evidence_ref=f"saml:{email}"
    )


def auto_inputs(**changes):
    """Everything that can approve by itself is on."""
    return _inputs(**{"auto_approve": True, "workflows": [_workflow("member")], "approvers": [SLACK_ID], **changes})


class Harness:
    def __init__(self):
        self.world = World()
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=REPLAY,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        self.replay = EvidenceReplayStore(table_name=REPLAY, region_name="us-east-1")
        self.store = self.world.authority
        self.team_store = self.world.real_store

    def create(self, mode=TEMPORARY, *, surface="slack", intent_id="gh_one", **changes):
        arguments = {
            "store": self.store,
            "team_store": self.team_store,
            "snapshot": snapshot(),
            "config": CONFIG,
            "verified_actor_id": ACTORS[surface],
            "identity": identity(surface),
            "team_id": TEAM,
            "grant_mode": mode,
            "requested_duration_hours": 4 if mode == TEMPORARY else None,
            "justification": "need it",
            "inputs": _inputs(),
            "now": NOW,
            "requester_email": EMAIL,
            "requester_slack_user_id": SLACK_ID,
            "intent_id": intent_id,
            "replay_store": self.replay,
            **changes,
        }
        return team_authority.create_team_request(**arguments)

    def approve(self, intent, *, inputs=None, teams=None):
        def load_inputs(*, role, requester_email, provider):
            assert (role, requester_email, provider) == ("member", EMAIL, GITHUB_TEAM_RULE_PROVIDER)
            return inputs or _inputs()

        return team_authority.authorize_team_request(
            intent,
            store=self.store,
            load_inputs=load_inputs,
            read_snapshot=lambda: teams or snapshot(),
            config=CONFIG,
            now=NOW,
        )

    def reevaluate(self, record, *, hours="approved", inputs=None, teams=None, evaluation=None):
        return team_authority.reevaluate_team(
            store=self.store,
            intent=record.intent,
            approved_duration_hours=record.evaluation["approved_duration_hours"] if hours == "approved" else hours,
            stored_evaluation=evaluation or record.evaluation,
            inputs=inputs or _inputs(),
            snapshot=teams or snapshot(),
            config=CONFIG,
            now=NOW,
        )

    def sign(self, intent, hours, *, now=NOW):
        return team_authority.authorize_team_execution(
            store=self.store,
            signer=self.world.signer,
            intent=intent,
            approved_duration_hours=hours,
            policy_version="8",
            installation_id="9911",
            ttl_seconds=120,
            now=now,
        )

    def decide_approve(self, intent):
        self.store.save_evidence(intent.intent_id, evidence_id="decision", payload={"decision": "approve"}, now=NOW)

    def cancellation(self, intent_id="gh_one"):
        row = self.store.read_evidence(intent_id, "cancellation")
        return None if row is None else row["reason"]

    def stored(self, intent_id="gh_one"):
        return self.store.read_intent_for_action(intent_id)

    def activate(self, intent: TeamIntent, *, stop_at="active"):
        """Walk the bot's own grant for this person and team through the store."""
        key, grant_id = intent.entitlement_key(), team_grant_id(intent.intent_id)
        self.team_store.reserve(intent=intent, hours=4, now=NOW)
        if stop_at == "reserved":
            return
        self.team_store.record_schedule(key, grant_id, schedule_name="s", now=NOW)
        self.team_store.mark_adding(key, grant_id, observed_absent=True, now=NOW)
        self.team_store.record_active(key, grant_id, now=NOW)


@pytest.fixture
def harness(monkeypatch):
    # The grant worker's follow-up invoke is not under test.
    monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **kwargs: None)
    with mock_aws():
        yield Harness()


def other_intent(intent_id="gh_held") -> TeamIntent:
    return TeamIntent(
        intent_id=intent_id,
        identity=identity(),
        actor_id=SLACK_ID,
        organization_id=TEAM_ORGANIZATION_ID,
        team_id=TEAM,
        grant_mode=TEMPORARY,
        requested_duration_hours=4,
        justification="earlier",
        requested_at=NOW,
    )


# -- creation ----------------------------------------------------------------


def test_a_temporary_request_is_stored_with_its_evaluation(harness):
    record = harness.create(intent_id=None, requested_duration_hours=None)

    assert record.intent.intent_id.startswith("gh_")
    assert (record.intent.organization_id, record.intent.team_id) == (TEAM_ORGANIZATION_ID, TEAM)
    assert record.intent.requested_duration_hours == 9
    assert record.evaluation["approved_duration_hours"] == 9
    assert harness.stored(record.intent.intent_id).intent == record.intent
    assert harness.store.read_evidence(record.intent.intent_id, "evaluation")["rule_action"] == "allow"


@pytest.mark.parametrize(
    ("reason", "text", "changes"),
    [
        ("team_blocked", BLOCKED_TEXT, {"snapshot": BLOCKED_SNAPSHOTS["renamed"]()}),
        ("already_member", "You're already in this team.", {"snapshot": snapshot(members=[USER])}),
        ("team_unavailable", UNAVAILABLE_TEXT, {"team_id": "999"}),
        ("team_unavailable", UNAVAILABLE_TEXT, {"team_id": "0016000001"}),
        ("team_unavailable", UNAVAILABLE_TEXT, {"team_id": int(TEAM)}),
        ("team_unavailable", UNAVAILABLE_TEXT, {"snapshot": snapshot(published_at=NOW - timedelta(seconds=601))}),
    ],
    ids=["blocked", "member", "unknown", "leading_zero", "not_text", "stale"],
)
def test_each_refusal_and_its_text(harness, reason, text, changes):
    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(**changes)

    assert (refused.value.reason, refused.value.message) == (reason, text)
    assert harness.stored() is None


def test_a_second_temporary_request_is_refused_with_the_date(harness):
    harness.activate(other_intent())

    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(snapshot=snapshot(members=[USER]))

    assert refused.value.reason == "temporary_active"
    assert refused.value.message == "You already have access until 22 Dec 2026, 16:00 UTC."
    assert harness.stored() is None


def test_a_request_while_one_is_being_added_is_refused(harness):
    harness.activate(other_intent(), stop_at="reserved")

    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(PERMANENT)

    assert refused.value.reason == "add_running"
    assert refused.value.message == "A request for this team is already being applied. Please wait a moment."
    assert harness.stored() is None


def test_permanent_during_temporary_is_allowed(harness):
    harness.activate(other_intent())
    members = snapshot(members=[USER])

    record = harness.create(PERMANENT, snapshot=members)

    assert harness.stored().intent == record.intent
    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(intent_id="gh_two", snapshot=members)
    assert refused.value.reason == "temporary_active"


@pytest.mark.parametrize("github_user_id", [None, ""])
def test_an_unlinked_person_is_refused(harness, github_user_id):
    unlinked = SimpleNamespace(
        actor_id=SLACK_ID, github_user_id=github_user_id, github_login="", evidence_ref=f"saml:{EMAIL}"
    )

    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(identity=unlinked)

    assert refused.value.reason == "not_org_member"
    assert refused.value.message == "You need to be a member of the GitHub organization first."
    assert harness.stored() is None


@pytest.mark.parametrize(
    "changes",
    [{"requester_email": ""}, {"requester_email": None}, {"identity": identity(email="eve@example.com")}],
    ids=["blank", "missing", "someone_else"],
)
def test_the_identity_checks_match_create_request(harness, changes):
    with pytest.raises(authority.RequesterIdentityInconsistent):
        harness.create(**changes)
    assert harness.stored() is None


@pytest.mark.parametrize("providers", [["*"], ["github"]], ids=["wildcard", "repositories"])
def test_a_rule_that_does_not_name_teams_denies(harness, providers):
    with pytest.raises(PolicyBlocked) as blocked:
        harness.create(inputs=_inputs(rules=[_rule(providers=providers, accounts=["*"], permissions=["*"])]))

    assert blocked.value.reason == "ineligible_request"
    assert harness.stored() is None


@pytest.mark.parametrize(
    ("mode", "hours"),
    [("forever", None), (PERMANENT, 4), (PERMANENT, 0), (TEMPORARY, 0)],
    ids=["mode", "permanent_with_hours", "permanent_with_zero", "temporary_zero"],
)
def test_the_intent_is_built_before_the_evaluation(harness, mode, hours):
    with (
        patch.object(authority, "_evaluate_target") as evaluate,
        patch.object(team_authority, "_evaluate_target", evaluate),
    ):
        with pytest.raises(ValueError, match="TeamIntent"):
            harness.create(mode, requested_duration_hours=hours)

    evaluate.assert_not_called()
    assert harness.stored() is None


# -- the block policy --------------------------------------------------------


@pytest.mark.parametrize("change", list(BLOCKED_SNAPSHOTS))
def test_a_blocked_team_is_refused_at_each_point(harness, change):
    blocked = BLOCKED_SNAPSHOTS[change]()
    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(intent_id="gh_never", snapshot=blocked)
    assert refused.value.reason == "team_blocked"
    assert harness.stored("gh_never") is None

    record = harness.create()
    assert harness.approve(record.intent, teams=blocked) == (
        False,
        {"reason": "team_blocked", "classification": "terminal"},
    )
    verdict = harness.reevaluate(record, teams=blocked)

    assert (verdict.outcome, verdict.reason, verdict.approved_duration_hours) == ("deny", "team_blocked", None)
    assert harness.cancellation() == "ineligible_request"
    assert authority.SUBMIT_CANCELLATION_REASON["team_blocked"] == "ineligible_request"


def test_an_unavailable_list_keeps_the_request(harness):
    record = harness.create()
    stale = snapshot(published_at=NOW - timedelta(seconds=601))

    def unreadable():
        raise LookupError("no team list")

    expected = (False, {"reason": "team_unavailable", "classification": "configuration"})
    assert harness.approve(record.intent, teams=stale) == expected
    assert (
        team_authority.authorize_team_request(
            record.intent,
            store=harness.store,
            load_inputs=Mock(),
            read_snapshot=unreadable,
            config=CONFIG,
            now=NOW,
        )
        == expected
    )

    verdict = harness.reevaluate(record, teams=stale)

    assert (verdict.outcome, verdict.reason) == ("deny", "team_unavailable")
    assert harness.cancellation() is None
    assert harness.store.read_evidence("gh_one", "reevaluation") is None


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"rules": []}, "eligibility_revoked"),
        ({"group_ids": None}, "requester_inactive"),
        ({"catalog": None}, "duration_catalog_unconfigured"),
    ],
)
def test_a_refused_evaluation_cancels_as_for_repositories(harness, changes, reason):
    record = harness.create()

    verdict = harness.reevaluate(record, inputs=_inputs(**changes))

    assert (verdict.outcome, verdict.reason) == ("deny", reason)
    assert harness.cancellation() == "reevaluation_denied"


def test_approval_reports_a_missing_baseline_as_configuration(harness):
    record = harness.create()

    def missing(**_):
        raise BaselineMissing("ruleset")

    assert team_authority.authorize_team_request(
        record.intent, store=harness.store, load_inputs=missing, read_snapshot=snapshot, config=CONFIG, now=NOW
    ) == (False, {"reason": "baseline_missing", "classification": "configuration"})


@pytest.mark.parametrize(
    ("reason", "teams"),
    [("team_blocked", change) for change in BLOCKED_SNAPSHOTS.values()]
    + [("team_unavailable", lambda: snapshot(published_at=NOW - timedelta(seconds=601)))],
    ids=[*BLOCKED_SNAPSHOTS, "stale"],
)
def test_the_block_comes_before_the_temporary_grant_exception(harness, reason, teams):
    harness.activate(other_intent())
    listed = teams()
    rows = {key: dataclasses.replace(row, member_ids=frozenset([USER])) for key, row in listed.teams.items()}

    with pytest.raises(team_authority.TeamRefused) as refused:
        harness.create(PERMANENT, snapshot=dataclasses.replace(listed, teams=MappingProxyType(rows)))

    assert refused.value.reason == reason
    assert harness.stored() is None


# -- a permanent request always needs a human --------------------------------


@pytest.mark.parametrize("surface", ["slack", "web", "mcp"])
def test_permanent_is_never_automatic(harness, surface):
    inputs = auto_inputs()
    with patch.object(authority, "_commit_automatic_approval", wraps=authority._commit_automatic_approval) as commit:
        record = harness.create(PERMANENT, surface=surface, inputs=inputs)
        authorized, detail = harness.approve(record.intent, inputs=inputs)
        verdict = harness.reevaluate(record, inputs=inputs)

        commit.assert_not_called()
        assert record.evaluation["requires_human"] is True
        assert authorized is True
        assert detail["requires_human"] is True
        assert detail["approved_duration_hours"] is None
        assert verdict.outcome == "proceed"
        assert harness.store.read_evidence("gh_one", "decision") is None

        # The same inputs do approve a temporary request by themselves, except
        # over MCP, where a team request always waits for another person.
        temporary = harness.create(intent_id="gh_two", surface=surface, inputs=inputs)
        decision = harness.store.read_evidence("gh_two", "decision")
        if surface == "mcp":
            commit.assert_not_called()
            assert temporary.evaluation["approval_floor"] == "mcp"
            assert decision is None
        else:
            commit.assert_called_once()
            assert decision["approver_id"] == AUTHORITY_APPROVER


def test_a_permanent_request_that_was_stored_as_automatic_does_not_proceed(harness):
    record = harness.create(PERMANENT, inputs=auto_inputs())
    edited = {**record.evaluation, "requires_human": False, "approval_mode": "global"}

    verdict = harness.reevaluate(record, inputs=auto_inputs(), evaluation=edited)

    assert (verdict.outcome, verdict.approved_duration_hours) == ("requires_reapproval", None)
    assert harness.cancellation() == "routing_tightened"


# -- hours -------------------------------------------------------------------


def test_permanent_hours_stay_none(harness):
    record = harness.create(PERMANENT)
    assert record.intent.requested_duration_hours is None
    assert record.evaluation["approved_duration_hours"] is None
    assert record.evaluation["maximum_hours"] == 168

    for hours in (None, 4):
        verdict = harness.reevaluate(record, hours=hours)
        assert (verdict.outcome, verdict.approved_duration_hours) == ("proceed", None)


def test_signed_hours_never_exceed_the_catalog(harness):
    record = harness.create()

    verdict = harness.reevaluate(record, hours=169)
    issued = harness.sign(record.intent, verdict.approved_duration_hours)

    assert verify(harness, issued).approved_duration_hours == 168


# -- signing -----------------------------------------------------------------


def verify(harness, issued, *, now=NOW):
    return verify_team_authorization(issued.token, kms_client=harness.world.kms, key_id=harness.world.key_id, now=now)


@pytest.mark.parametrize(("mode", "hours"), [(TEMPORARY, 4), (PERMANENT, None)])
def test_the_envelope(harness, mode, hours):
    record = harness.create(mode)
    now = NOW + timedelta(microseconds=250_000)

    issued = harness.sign(record.intent, hours, now=now)

    envelope = dataclasses.asdict(verify(harness, issued, now=NOW + timedelta(seconds=1)))
    assert envelope == {
        "schema_version": 1,
        "audience": "github-team-grant-worker",
        "action": "add_team_member",
        "request_id": "gh_one",
        "organization_id": TEAM_ORGANIZATION_ID,
        "installation_id": "9911",
        "team_id": TEAM,
        "user_id": USER,
        "grant_mode": mode,
        "approved_duration_hours": hours,
        "policy_version": "8",
        "operation_generation": 1,
        "nonce": issued.nonce,
        "issued_at": NOW,
        "expires_at": NOW + timedelta(seconds=120),
    }
    assert (issued.generation, issued.supersedes) == (1, None)
    assert issued.grant_deadline == now + timedelta(hours=24)

    row = harness.store.read_evidence("gh_one", "authorization")
    assert (row["nonce"], int(row["generation"])) == (issued.nonce, 1)
    assert row["grant_deadline"] == (now + timedelta(hours=24)).isoformat()
    assert row["anchored_at"] == now.isoformat()
    assert row.get("approved_duration_hours") == hours
    assert harness.store.read_evidence("gh_one", "authorization#1") == row


def test_a_second_authorization_keeps_the_deadline(harness):
    record = harness.create()
    harness.decide_approve(record.intent)

    first = harness.sign(record.intent, 4)
    second = harness.sign(record.intent, 4, now=NOW + timedelta(hours=1))

    assert second.grant_deadline == first.grant_deadline == NOW + timedelta(hours=24)
    assert (second.generation, second.supersedes) == (2, 1)
    assert harness.world.add(first.token).reason == "authorization_superseded"


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
def test_the_team_grant_worker_accepts_the_envelope_and_evidence(harness, mode):
    record = harness.create(mode)
    harness.decide_approve(record.intent)
    verdict = harness.reevaluate(record)
    issued = harness.sign(record.intent, verdict.approved_duration_hours)

    result = harness.world.add(issued.token)

    assert result.outcome == team_grant.ACTIVE, result
    grant = harness.team_store.read_grant(record.intent.entitlement_key(), team_grant_id("gh_one"))
    assert grant.state == "active"
    assert grant.expires_at == (NOW + timedelta(hours=4) if mode == TEMPORARY else None)


# -- the request policy ------------------------------------------------------


def repository_intent():
    return GrantIntent(
        intent_id="gh_repo",
        identity=identity(),
        actor_id=SLACK_ID,
        organization_id="1",
        repository_id="R_1",
        role="write",
        requested_duration_hours=4,
        justification="need it",
        requested_at=NOW,
    )


def test_repository_requests_ignore_the_team_policy(harness):
    inputs = _inputs(rules=[_rule(providers=["github"], accounts=["R_1"], permissions=["*"])], catalog=REPO_CATALOG)
    team_policy = Mock()

    plain = GitHubRequestPolicy(store=harness.store, inputs=inputs).authorize_request(repository_intent())
    with_teams = GitHubRequestPolicy(store=harness.store, inputs=inputs, team_policy=team_policy).authorize_request(
        repository_intent()
    )

    assert plain[0] is True
    assert with_teams == plain
    team_policy.assert_not_called()


def test_a_team_request_goes_only_to_the_team_policy(harness):
    intent = other_intent()
    load_inputs = Mock()
    team_policy = Mock(return_value=(True, {"requires_human": True}))

    assert GitHubRequestPolicy(store=harness.store, load_inputs=load_inputs).authorize_request(intent) == (
        False,
        {"reason": "team_requests_unavailable", "classification": "configuration"},
    )
    assert GitHubRequestPolicy(store=harness.store, load_inputs=load_inputs, team_policy=team_policy).authorize_request(
        intent
    ) == (True, {"requires_human": True})
    team_policy.assert_called_once_with(intent)
    load_inputs.assert_not_called()


def _unavailable_lines(caplog) -> list:
    return [r for r in caplog.records if "team_list_unavailable" in r.getMessage()]


@pytest.mark.parametrize(
    "cause", ["configuration", "not_published", "damaged", "stale", "members_write_missing", "unreadable"]
)
def test_the_approval_check_logs_each_cause(harness, caplog, cause):
    record = harness.create()

    def read():
        if cause == "stale":
            return snapshot(published_at=NOW - timedelta(seconds=601))
        if cause == "members_write_missing":
            return dataclasses.replace(snapshot(), members_write=False)
        error = {"configuration": KeyError, "not_published": SnapshotNotPublished, "damaged": SnapshotIncomplete}
        raise error.get(cause, LookupError)("secret detail")

    caplog.clear()
    answer = team_authority.authorize_team_request(
        record.intent, store=harness.store, load_inputs=Mock(), read_snapshot=read, config=CONFIG, now=NOW
    )

    assert answer == (False, {"reason": "team_unavailable", "classification": "configuration"})
    (line,) = _unavailable_lines(caplog)
    assert line.levelname == "WARNING"
    assert line.getMessage() == f"github_jit.team_approval.team_list_unavailable intent_id=gh_one cause={cause}"
    assert line.exc_info is None
    assert "secret detail" not in caplog.text


def test_a_usable_list_logs_no_cause(harness, caplog):
    record = harness.create()
    caplog.clear()

    assert harness.approve(record.intent)[0]
    assert _unavailable_lines(caplog) == []
