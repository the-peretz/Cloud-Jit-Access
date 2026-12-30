"""scripts/github_jit_resolve.py -- closing a grant whose access is already gone.

The unfreeze command's fakes stand in for GitHub, the sync broker and STS.
"""

import json
from datetime import timedelta

import pytest
from scripts import github_jit_resolve as resolve
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import OperationLifecycleState, ProviderOutcome, VerifiedGitHubIdentity
from src.github_jit.reconcile import reconcile_due_work
from src.github_jit.team_entitlement_store import TeamEntitlementStore
from src.github_jit.team_models import TeamIntent, team_grant_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

from tests.github_jit.test_client import http_error, json_response
from tests.github_jit.test_reconcile import dynamodb, entitlements  # noqa: F401 -- pytest fixtures
from tests.scripts.test_github_jit_unfreeze import KEY, NOW, SEEDED_AT, RoutedOpener, World, _baseline
from tests.terraform._hcl import REPO_ROOT

LATER = NOW + timedelta(hours=1)


class RemovalWorld(World):
    """A standing ``read`` with an expired ``write`` grant still being removed."""

    def seed(self):
        self.build(saved="read")

    def build(self, *, saved="read", expires_at=None):
        self.clear()
        self.store.save_first_baseline(KEY, _baseline(saved, SEEDED_AT), now=SEEDED_AT)
        self.land(grant_id="g-1", expires_at=expires_at or NOW - timedelta(minutes=30))
        self.begin("revoke-g-1", state=OperationLifecycleState.REVOCATION_PENDING, at=NOW - timedelta(minutes=20))
        self.live_role = None

    @property
    def live_role(self):
        return self.opener.live_role

    @live_role.setter
    def live_role(self, value):
        self.opener.live_role = value

    def run(self, *extra, capsys, now=NOW):
        code = resolve.main(
            ["--key", KEY, "--reason", "removed by hand", *extra],
            store=self.store,
            lambda_client=self.lambda_client,
            sts_client=self.sts,
            opener=self.opener,
            now=now,
        )
        return code, capsys.readouterr()

    def grant(self):
        return self.store.read_active_grants_for_action(KEY)[0]

    def sweep(self):
        return reconcile_due_work(
            entitlement_store=self.store,
            sqs_client=_Queue(),
            revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/revoke",
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
            sweep_id="sweep-1",
            now=LATER,
            alert=lambda **fields: None,
        )


class _Queue:
    def send_message(self, **kwargs):
        return {"MessageId": "m"}


@pytest.fixture
def world(dynamodb, entitlements):  # noqa: F811
    built = RemovalWorld(dynamodb, entitlements)
    return built


def _fingerprint(world, capsys, *extra):
    code, output = world.run(*extra, capsys=capsys)
    assert code == 0, output.err
    return json.loads(output.out)["fingerprint"]


def test_a_dry_run_writes_nothing(world, capsys):
    before = world.all_items()

    code, output = world.run(capsys=capsys)

    assert code == 0 and json.loads(output.out)["applied"] is False
    assert world.all_items() == before


def test_an_applied_resolution_is_recorded_and_the_next_sweep_closes_the_grant(world, capsys):
    fingerprint = _fingerprint(world, capsys)

    code, output = world.run("--confirm", fingerprint, capsys=capsys)
    assert code == 0, output.err
    [marker] = world.store.read_resolutions(KEY)
    assert (marker["action"], marker["approver"], marker["reason"]) == ("verify", world.caller_arn, "removed by hand")

    world.sweep()

    assert world.grant().revoked
    assert world.store.read_operation_for_action(KEY).state is OperationLifecycleState.REVOKED
    assert world.store.read_resolutions(KEY) == []


@pytest.mark.parametrize("live_role", ["write", "maintain"])
def test_access_above_the_saved_role_is_refused(world, capsys, live_role):
    world.live_role = live_role

    code, output = world.run(capsys=capsys)

    assert code == 2 and "access_still_present" in output.err


def test_the_standing_role_still_in_place_is_accepted(world, capsys):
    world.live_role = "read"

    assert world.run(capsys=capsys)[0] == 0


def test_a_running_grant_is_refused(world, capsys):
    world.build(expires_at=NOW + timedelta(hours=1))

    code, output = world.run(capsys=capsys)

    assert code == 2 and "grant_active" in output.err


def test_a_changed_plan_is_not_applied(world, capsys):
    fingerprint = _fingerprint(world, capsys)
    world.live_role = "read"

    code, output = world.run("--confirm", fingerprint, capsys=capsys)

    assert code == 2 and "plan_changed" in output.err
    assert world.store.read_resolutions(KEY) == []


def test_a_second_decision_waits_for_the_sweep(world, capsys):
    world.run("--confirm", _fingerprint(world, capsys), capsys=capsys)

    code, output = world.run(capsys=capsys)

    assert code == 2 and "resolution_pending" in output.err


def test_an_unreadable_repository_needs_the_operators_statement(world, capsys):
    world.opener.repository = (404, {"message": "Not Found"})

    code, output = world.run(capsys=capsys)
    assert code == 2 and "repository_unresolved" in output.err

    fingerprint = _fingerprint(world, capsys, "--repository-gone")
    assert world.run("--repository-gone", "--confirm", fingerprint, capsys=capsys)[0] == 0
    [marker] = world.store.read_resolutions(KEY)
    assert marker["evidence_ref"] == "operator-attested://repository-gone/9"
    world.sweep()
    assert world.grant().revoked


@pytest.mark.parametrize(
    ("repository", "refusal"),
    [
        ((200, {"id": 9, "owner": {"id": 77}, "node_id": "R_node"}), "repository_still_present"),
        ((500, {}), "repository_unresolved"),
    ],
)
def test_a_repository_cannot_be_declared_gone_while_it_may_be_there(world, capsys, repository, refusal):
    world.opener.repository = repository

    code, output = world.run("--repository-gone", capsys=capsys)

    assert code == 2 and refusal in output.err


def test_a_gone_account_needs_the_operators_statement(world, capsys):
    world.opener.user = (404, {"message": "Not Found"})

    code, output = world.run(capsys=capsys)
    assert code == 2 and "user_unresolved" in output.err

    fingerprint = _fingerprint(world, capsys, "--account-gone")
    assert world.run("--account-gone", "--confirm", fingerprint, capsys=capsys)[0] == 0
    [marker] = world.store.read_resolutions(KEY)
    assert marker["evidence_ref"] == "operator-attested://account-gone/4242"
    world.sweep()
    assert world.grant().revoked


@pytest.mark.parametrize(
    ("user", "refusal"),
    [((200, {"id": 4242, "login": "someone"}), "account_still_present"), ((500, {}), "user_unresolved")],
)
def test_an_account_cannot_be_declared_gone_while_it_may_be_there(world, capsys, user, refusal):
    world.opener.user = user

    code, output = world.run("--account-gone", capsys=capsys)

    assert code == 2 and refusal in output.err


@pytest.fixture
def team_store(dynamodb):  # noqa: F811
    keys = (("pk", "S"), ("sk", "S"))
    dynamodb.create_table(
        TableName="team-entitlements",
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": name, "AttributeType": kind} for name, kind in keys],
    )
    return TeamEntitlementStore(table_name="team-entitlements", dynamodb_client=dynamodb)


def _team_grant(team_store, *, removing=True):
    intent = TeamIntent(
        intent_id="t1",
        identity=VerifiedGitHubIdentity(
            actor_id="U1", github_user_id="4242", github_login="someone", evidence_ref="saml:s"
        ),
        actor_id="U1",
        organization_id=TEAM_ORGANIZATION_ID,
        team_id="123",
        grant_mode="temporary",
        requested_duration_hours=4,
        justification="t",
        requested_at=SEEDED_AT,
    )
    key, grant_id = intent.entitlement_key(), team_grant_id("t1")
    team_store.reserve(intent=intent, hours=4, now=SEEDED_AT)
    team_store.record_schedule(key, grant_id, schedule_name="s", now=SEEDED_AT)
    team_store.mark_adding(key, grant_id, observed_absent=True, now=SEEDED_AT)
    team_store.record_active(key, grant_id, now=SEEDED_AT)
    if removing:
        team_store.begin_removal(key, grant_id, reason="expired", early=True, now=SEEDED_AT)
    return key, grant_id


def _run_team(world, team_store, capsys, key, *extra):
    code = resolve.main(
        ["--key", key, "--reason", "account deleted", *extra],
        team_store=team_store,
        lambda_client=world.lambda_client,
        sts_client=world.sts,
        opener=world.opener,
        now=NOW,
    )
    return code, capsys.readouterr()


def test_a_team_grant_of_a_gone_account_is_ended(world, team_store, capsys):
    key, grant_id = _team_grant(team_store)
    world.opener.user = (404, {"message": "Not Found"})

    code, output = _run_team(world, team_store, capsys, key, "--account-gone")
    assert code == 0, output.err
    assert team_store.read_grant(key, grant_id).state == "removing"

    fingerprint = json.loads(output.out)["fingerprint"]
    code, output = _run_team(world, team_store, capsys, key, "--account-gone", "--confirm", fingerprint)

    assert code == 0, output.err
    assert team_store.read_grant(key, grant_id).state == "ended"
    assert team_store.read_current(key) == {}
    stored = team_store._item(key, f"GRANT#{grant_id}")
    assert stored["resolved_by"] == {"S": world.caller_arn}
    assert stored["resolution_note"] == {"S": "account deleted"}


@pytest.mark.parametrize(
    ("removing", "user", "flags", "refusal"),
    [
        (True, (404, {}), (), "account_gone_required"),
        (True, (200, {"id": 4242, "login": "someone"}), ("--account-gone",), "account_still_present"),
        (False, (404, {}), ("--account-gone",), "no_pending_removal"),
    ],
)
def test_a_team_grant_is_otherwise_left_alone(world, team_store, capsys, removing, user, flags, refusal):
    key, grant_id = _team_grant(team_store, removing=removing)
    before = team_store.read_grant(key, grant_id)
    world.opener.user = user

    code, output = _run_team(world, team_store, capsys, key, *flags)

    assert code == 2 and refusal in output.err
    assert team_store.read_grant(key, grant_id) == before


class InvitationWorld(RemovalWorld):
    """A grant of ``write`` that GitHub answered with an invitation."""

    def seed(self):
        self.clear()
        self.store.save_first_baseline(KEY, _baseline(None, SEEDED_AT), now=SEEDED_AT)
        operation = self.begin("n-1")
        announced = self.store.record_call_in_flight(
            KEY,
            operation_id=operation.operation_id,
            expected_generation=operation.generation,
            grant_id="g-1",
            role="write",
            now=SEEDED_AT,
            lease_owner="worker",
            lease_expires_at=NOW,
        )
        self.store.advance_generation(
            KEY,
            operation_id=announced.operation_id,
            expected_generation=announced.generation,
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            now=SEEDED_AT,
            manual_review=True,
            resolution_reason="invitation_created",
        )
        repository = {"id": 9, "name": "repo", "node_id": "R_node", "owner": {"id": 77, "login": "acme"}}
        self.opener = _InvitationOpener(self.log)
        self.opener.repository = (200, repository)
        self.live_role = None


class _InvitationOpener(RoutedOpener):
    invitations = (200, [])

    def __call__(self, request, timeout):
        if "/repos/acme/repo/invitations" not in request.full_url:
            return super().__call__(request, timeout)
        self.requests.append(request)
        status, body = self.invitations
        if status >= 400:
            raise http_error(status, body)
        return json_response(status, body)


@pytest.fixture
def invited(dynamodb, entitlements):  # noqa: F811
    return InvitationWorld(dynamodb, entitlements)


def test_an_unconfirmed_invitation_is_closed_and_frees_the_entitlement(invited, capsys):
    invited.opener.invitations = (200, [{"id": 5, "invitee": {"id": 1}}])
    fingerprint = _fingerprint(invited, capsys)

    code, output = invited.run("--confirm", fingerprint, capsys=capsys)
    assert code == 0, output.err
    invited.sweep()

    operation = invited.store.read_operation_for_action(KEY)
    assert operation.state is OperationLifecycleState.REVOKED
    assert not operation.manual_review
    invited.begin("n-2", at=LATER)


@pytest.mark.parametrize(
    ("invitations", "live_role", "refusal"),
    [
        ((200, [{"id": 5, "invitee": {"id": 4242}}]), None, "invitation_pending"),
        ((200, [{"id": 5, "invitee": None}]), None, "invitations_unresolved"),
        ((500, {}), None, "invitations_unresolved"),
        ((200, []), "read", "access_still_present"),
    ],
)
def test_an_invitation_outcome_needs_live_proof(invited, capsys, invitations, live_role, refusal):
    invited.opener.invitations = invitations
    invited.live_role = live_role
    before = invited.all_items()

    code, output = invited.run(capsys=capsys)

    assert code == 2 and refusal in output.err
    assert invited.all_items() == before


def test_the_runbook_names_every_refusal():
    text = (REPO_ROOT / "docs/runbooks/github-jit-resolve.md").read_text()
    for token in ("github_jit_resolve", "--confirm", "--repository-gone", "--account-gone", *resolve.REFUSAL_REASONS):
        assert token in text
