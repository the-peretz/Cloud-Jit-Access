"""scripts/github_jit_resolve.py -- closing a grant whose access is already gone.

The unfreeze command's fakes stand in for GitHub, the sync broker and STS.
"""

import json
from datetime import timedelta

import pytest
from scripts import github_jit_resolve as resolve
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import OperationLifecycleState
from src.github_jit.reconcile import reconcile_due_work

from tests.github_jit.test_reconcile import dynamodb, entitlements  # noqa: F401 -- pytest fixtures
from tests.scripts.test_github_jit_unfreeze import KEY, NOW, SEEDED_AT, World, _baseline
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


def test_the_runbook_names_every_refusal():
    text = (REPO_ROOT / "docs/runbooks/github-jit-resolve.md").read_text()
    for token in ("github_jit_resolve", "--confirm", "--repository-gone", *resolve.REFUSAL_REASONS):
        assert token in text
