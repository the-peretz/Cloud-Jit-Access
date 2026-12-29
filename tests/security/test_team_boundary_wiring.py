"""The boundary on team requests: decide, submit, expire and follow up.

The boundary's own store builders, the dispatchers and the published team list
are the real ones, on moto. Flag states come from the ``FLAG_*`` variables and a
real kill row. Only the policy documents and Slack are stood in for.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import re
import subprocess
import sys
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from moto import mock_aws
from src.core import kill_switches
from src.github_jit import pending
from src.github_jit.authority_store import UnsupportedTargetKind
from src.github_jit.catalog import CatalogStore
from src.github_jit.team_models import PERMANENT, TEMPORARY
from src.security.decision_dispatch import DecisionRefused, dispatch_decision
from src.security.evidence import Action, VerifiedSlackAction, intent_digest
from src.security.policy_authority import ADMIN_USERS_KEY
from src.security.submission_dispatch import SubmissionRefused, dispatch_submission

from tests.github_jit.test_app_authority_teams import APPROVER, INTENT, REPO_INTENT, TEAM, Lane
from tests.github_jit.test_team_catalog import standard_teams, team_row
from tests.github_jit.test_team_policy_evaluation import _inputs, _rule
from tests.security.test_github_followup_teams import CHANNEL, Slack

REPO_ROOT = Path(__file__).parents[2]
REQUESTER = "U1"
TEAM_FLAG = "FLAG_GITHUB_JIT_TEAM_REQUESTS"


def _simple_table(name: str, key: str) -> None:
    boto3.client("dynamodb", region_name="us-east-1").create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
    )


class Boundary(Lane):
    """The authority harness, plus what the boundary alone reads."""

    def __init__(self, monkeypatch):
        super().__init__(monkeypatch)
        _simple_table("replay", "replay_key")
        _simple_table("protected", "message_key")
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="entitlements",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        for name, value in {
            "EVIDENCE_REPLAY_TABLE": "replay",
            "PROTECTED_MESSAGES_TABLE": "protected",
            "GITHUB_ENTITLEMENTS_TABLE": "entitlements",
        }.items():
            monkeypatch.setenv(name, value)
        self.policy.put(ADMIN_USERS_KEY, [APPROVER], expected_version=None, updated_by="admin", now=self.now)
        self.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])])

        import src.app_identity_boundary as boundary

        self.boundary = boundary

    def auto_decision(self, intent_id=INTENT):
        """The decision row creation writes for a request approved at once."""
        payload = {"decision": "approve", "approver_id": "authority:auto", "policy_version": "8"}
        self.store.save_evidence(intent_id, evidence_id="decision", payload=payload, now=self.now)

    def stores(self):
        return self.boundary._get_decision_stores(bounded=True)

    def evidence(self, intent, action, *, actor=APPROVER, digest_of=None) -> VerifiedSlackAction:
        now = datetime.now(UTC)
        return VerifiedSlackAction(
            actor_id=actor,
            workspace_id="T1",
            action=action,
            intent_id=intent.intent_id,
            claimed_intent_digest=intent_digest(digest_of or intent),
            replay_key=f"k-{action.value}",
            signed_at=now,
            expires_at=now + timedelta(minutes=5),
            body_sha256="a" * 64,
            channel_id="C1",
            message_ts="1.2",
        )

    def submit(self, intent):
        stores = self.stores()
        return dispatch_submission(
            self.evidence(intent, Action.SUBMIT, actor=REQUESTER),
            authority_store=stores["authority_store"],
            replay_store=stores["replay_store"],
            gateway=Mock(),
            request_policy=stores["request_policy"],
            accepting=lambda: True,
            now=datetime.now(UTC),
        )

    def decide(self, intent, action, **changes):
        stores = self.stores()
        return dispatch_decision(
            self.evidence(intent, action, **changes),
            authority_store=stores["authority_store"],
            replay_store=stores["replay_store"],
            gateway=Mock(),
            policy_authority=stores["policy_authority"],
            request_policy=stores["request_policy"],
            now=datetime.now(UTC),
        )

    def raw_row(self, intent_id=INTENT, sk="PENDING") -> dict | None:
        table = boto3.resource("dynamodb", region_name="us-east-1").Table("authority")
        return table.get_item(Key={"pk": f"INTENT#{intent_id}", "sk": sk}, ConsistentRead=True).get("Item")

    def decision(self, intent_id=INTENT) -> dict | None:
        return self.store.read_evidence(intent_id, "decision")

    def rename_team_to_blocked(self):
        others = [row for row in standard_teams() if row["id"] != int(TEAM)]
        self.publish(*others, team_row(int(TEAM), privacy="secret"), at=self.now + timedelta(seconds=1))

    def follow_up_deps(self):
        return self.boundary._followup_deps()


@pytest.fixture
def harness(monkeypatch):
    kill_switches.reset_cache()
    with mock_aws():
        yield Boundary(monkeypatch)
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


def _request(harness, kind, mode=TEMPORARY):
    return harness.request(mode) if kind == "team" else harness.repository_request()


# -- decisions ----------------------------------------------------------------


@pytest.mark.parametrize("mode", [TEMPORARY, PERMANENT])
@pytest.mark.parametrize(("action", "phase"), [(Action.APPROVE, "dispatch"), (Action.DENY, "closed")])
def test_approve_and_deny_a_team_request(harness, mode, action, phase):
    intent = harness.request(mode)
    harness.submit(intent)

    harness.decide(intent, action)

    assert harness.decision()["decision"] == action.value
    row = harness.raw_row()
    assert (row["phase"], row["target_kind"]) == (phase, "team")


@pytest.mark.parametrize("phase", ["dispatch", "closed"])
@pytest.mark.parametrize("kind", ["repository", "team"])
def test_a_late_second_decision_is_answered_cleanly(harness, kind, phase):
    intent = _request(harness, kind)
    harness.store.save_evidence(intent.intent_id, evidence_id="submission", payload={}, now=harness.now)
    first = {"decision": "approve", "approver_id": "authority:auto", "policy_version": "8"}
    harness.store.save_evidence(intent.intent_id, evidence_id="decision", payload=first, now=harness.now)
    # Neither row carries ``approval_deadline``.
    if phase == "dispatch":
        put = pending.dispatch_put_from_submit(
            "authority", intent.intent_id, now=harness.now, approved_at=harness.now, target_kind=kind
        )
    else:
        put = pending.closed_put(
            "authority", intent.intent_id, now=harness.now, closed_reason="x", condition="deny", target_kind=kind
        )
        del put["Put"]["ConditionExpression"], put["Put"]["ExpressionAttributeValues"]
    harness.world.dynamodb.transact_write_items(TransactItems=[put])
    before = harness.raw_row(intent.intent_id)

    with pytest.raises(DecisionRefused) as refused:
        harness.decide(intent, Action.APPROVE)

    assert refused.value.reason == "already_decided"
    assert harness.decision(intent.intent_id) == first
    assert harness.raw_row(intent.intent_id) == before


def test_a_repository_button_cannot_decide_a_team_request(harness):
    intent = harness.request()
    harness.submit(intent)
    other = dataclasses.replace(harness.repository_request(), intent_id=intent.intent_id)

    with pytest.raises(DecisionRefused) as refused:
        harness.decide(intent, Action.APPROVE, digest_of=other)

    assert refused.value.reason == "intent_digest_mismatch"
    assert harness.decision() is None
    assert harness.raw_row()["phase"] == "approval"


@pytest.mark.parametrize("off", ["variable", "kill_row"])
def test_an_approval_made_while_the_flag_is_off_is_recorded(harness, monkeypatch, off):
    """The authority closes it as ``granting_paused``; the boundary adds no check."""
    intent = harness.request()
    harness.submit(intent)
    if off == "variable":
        monkeypatch.setenv(TEAM_FLAG, "false")
    else:
        boto3.client("dynamodb", region_name="us-east-1").put_item(
            TableName="switches", Item={"flag_name": {"S": "github_jit.team_requests"}, "killed": {"BOOL": True}}
        )
    kill_switches.reset_cache()

    harness.decide(intent, Action.APPROVE)

    assert harness.decision()["decision"] == "approve"
    assert (harness.raw_row()["phase"], harness.raw_row()["target_kind"]) == ("dispatch", "team")


def test_a_permanent_approval_stores_no_hours(harness):
    intent = harness.request(PERMANENT)
    harness.submit(intent)

    outcome = harness.decide(intent, Action.APPROVE)

    assert "approved_duration_hours" not in harness.decision()
    assert "approved_duration_hours" not in outcome.result


def test_a_temporary_approval_stores_the_hours(harness):
    intent = harness.request(TEMPORARY)
    harness.submit(intent)

    harness.decide(intent, Action.APPROVE)

    assert harness.decision()["approved_duration_hours"] == 4


# -- a team that became blocked ------------------------------------------------


def test_a_blocked_team_cannot_be_approved(harness):
    """The confirm click cancels the request, so there is nothing to approve."""
    intent = harness.request()
    harness.rename_team_to_blocked()

    with pytest.raises(SubmissionRefused) as refused:
        harness.submit(intent)

    assert (refused.value.reason, refused.value.cancelled) == ("team_blocked", True)
    assert harness.store.read_evidence(INTENT, "cancellation")["reason"] == "ineligible_request"
    with pytest.raises(DecisionRefused) as late:
        harness.decide(intent, Action.APPROVE)
    assert late.value.reason == "intent_cancelled"
    assert harness.decision() is None


def test_an_approve_click_on_a_team_blocked_while_waiting_records_nothing(harness):
    intent = harness.request()
    harness.submit(intent)
    harness.rename_team_to_blocked()

    with pytest.raises(DecisionRefused) as refused:
        harness.decide(intent, Action.APPROVE)

    assert refused.value.reason == "team_blocked"
    assert harness.decision() is None
    assert harness.raw_row()["phase"] == "approval"


# -- expiry and submission -----------------------------------------------------


def test_expiry_keeps_the_team_kind(harness):
    from src.security.github_followup import expire_if_due, read_snapshot

    intent = harness.request(PERMANENT)
    harness.submit(intent)
    deps = dataclasses.replace(harness.follow_up_deps(), now=datetime.now(UTC) + timedelta(hours=49))

    assert expire_if_due(read_snapshot(INTENT, deps), deps) == "expired"

    row = harness.raw_row()
    assert (row["phase"], row["closed_reason"], row["target_kind"]) == ("closed", "approval_expired", "team")


@pytest.mark.parametrize(("auto", "route", "phase"), [(False, "approval", "approval"), (True, "execute", "dispatch")])
def test_both_submit_routes_keep_the_team_kind(harness, auto, route, phase):
    intent = harness.request()
    if auto:
        harness.auto_decision()

    outcome = harness.submit(intent)

    assert outcome.route == route
    row = harness.raw_row()
    assert (row["phase"], row["target_kind"]) == (phase, "team")


def test_repository_pending_calls_are_unchanged(harness, monkeypatch):
    from src.security.github_followup import expire_if_due, read_snapshot

    calls: list[tuple[str, set]] = []

    def spy(name):
        real = getattr(pending, name)

        def record(*args, **kwargs):
            calls.append((name, set(kwargs)))
            return real(*args, **kwargs)

        monkeypatch.setattr(pending, name, record)

    for name in ("approval_put", "dispatch_put_from_submit", "dispatch_put_on_approve", "closed_put"):
        spy(name)

    def stored(intent_id):
        intent = dataclasses.replace(harness.repository_request_intent, intent_id=intent_id)
        stores = harness.stores()
        stores["authority_store"].save_intent(intent, now=harness.now)
        harness.store.save_evidence(
            intent_id, evidence_id="evaluation", payload=harness.repository_evaluation, now=harness.now
        )
        return intent

    first = harness.repository_request()
    harness.repository_request_intent = first
    harness.repository_evaluation = harness.store.read_evidence(REPO_INTENT, "evaluation")
    harness.submit(first)
    harness.decide(first, Action.APPROVE)
    denied = stored("gh_denied")
    harness.submit(denied)
    harness.decide(denied, Action.DENY)
    expired = stored("gh_expired")
    harness.submit(expired)
    deps = dataclasses.replace(harness.follow_up_deps(), now=datetime.now(UTC) + timedelta(hours=49))
    assert expire_if_due(read_snapshot("gh_expired", deps), deps) == "expired"
    executed = stored("gh_executed")
    harness.auto_decision("gh_executed")
    assert harness.submit(executed).route == "execute"

    submitted = {"submitted_at"}
    assert calls == [
        ("approval_put", submitted),
        ("dispatch_put_on_approve", {"now", "approval_deadline"}),
        ("approval_put", submitted),
        ("closed_put", {"now", "closed_reason", "condition"}),
        ("approval_put", submitted),
        ("closed_put", {"now", "closed_reason", "condition"}),
        ("dispatch_put_from_submit", {"now", "approved_at"}),
    ]


# -- follow-up -----------------------------------------------------------------


def test_the_follow_up_posts_the_team_card(harness, monkeypatch):
    from src.security.slack_gateway import SlackGateway

    intent = harness.request(PERMANENT)
    harness.submit(intent)
    slack = Slack()
    gateway = SlackGateway(slack_client=slack, protected_store=harness.stores()["protected_store"])
    monkeypatch.setattr(harness.boundary, "_get_gateway", lambda: gateway)
    monkeypatch.setattr("src.services.dynamo.get_config_value", {"approval_channel": CHANNEL}.get)

    result = harness.boundary.handle_github_jit_followup({"intent_id": INTENT})

    assert result["status"] == "awaiting_approval"
    (post,) = slack.posts(CHANNEL)
    assert f"`team{TEAM}` (id `{TEAM}`)" in post["blocks"][1]["text"]["text"]
    assert harness.raw_row()["target_kind"] == "team"


def _count_list_reads(monkeypatch) -> list:
    reads = []
    real = CatalogStore.query_generation

    def count(self, **kwargs):
        reads.append(kwargs)
        return real(self, **kwargs)

    monkeypatch.setattr(CatalogStore, "query_generation", count)
    return reads


def test_the_team_list_is_read_once_per_invocation(harness, monkeypatch):
    harness.publish()
    reads = _count_list_reads(monkeypatch)
    deps = harness.follow_up_deps()
    assert reads == []

    assert [deps.team_name(TEAM), deps.team_name(TEAM), deps.team_name("999999")] == [
        f"team{TEAM}",
        f"team{TEAM}",
        None,
    ]

    assert len(reads) == 1


def test_a_missing_team_list_gives_no_name_and_is_not_read_again(harness, monkeypatch, caplog):
    from src.github_jit import team_catalog

    attempts = []
    real = team_catalog.read_team_snapshot

    def read(store):
        attempts.append(store)
        return real(store)

    monkeypatch.setattr(team_catalog, "read_team_snapshot", read)
    deps = harness.follow_up_deps()

    assert [deps.team_name(TEAM), deps.team_name(TEAM)] == [None, None]

    assert len(attempts) == 1
    assert "github_jit.followup.team_list_unreadable exception_class=" in caplog.text


def test_the_follow_up_reads_team_grants_from_the_team_table(harness):
    intent = harness.request()
    deps = harness.follow_up_deps()

    assert deps.read_team_grant(intent.entitlement_key(), "g-none") is None
    harness.world.real_store.reserve(intent=intent, hours=4, now=harness.now)
    grant = deps.read_team_grant(intent.entitlement_key(), f"g-{INTENT}")

    assert grant.intent_id == INTENT


# -- the flag ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("accept", "team", "killed", "expected"),
    [
        ("true", "true", None, True),
        ("true", "false", None, False),
        ("false", "true", None, False),
        ("true", "true", "github_jit.team_requests", False),
        ("true", "true", "github_jit.accept_requests", False),
    ],
)
def test_team_requests_need_both_switches(harness, monkeypatch, accept, team, killed, expected):
    from src.security.web_github import team_requests_enabled

    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", accept)
    monkeypatch.setenv(TEAM_FLAG, team)
    if killed:
        boto3.client("dynamodb", region_name="us-east-1").put_item(
            TableName="switches", Item={"flag_name": {"S": killed}, "killed": {"BOOL": True}}
        )
    kill_switches.reset_cache()

    assert team_requests_enabled() is expected


# -- what stays off the team path ----------------------------------------------


def _grant_worker_store(monkeypatch):
    from src import app_github_grant

    for name in ("GITHUB_GRANT_BROKER_FUNCTION_NAME", "GITHUB_REVOKE_QUEUE_ARN", "GITHUB_EXPIRY_SCHEDULER_ROLE_ARN"):
        monkeypatch.setenv(name, "x")
    return app_github_grant._build_clients()["authority_store"]


def _read_by_reservation(monkeypatch, intent_id):
    from src.github_jit.scheduling import reserve_expiry_delivery

    reserve_expiry_delivery(
        authority_store=_grant_worker_store(monkeypatch),
        entitlement_store=Mock(),
        scheduler_client=Mock(),
        intent_id=intent_id,
        entitlement_key="k",
        organization_id="1",
        grant_id="g-1",
        expected_generation=1,
        revoke_queue_arn="x",
        scheduler_role_arn="x",
        now=datetime.now(UTC),
    )


def _verifier(intent_id):
    return Mock(verify=Mock(return_value=Mock(request_id=intent_id)))


def _read_by_grant(monkeypatch, intent_id):
    from src.github_jit import grant
    from src.github_jit.grant import execute_grant

    # Past the claim, which reads the request itself, to the worker's own read.
    claim = Mock(replayed=False, authorization=Mock(request_id=intent_id))
    monkeypatch.setattr(grant, "consume_authorization", Mock(return_value=claim))

    execute_grant(
        "token",
        verifier=_verifier(intent_id),
        authority_store=_grant_worker_store(monkeypatch),
        entitlement_store=Mock(),
        catalog_store=Mock(),
        lambda_client=Mock(),
        scheduler_client=Mock(),
        broker_function_name="x",
        organization_logins={},
        admit_organization=lambda organization_id: None,
        invocation_deadline=datetime.now(UTC) + timedelta(minutes=1),
        config=Mock(),
        now=datetime.now(UTC),
        worker_id="w",
        revoke_queue_arn="x",
        scheduler_role_arn="x",
    )


def _read_by_consume(monkeypatch, intent_id):
    from src.github_jit.authority import consume_authorization

    consume_authorization(
        "token",
        verifier=_verifier(intent_id),
        authority_store=_grant_worker_store(monkeypatch),
        entitlement_store=Mock(),
        now=datetime.now(UTC),
        lease_owner="w",
        lease_expires_at=datetime.now(UTC),
    )


def _read_by_broker(monkeypatch, intent_id):
    from src import app_github_broker

    monkeypatch.setenv("GITHUB_APPS", "10000001:1:arn:aws:secretsmanager:us-east-1:123456789012:secret:x-AbCdEf")
    app_github_broker._build_broker()._grant_authority(intent_id)


@pytest.mark.parametrize("read", [_read_by_reservation, _read_by_grant, _read_by_consume, _read_by_broker])
def test_repository_only_readers_refuse_team_rows(harness, monkeypatch, read):
    harness.request()

    with pytest.raises(UnsupportedTargetKind):
        read(monkeypatch, INTENT)


def test_the_boundary_cannot_write_team_grants():
    from tests.terraform._hcl import all_tf_text, no_comments
    from tests.terraform.test_github_jit import _strings

    statements = []
    for text in all_tf_text().values():
        for chunk in no_comments(text).split('resource "aws_iam_role_policy" ')[1:]:
            policy = chunk.split("\nresource ", maxsplit=1)[0]
            if not re.search(r"role\s*=\s*aws_iam_role\.slack_boundary_exec\.", policy):
                continue
            statements += [part for part in policy.split("Effect") if "github_team_entitlements" in part]

    granted = [
        (_strings(re.search(r"Action\s*=\s*\[([^\]]*)\]", part)[1]), re.search(r"Resource\s*=\s*\[([^\]]*)\]", part)[1])
        for part in statements
    ]
    assert [(actions, resources.strip().rstrip(",")) for actions, resources in granted] == [
        (["dynamodb:GetItem"], "aws_dynamodb_table.github_team_entitlements.arn"),
        (["dynamodb:Query"], '"${aws_dynamodb_table.github_team_entitlements.arn}/index/subject-index"'),
    ]


# -- the warm-up ---------------------------------------------------------------

_PROBE = textwrap.dedent(
    """
    import json
    import sys
    import src.app_identity_boundary as b

    TEAM = ("src.github_jit.target_kinds", "src.github_jit.team_models", "src.github_jit.team_policy")
    before = [m for m in TEAM if m in sys.modules]
    b._warm()
    print("PROBE" + json.dumps({"before": before, "after": [m for m in TEAM if m in sys.modules]}))
    """
)


def test_the_warm_up_names_the_team_modules():
    """By name: today the store build loads them too, so the load alone cannot
    show that the import lines are there.
    """
    tree = ast.parse((REPO_ROOT / "src" / "app_identity_boundary.py").read_text())
    (warm,) = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_warm"]
    imported = {alias.name for node in ast.walk(warm) if isinstance(node, ast.Import) for alias in node.names}

    assert {"src.github_jit.target_kinds", "src.github_jit.team_models", "src.github_jit.team_policy"} <= imported


def test_the_warm_up_loads_the_team_modules():
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONPATH": str(REPO_ROOT),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "SLACK_BOT_TOKEN": "xoxb-probe",
        "SLACK_SIGNING_SECRET": "probe-secret",
        "SLACK_ASSERTION_KEY_ID": "alias/slack-assertion",
        "WEB_ASSERTION_KEY_ID": "alias/web-assertion",
        "PROTECTED_MESSAGES_TABLE": "p",
        "POLICY_AUTHORITY_TABLE": "p",
        "EVIDENCE_REPLAY_TABLE": "r",
        "GITHUB_ORGANIZATIONS": "4242:acmesecurity",
        "GITHUB_CATALOG_TABLE": "c",
        "GITHUB_AUTHORITY_TABLE": "a",
        "GITHUB_AUTHORITY_AUDIT_TABLE": "b",
        "GITHUB_ENTITLEMENTS_TABLE": "e",
    }
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE], cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180, check=False
    )
    assert completed.returncode == 0, completed.stderr
    line = next(line for line in completed.stdout.splitlines() if line.startswith("PROBE"))
    state = json.loads(line[len("PROBE") :])

    assert state["before"] == []
    assert state["after"] == [
        "src.github_jit.target_kinds",
        "src.github_jit.team_models",
        "src.github_jit.team_policy",
    ]
