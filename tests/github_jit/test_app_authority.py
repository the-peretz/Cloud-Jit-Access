"""The private authority Lambda's execution gate.

ONE PROPERTY DOMINATES THIS FILE: an approval is a decision evidence row whose
``decision`` is ``"approve"``, and nothing else counts.

The reason it needs its own tests is that the near-miss is invisible.
``_evaluate`` computes ``approved_duration_hours`` for EVERY request,
including one routed to manual approval -- it means "what would be granted if
this were approved", not "what was approved". A handler that reached for that
number when no decision row existed would let a pending, never-approved manual
request re-evaluate cleanly, claim its intent, and execute -- while logging
``execution_authorized``. The hole and its audit trail would agree with each
other.

The handler IS deployed (``aws_lambda_function.github_authority``, Task 24)
and is invoked by the trusted boundary's F path. These tests drive
``lambda_handler`` directly, which is exactly what that role runs.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.inputs import load_policy_inputs as _REAL_LOAD_POLICY_INPUTS

AUTHORITY_TABLE = "test-gh-authority"
AUDIT_TABLE = "test-gh-authority-audit"
POLICY_TABLE = "test-gh-policy"
REPLAY_TABLE = "test-gh-replay"
ENTITLEMENTS_TABLE = "test-gh-entitlements"
#: TASK 20: the real queue name terraform declares
#: (``aws_sqs_queue.github_grant``) -- moto creates a queue by this name and
#: ``GITHUB_GRANT_QUEUE_URL`` is set to the URL moto hands back for it, not a
#: constructed string, so a test proves the handler sends to the queue it was
#: actually given rather than merely to A queue.
GRANT_QUEUE_NAME = "cloud-access-bot-github-grant"

NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
INTENT_ID = "gh_exec_0001"
ACTOR = "U0REQUESTER"
REPO_ID = "R_kgDOAbCdEf"
ORG_ID = "10000001"
#: TASK 10: the GitHub App installation the protected document names.
INSTALLATION_ID = "82000002"


def _catalog(*, write_default=4, write_maximum=12):
    """The five-role duration catalog document -- see
    ``tests/github_jit/test_protected_inputs.py``'s fixture of the same
    shape. Every catalog ``resolve_duration_policy`` accepts must carry all
    five roles or it refuses as ``duration_catalog_invalid``."""
    return {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": write_maximum, "default_hours": write_default},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }


class _Context:
    aws_request_id = "req-1"


#: The PRODUCTION loader, captured before any fixture replaces it (see the
#: import at the top of this file). The ``env`` fixture monkeypatches
#: ``load_policy_inputs`` to an allow-everything bundle, which is right for
#: tests about the handler's own gates and WRONG for the offboarding test at
#: the bottom of this file -- a bundle a test constructed cannot prove
#: anything about the resolver that produced ``group_ids``.


def _seed_protected_inputs(*, hours=12):
    """Seed the four PROTECTED documents the REAL ``load_policy_inputs`` reads.

    BLOCKER 1 moved the ordered ruleset, the workflow rows, the
    ``auto_approve`` toggle and the duration catalog out of the public tables
    and into ``PolicyAuthorityStore``. The two tests below undo the fixture's
    loader stub and run the production function, so they must seed the real
    source rather than patch the public one.

    THE RULESET DEFAULTS TO ``allow`` WITH NO RULES, deliberately and exactly
    as it did when it was patched in: under a default-deny document the tests
    below would refuse whatever the guard did, and would assert a value that
    is correct anyway.
    """
    from src.security.policy_authority import (
        AUTO_APPROVE_KEY,
        DURATION_CATALOG_PREFIX,
        RULESET_KEY,
        WORKFLOWS_KEY,
        PolicyAuthorityStore,
    )

    store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
    for key, value in (
        (RULESET_KEY, {"policy_id": "ruleset", "version": 9, "default_action": "allow", "rules": []}),
        (WORKFLOWS_KEY, []),
        (AUTO_APPROVE_KEY, False),
        (f"{DURATION_CATALOG_PREFIX}github", _catalog(write_default=hours, write_maximum=hours)),
    ):
        existing = store.read_optional(key)
        store.put(
            key,
            value,
            expected_version=None if existing is None else existing.version,
            updated_by="seed",
            now=NOW,
        )


class _Inputs:
    """The allow-everything bundle, so any refusal comes from the handler."""

    def __init__(self, duration_catalog, *, ruleset=None):
        self.ruleset = ruleset or {
            "policy_id": "ruleset",
            "version": 8,
            "default_action": "deny",
            "rules": [
                {
                    "rule_id": "r_gh_allow",
                    "action": "allow",
                    "enabled": True,
                    "providers": ["github"],
                    "accounts": [REPO_ID],
                    "permissions": ["*"],
                    "principal": {"everyone": True},
                }
            ],
        }
        self.workflows: list = []
        self.auto_approve_enabled = False
        self.duration_catalog = duration_catalog
        self.group_ids: set = set()
        self.live_group_ids: set = set()


@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in (AUTHORITY_TABLE, AUDIT_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        # TASK 19b, gate 2 (dispatch-already-done): the authority now reads
        # the SAME entitlements table the grant/revoke/reconcile workers do,
        # through its own get_table_name("github_entitlements") -- the GSI is
        # created for parity with the real schema even though this handler
        # never queries it.
        client.create_table(
            TableName=ENTITLEMENTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
        monkeypatch.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", AUDIT_TABLE)
        monkeypatch.setenv("POLICY_AUTHORITY_TABLE", POLICY_TABLE)
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:acmesecurity")
        monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", ENTITLEMENTS_TABLE)
        monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        # TASK 20: the real grant queue, so the handler's send lands
        # somewhere a test can drain -- the URL is the one moto hands back
        # for THIS queue, not a constructed string.
        sqs = boto3.client("sqs", region_name="us-east-1")
        queue_url = sqs.create_queue(QueueName=GRANT_QUEUE_NAME)["QueueUrl"]
        monkeypatch.setenv("GITHUB_GRANT_QUEUE_URL", queue_url)

        # A sweep has reported a clean backlog, which dispatch requires.
        EntitlementStore(table_name=ENTITLEMENTS_TABLE, region_name="us-east-1").publish_cleanup_status(
            overdue_count=0, now=datetime.now(UTC)
        )

        # THE FOLLOW-UP NUDGE IS PATCHED WITH A RECORDER, not the real thing:
        # every lambda_handler call now hits this in `finally`, and the real
        # implementation would try a real boto3 lambda invoke under moto with
        # no SLACK_GATEWAY_FUNCTION_NAME set. Stashed on `monkeypatch` itself
        # (`monkeypatch.nudged`) rather than widening this fixture's 3-tuple
        # return, which ~15 existing call sites already destructure.
        from src.github_jit import followup_nudge

        monkeypatch.nudged = []
        monkeypatch.setattr(
            followup_nudge, "nudge", lambda intent_id, **_: monkeypatch.nudged.append(intent_id) or True
        )

        from src.github_jit.authority_store import AuthorityStore
        from src.security.policy_authority import DURATION_CATALOG_PREFIX, PolicyAuthorityStore

        store = AuthorityStore(table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1")
        policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
        policy_store.put(
            f"{DURATION_CATALOG_PREFIX}github",
            _catalog(),
            expected_version=None,
            updated_by="seed",
            now=NOW,
        )
        # TASK 10. Signing needs a real KMS key and a real installation
        # document -- both are now on the PROCEED path, so a fixture without
        # them makes every previously-passing "proceeds" test refuse for the
        # wrong reason. Seeded here rather than in each test because they are
        # deployment facts, not per-test scenario. The two tests that assert
        # their ABSENCE blocks (installation_unconfigured / organization
        # mismatch) use the bare ``env`` fixture and seed their own.
        kms = boto3.client("kms", region_name="us-east-1")
        monkeypatch.setenv(
            "GITHUB_AUTHORIZATION_KEY_ID",
            kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"],
        )
        policy_store.put(
            f"github_installation#{ORG_ID}",
            {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
            expected_version=None,
            updated_by="admin",
            now=NOW,
        )

        inputs = _Inputs(policy_store.read_optional(f"{DURATION_CATALOG_PREFIX}github"))
        monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", lambda **kwargs: inputs)
        yield store, inputs, monkeypatch


def _create(store, inputs, *, hours=4, replay_store=None, organization_id=ORG_ID):
    from src.github_jit.authority import create_request
    from src.github_jit.models import VerifiedGitHubIdentity

    return create_request(
        store=store,
        verified_actor_id=ACTOR,
        identity=VerifiedGitHubIdentity(
            actor_id=ACTOR,
            github_user_id="MDQ6VXNlcjE=",
            github_login="dana",
            evidence_ref="saml:dana@acme.example",
        ),
        organization_id=organization_id,
        repository_id=REPO_ID,
        role="write",
        requested_duration_hours=hours,
        justification="investigating incident 4821",
        inputs=inputs,
        intent_id=INTENT_ID,
        requester_email="dana@acme.example",
        replay_store=replay_store,
        now=NOW,
    )


def _dispatchable(store, *, submitted=True, intent_id=INTENT_ID, now=None):
    """TASK 19b: the row the LEASE gate now requires before any later gate
    (unknown_intent, not_approved, ...) can even be reached.

    Writes ``EVIDENCE#submission`` (when ``submitted``) and the ``PENDING``
    row in the ``dispatch`` phase (``pending.dispatch_put_from_submit``) --
    the SAME shape the execute-route SUBMIT commits in one transaction in
    production (``_approve`` below calls this for exactly that reason: the
    two land together there, so a test helper that split them would drive
    the handler down a path production never takes).

    ``now`` defaults to ONE SECOND IN THE PAST, not the live wall clock: the
    ``installation_refused`` GATE_SCENARIO pushes the row's due time to
    ``handler_now + 10min`` against a row seeded at ``arrange_now + 10min``
    (``DISPATCH_DUE``), and a strict ``>`` comparison of those two is
    otherwise only as reliable as the wall-clock gap between the arrange call
    and the handler's own ``datetime.now(UTC)`` -- real but unnecessary
    flakiness this default removes. TASK 20: this no longer covers
    ``success`` -- that exit now TIGHTENS the due time to just past the
    envelope's own (120s) expiry rather than extending the 10-minute
    dispatch due, so its property-test assertion compares the other
    direction (``tightens_due``, above) and does not depend on this default.
    """
    from src.github_jit import pending as pending_mod

    now = now if now is not None else datetime.now(UTC) - timedelta(seconds=1)
    if submitted:
        store.save_evidence(
            intent_id,
            evidence_id="submission",
            payload={
                "actor_id": ACTOR,
                "binding_digest": "test-digest",
                "body_sha256": "test-sha",
                "route": "approval",
                "confirm_channel": "C_TEST",
                "confirm_ts": "1.1",
                "submitted_at": now.isoformat(),
            },
            now=now,
        )
    store._client.transact_write_items(  # noqa: SLF001 -- test-side wiring, matches production's own pattern
        TransactItems=[pending_mod.dispatch_put_from_submit(store.table_name, intent_id, now=now, approved_at=now)]
    )


def _pending(store, *, intent_id=INTENT_ID):
    """The PENDING row, read the same way F and the authority's own
    PendingStore do (strongly consistent)."""
    from src.github_jit.pending import PendingStore

    return PendingStore(store._table, store._client).read(intent_id)  # noqa: SLF001


def _expire_sent_window(store, *, intent_id=INTENT_ID):
    """Force the NEXT invocation past Task 19b's step 5 (``already_sent``),
    the same way a real dispatch delay does: the prior send's recorded
    ``sent_expires_at`` moves into the past, so a re-mint is genuinely
    reachable rather than shielded by "we already sent this generation and
    it has not expired yet". Every renewal test in this module drives TWO
    real ``lambda_handler`` invocations wanting a SECOND mint, and since Task
    20 made the first invocation's send real (and therefore recorded), this
    is what keeps them exercising renewal instead of just re-observing
    ``already_sent``.

    Reads the CURRENT ``sent_generation`` off the row rather than assuming
    ``1`` -- a caller driving a THIRD invocation (or one that starts from a
    non-default generation) must still expire the generation that is
    actually recorded, not a hard-coded first one.
    """
    from src.github_jit.pending import PendingStore

    held = PendingStore(store._table, store._client)  # noqa: SLF001
    row = held.read(intent_id)
    held.record_sent_generation(intent_id, int(row["sent_generation"]), datetime.now(UTC) - timedelta(seconds=1))


def _drain_grant_queue():
    """Every message currently on the real (moto) grant queue.

    Loops ``receive_message`` to empty rather than trusting one call to
    return everything -- moto, like real SQS, does not guarantee a single
    ``receive_message`` drains a queue with few messages on it.
    """
    import os

    sqs = boto3.client("sqs", region_name="us-east-1")
    queue_url = os.environ["GITHUB_GRANT_QUEUE_URL"]
    messages: list[dict] = []
    while True:
        response = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=0)
        batch = response.get("Messages") or []
        if not batch:
            break
        messages.extend(batch)
    return messages


def _sent_authorization() -> str:
    """The one signed token the handler just sent to the grant queue.

    OPUS REVIEW, FIX ROUND 1 (minor 4): ``lambda_handler``'s return value no
    longer carries ``authorization`` -- the queue is now the only channel the
    signed token travels through, so a test proving something about the
    ENVELOPE itself (that it verifies, carries the right fields, etc.) reads
    it from here rather than from the return dict. DRAINS the queue, so a
    caller intending to also assert on the message body/generation should
    read ``message["Body"]`` directly instead of calling this a second time.
    """
    (message,) = _drain_grant_queue()
    return json.loads(message["Body"])["authorization"]


def _make_sqs_fail_once(monkeypatch):
    """Patch ``_sqs_client`` so the FIRST ``send_message`` call raises, and
    every subsequent one behaves normally.

    A thin wrapper around the real (moto-backed) client, not a bare mock: the
    retry this test drives must still reach the real queue, so only the send
    method is intercepted and only for its first call.
    """
    import src.app_github_authority as authority_app

    real_client = authority_app._sqs_client()
    calls = {"n": 0}
    real_send = real_client.send_message

    def _flaky_send(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated transient SQS failure")
        return real_send(*args, **kwargs)

    monkeypatch.setattr(real_client, "send_message", _flaky_send)
    monkeypatch.setattr(authority_app, "_sqs_client", lambda: real_client)


def _approve(store, *, hours=4, policy_version="8"):
    """The decision row a real approval leaves behind, alongside the dispatch
    row PRODUCTION commits with it (``dispatch_put_on_approve``, in the same
    transaction as the decision -- ``_dispatchable`` stands in for that here).

    ``policy_version`` is here because PRODUCTION PUTS IT HERE:
    ``decision_dispatch`` co-commits ``"policy_version": str(policy_version)``
    for a human click and ``_commit_automatic_approval`` writes the same field
    for an automatic one. A helper that omitted it would drive the handler
    down a path production never takes -- and would have let a silent fallback
    pass every test in this file.
    """
    payload = {"decision": "approve", "approver_id": "U0APPROVER", "approved_duration_hours": hours}
    if policy_version is not None:
        payload["policy_version"] = policy_version
    store.save_evidence(INTENT_ID, evidence_id="decision", payload=payload, now=NOW)
    if _pending(store) is None:
        _dispatchable(store)


def test_an_unapproved_manual_request_is_refused_and_never_claimed(env):
    """THE HOLE THIS GATE EXISTS FOR. The evaluation row carries an
    ``approved_duration_hours`` for every request including this one, so a
    handler that fell back to it would execute a request no human decided."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    record = _create(store, inputs)
    assert record.evaluation["approval_mode"] == "manual"
    assert record.evaluation["approved_duration_hours"] == 4, (
        "the fixture must genuinely carry a would-be duration, or this test proves nothing"
    )
    _dispatchable(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "not_approved"}
    stored = store.read_intent_for_action(INTENT_ID)
    assert getattr(stored, "claimed_by", None) is None


def test_an_approved_request_proceeds_and_is_claimed(env):
    """The guard above is only meaningful if the approved path works."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "proceed"
    assert result["approved_duration_hours"] == 4


def test_a_denied_decision_never_executes(env):
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create(store, inputs)
    store.save_evidence(
        INTENT_ID, evidence_id="decision", payload={"decision": "deny", "approver_id": "U0APPROVER"}, now=NOW
    )
    _dispatchable(store)

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "not_approved"


# ---------------------------------------------------------------------------
# THE AUTHORITY RE-CHECK (self-approval design, step 3 continued): defence in
# depth, independent of the boundary's own `ApproverPolicy`. These drive
# `lambda_handler` with a decision row written DIRECTLY (bypassing
# `dispatch_decision` entirely), because that is exactly what a future
# decision-writing path that forgot the boundary's check, or a regression IN
# it, would leave behind -- the only thing standing between that row and
# execution is this gate.
# ---------------------------------------------------------------------------


def _create_web_origin(store, inputs, *, hours=4, requester_email="dana@acme.example", actor_prefix="web:"):
    from src.github_jit.authority import create_request
    from src.github_jit.models import VerifiedGitHubIdentity

    web_actor_id = f"{actor_prefix}{requester_email}"
    return create_request(
        store=store,
        verified_actor_id=web_actor_id,
        identity=VerifiedGitHubIdentity(
            actor_id=web_actor_id,
            github_user_id="MDQ6VXNlcjE=",
            github_login="dana",
            evidence_ref=f"saml:{requester_email}",
        ),
        organization_id=ORG_ID,
        repository_id=REPO_ID,
        role="write",
        requested_duration_hours=hours,
        justification="investigating incident 4821",
        inputs=inputs,
        intent_id=INTENT_ID,
        requester_email=requester_email,
        now=NOW,
    )


def test_a_decision_row_whose_approver_is_the_slack_origin_requester_is_refused_at_execution(env, caplog):
    """Test 11: `approver_id == intent.actor_id` (Slack origin) -- the
    boundary's R1 regressed or was bypassed, and this is the last gate."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create(store, inputs)
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={"decision": "approve", "approver_id": ACTOR, "approved_duration_hours": 4, "policy_version": "8"},
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "self_approval"}
    stored = store.read_intent_for_action(INTENT_ID)
    assert getattr(stored, "claimed_by", None) is None
    from src.github_jit.pending import PendingStore

    row = PendingStore(store._table, store._client).read(INTENT_ID)
    assert row["phase"] == "closed"
    assert row["closed_reason"] == "self_approval"
    # Opus review I3: this close must ALSO page through the existing
    # `github_dispatch_failed` metric filter -- a silent close here is
    # exactly the version-skew/rollback signal an operator needs to see.
    assert f"github_jit.authority.dispatch_failed reason=self_approval intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_a_web_origin_decision_whose_approver_email_matches_a_different_case_is_refused(env, caplog):
    """Test 12: web-origin intent, `approver_email` equal to the
    evaluation's `requester_email` in a different case."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create_web_origin(store, inputs, requester_email="dana@acme.example")
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": "U0ADMIN",
            "approver_email": "  DANA@ACME.EXAMPLE",
            "approved_duration_hours": 4,
            "policy_version": "8",
        },
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "self_approval"}
    assert f"github_jit.authority.dispatch_failed reason=self_approval intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_a_web_origin_human_decision_missing_approver_email_is_refused(env, caplog):
    """Test 13: web-origin intent, human decision row with no
    `approver_email` at all -- FAIL CLOSED, never trust an unproven row."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create_web_origin(store, inputs, requester_email="dana@acme.example")
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={"decision": "approve", "approver_id": "U0ADMIN", "approved_duration_hours": 4, "policy_version": "8"},
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "approver_unverified"}
    assert f"github_jit.authority.dispatch_failed reason=approver_unverified intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_execution_refuses_an_mcp_intent_approved_without_approver_email(env, caplog):
    """An MCP-origin intent is an email actor too: a human decision row with
    no `approver_email` fails closed."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create_web_origin(store, inputs, requester_email="dana@acme.example", actor_prefix="mcp:")
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={"decision": "approve", "approver_id": "U0ADMIN", "approved_duration_hours": 4, "policy_version": "8"},
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "approver_unverified"}


def test_a_web_origin_decision_with_a_different_approver_email_proceeds(env):
    """Test 14: web-origin intent with a genuinely different approver."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create_web_origin(store, inputs, requester_email="dana@acme.example")
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": "U0ADMIN",
            "approver_email": "someone.else@acme.example",
            "approved_duration_hours": 4,
            "policy_version": "8",
        },
        now=NOW,
    )
    _dispatchable(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "proceed"


def test_a_web_origin_intent_with_no_verifiable_requester_email_is_refused(env, caplog):
    """Opus review I2: `requester_emails(intent, evaluation)` can be an
    EMPTY frozenset -- a `web:` actor whose email is blank after stripping,
    combined with a non-`saml:` evidence_ref, has no candidate email at all.
    `approver_email in frozenset()` is `False`, so a check that only
    membership-tests would silently PROCEED here. This bypasses
    `create_request` entirely (it refuses a blank/inconsistent
    requester_email by construction) -- the write is direct, matching how a
    future or compromised caller could actually reach this shape.

    No evaluation row is written either, so
    `evaluation.get("requester_email")` -- the other source
    `requester_emails` reads -- is also unavailable, same as production
    when the evaluation row is missing or malformed.
    """
    from src.app_github_authority import lambda_handler
    from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

    store, inputs, _ = env
    intent = GrantIntent(
        intent_id=INTENT_ID,
        identity=VerifiedGitHubIdentity(
            actor_id="web: ",
            github_user_id="gh-unverifiable",
            github_login="ghost",
            evidence_ref="jumpcloud:x",
        ),
        actor_id="web: ",
        organization_id=ORG_ID,
        repository_id=REPO_ID,
        role="write",
        requested_duration_hours=4,
        justification="investigating incident 4821",
        requested_at=NOW,
    )
    store.save_intent(intent, now=NOW)
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": "U0ADMIN",
            "approver_email": "someone.else@acme.example",
            "approved_duration_hours": 4,
            "policy_version": "8",
        },
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "approver_unverified"}
    assert f"github_jit.authority.dispatch_failed reason=approver_unverified intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_a_human_decision_row_with_no_approver_id_at_all_is_refused(env, caplog):
    """M1 (Opus review): a mutant changing
    `if not approver_id or approver_id == stored.intent.actor_id:` to
    `if approver_id and ...` passed all 63 existing tests, because none of
    them exercised a decision row with NO `approver_id` at all (only the
    equals-actor_id case). Parametrised over the key being absent entirely
    and being an empty string, both of which must refuse -- with a reason
    distinct from `self_approval` (there is no approver identity here to
    compare against the requester at all, which is a different failure
    mode: an UNVERIFIABLE decision, not a proven self-match)."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create(store, inputs)
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={"decision": "approve", "approved_duration_hours": 4, "policy_version": "8"},
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "approver_unverified"}
    assert f"github_jit.authority.dispatch_failed reason=approver_unverified intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_a_human_decision_row_with_a_blank_approver_id_is_refused(env, caplog):
    """The other M1 parameter: `approver_id=""` rather than the key being
    absent -- both must refuse the same way."""
    from src.app_github_authority import lambda_handler

    store, inputs, _ = env
    _create(store, inputs)
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={"decision": "approve", "approver_id": "", "approved_duration_hours": 4, "policy_version": "8"},
        now=NOW,
    )
    _dispatchable(store)

    with caplog.at_level("ERROR"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "approver_unverified"}
    assert f"github_jit.authority.dispatch_failed reason=approver_unverified intent_id={INTENT_ID}" in [
        record.getMessage() for record in caplog.records
    ]


def test_an_automatically_approved_web_origin_request_is_exempt_from_the_email_check(env):
    """Test 15: `approver_id == "authority:auto"` -- not a human decision,
    exempt from every check above. No email is ever recorded for it, and
    requiring one would refuse every auto-approved request."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import AUTHORITY_APPROVER

    store, inputs, _ = env
    _create_web_origin(store, inputs, requester_email="dana@acme.example")
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": AUTHORITY_APPROVER,
            "approved_duration_hours": 4,
            "policy_version": "8",
        },
        now=NOW,
    )
    _dispatchable(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "proceed"


def _seed_admins(policy_store, admins, *, now):
    from src.security.policy_authority import ADMIN_USERS_KEY

    existing = policy_store.read_optional(ADMIN_USERS_KEY)
    policy_store.put(
        ADMIN_USERS_KEY,
        admins,
        expected_version=None if existing is None else existing.version,
        updated_by="alexm",
        now=now,
    )


def test_the_boundarys_decision_and_the_authoritys_re_check_agree_end_to_end(env):
    """CROSS-PROCESS PROOF: the `approver_email` key `dispatch_decision`
    (the boundary) writes into the decision evidence is the SAME key the
    authority's step-3 re-check reads. Neither module's own unit tests can
    show this -- each one only proves its own half against a payload IT
    constructed. Driving both real functions against the same store, under
    the same moto tables, is what proves the two halves of defence in depth
    actually compose.

    Uses the bare `env` fixture (no KMS/installation) -- the "different
    admin" case only needs to reach `outcome == "proceed"`, exactly like
    `test_an_approved_request_proceeds_and_is_claimed` above, which asserts
    the same thing under the same fixture.
    """
    import boto3
    from src.github_jit import pending as pending_mod
    from src.github_jit.authority import GitHubRequestPolicy
    from src.github_jit.inputs import load_policy_inputs
    from src.security.decision_dispatch import ApproverPolicy, dispatch_decision
    from src.security.evidence import Action, VerifiedSlackAction, intent_digest
    from src.security.protected_messages import ProtectedMessageStore
    from src.security.slack_gateway import SlackGateway
    from src.security.store import EvidenceReplayStore

    store, inputs, _ = env

    real_now = datetime.now(UTC) - timedelta(seconds=1)

    requester_email = "dana@acme.example"
    _create_web_origin(store, inputs, requester_email=requester_email)

    # Step 2's `not_submitted` gate needs EVIDENCE#submission; a real SUBMIT
    # co-commits this alongside the PENDING row, so both are written here.
    store.save_evidence(
        INTENT_ID,
        evidence_id="submission",
        payload={
            "actor_id": f"web:{requester_email}",
            "binding_digest": "test-digest",
            "body_sha256": "test-sha",
            "route": "approval",
            "confirm_channel": "C_WEB_APPROVALS",
            "confirm_ts": "111.222",
            "submitted_at": real_now.isoformat(),
        },
        now=real_now,
    )
    dynamodb_client = boto3.client("dynamodb", region_name="us-east-1")
    dynamodb_client.transact_write_items(
        TransactItems=[pending_mod.approval_put(AUTHORITY_TABLE, INTENT_ID, submitted_at=real_now)]
    )

    protected_table_name = "test-gh-protected"
    dynamodb_client.create_table(
        TableName=protected_table_name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
    )
    protected = ProtectedMessageStore(
        table=boto3.resource("dynamodb", region_name="us-east-1").Table(protected_table_name)
    )
    protected.record("C_WEB_APPROVALS", "111.222", INTENT_ID, kind="approval")

    from src.security.policy_authority import PolicyAuthorityStore

    policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
    _seed_admins(policy_store, ["U0ADMIN", "U0OTHER_ADMIN"], now=real_now)

    replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    gateway = SlackGateway(slack_client=None, protected_store=protected)
    stored = store.read_intent_for_action(INTENT_ID)

    def _evidence(*, actor_id, action=Action.APPROVE):
        return VerifiedSlackAction(
            actor_id=actor_id,
            workspace_id="T0000WORK",
            action=action,
            intent_id=INTENT_ID,
            claimed_intent_digest=intent_digest(stored.intent),
            replay_key=f"replay-{actor_id}",
            signed_at=real_now,
            expires_at=real_now + timedelta(minutes=5),
            body_sha256="d" * 64,
            channel_id="C_WEB_APPROVALS",
            message_ts="111.222",
        )

    # -- A DIFFERENT ADMIN APPROVES: the boundary commits, and the authority
    #    then PROCEEDS on the same row. -------------------------------------
    resolver_calls = []

    def _resolver(slack_user_id, timeout):
        resolver_calls.append((slack_user_id, timeout))
        return "someone.else@acme.example"

    policy = ApproverPolicy(policy_store, approver_email_resolver=_resolver)
    request_policy = GitHubRequestPolicy(store=store, load_inputs=load_policy_inputs)
    outcome = dispatch_decision(
        _evidence(actor_id="U0OTHER_ADMIN"),
        authority_store=store,
        replay_store=replay,
        gateway=gateway,
        policy_authority=policy,
        request_policy=request_policy,
        now=real_now,
    )
    assert outcome.result["decision"] == "approve"
    decision_row = store.read_evidence(INTENT_ID, "decision")
    assert decision_row["approver_email"] == "someone.else@acme.example"
    assert decision_row["approved_duration_hours"] == 4

    from src.app_github_authority import lambda_handler

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert result["outcome"] == "proceed"


def test_the_boundary_refuses_the_same_person_and_writes_no_decision_row_for_the_authority_to_see(env):
    """The other half of the composed proof: when the SAME person tries to
    approve through Slack, the boundary refuses BEFORE any decision row
    exists -- so the authority is never even reached with a self-approved
    row from this path. Then, independently, a decision row written
    DIRECTLY (simulating a regressed/bypassed boundary) is refused by the
    authority's own re-check -- proving the defence is layered, not just
    "the boundary already caught it so the authority never had to"."""
    import boto3
    from src.github_jit import pending as pending_mod
    from src.security.decision_dispatch import ApproverPolicy, DecisionRefused, dispatch_decision
    from src.security.evidence import Action, VerifiedSlackAction, intent_digest
    from src.security.protected_messages import ProtectedMessageStore
    from src.security.slack_gateway import SlackGateway
    from src.security.store import EvidenceReplayStore

    store, inputs, _ = env
    real_now = datetime.now(UTC) - timedelta(seconds=1)
    requester_email = "dana@acme.example"
    _create_web_origin(store, inputs, requester_email=requester_email)

    store.save_evidence(
        INTENT_ID,
        evidence_id="submission",
        payload={
            "actor_id": f"web:{requester_email}",
            "binding_digest": "test-digest",
            "body_sha256": "test-sha",
            "route": "approval",
            "confirm_channel": "C_WEB_APPROVALS",
            "confirm_ts": "111.222",
            "submitted_at": real_now.isoformat(),
        },
        now=real_now,
    )
    dynamodb_client = boto3.client("dynamodb", region_name="us-east-1")
    dynamodb_client.transact_write_items(
        TransactItems=[pending_mod.approval_put(AUTHORITY_TABLE, INTENT_ID, submitted_at=real_now)]
    )
    protected_table_name = "test-gh-protected-2"
    dynamodb_client.create_table(
        TableName=protected_table_name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
    )
    protected = ProtectedMessageStore(
        table=boto3.resource("dynamodb", region_name="us-east-1").Table(protected_table_name)
    )
    protected.record("C_WEB_APPROVALS", "111.222", INTENT_ID, kind="approval")

    from src.security.policy_authority import PolicyAuthorityStore

    policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
    _seed_admins(policy_store, ["U0SAME_PERSON"], now=real_now)

    replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    gateway = SlackGateway(slack_client=None, protected_store=protected)
    stored = store.read_intent_for_action(INTENT_ID)

    def _resolver(slack_user_id, timeout):
        return "dana@acme.example"

    policy = ApproverPolicy(policy_store, approver_email_resolver=_resolver)
    evidence = VerifiedSlackAction(
        actor_id="U0SAME_PERSON",
        workspace_id="T0000WORK",
        action=Action.APPROVE,
        intent_id=INTENT_ID,
        claimed_intent_digest=intent_digest(stored.intent),
        replay_key="replay-same-person",
        signed_at=real_now,
        expires_at=real_now + timedelta(minutes=5),
        body_sha256="e" * 64,
        channel_id="C_WEB_APPROVALS",
        message_ts="111.222",
    )

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            evidence,
            authority_store=store,
            replay_store=replay,
            gateway=gateway,
            policy_authority=policy,
            now=real_now,
        )
    assert raised.value.reason == "self_approval"
    assert store.read_evidence(INTENT_ID, "decision") is None

    # -- INDEPENDENTLY: a decision row written DIRECTLY (bypassing the
    #    boundary entirely), with a CASE-VARIANT approver_email, is refused
    #    by the AUTHORITY's own re-check. Advance PENDING to dispatch phase
    #    first -- that is what a real approve co-commits alongside the
    #    decision row, and the lease gate needs it to reach step 3 at all.
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": "U0SAME_PERSON",
            "approver_email": "  DANA@ACME.EXAMPLE",
            "approved_duration_hours": 4,
            "policy_version": "1",
        },
        now=real_now,
    )
    dynamodb_client.transact_write_items(
        TransactItems=[
            pending_mod.dispatch_put_on_approve(AUTHORITY_TABLE, INTENT_ID, now=real_now, approval_deadline="")
        ]
    )

    from src.app_github_authority import lambda_handler

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert result == {"outcome": "deny", "reason": "self_approval"}


def test_a_cancelled_intent_is_refused_at_the_claim(env):
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import record_cancellation

    store, inputs, _ = env
    _create(store, inputs)
    _approve(store)
    record_cancellation(store=store, intent_id=INTENT_ID, reason="withdrawn", actor_id=ACTOR, now=NOW)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert result == {"outcome": "deny", "reason": "cancelled"}


def test_eligibility_lost_since_approval_denies_before_any_claim(env):
    from src.app_github_authority import lambda_handler

    store, inputs, monkeypatch = env
    _create(store, inputs)
    _approve(store)

    revoked = _Inputs(
        inputs.duration_catalog,
        ruleset={"policy_id": "ruleset", "version": 9, "default_action": "deny", "rules": []},
    )
    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", lambda **kwargs: revoked)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert result == {"outcome": "deny", "reason": "eligibility_revoked"}


def test_an_unknown_intent_is_refused(env):
    """A PENDING row exists (the lease can be taken) but no INTENT row does --
    reachable if a SUBMIT ever wrote the dispatch row without its intent, or
    (defensively) any other row/intent mismatch. Seeded directly since
    ``_dispatchable`` writes against a real intent id normally."""
    from src.app_github_authority import lambda_handler

    store, _, _ = env
    _dispatchable(store, intent_id="nope")

    assert lambda_handler({"intent_id": "nope"}, _Context())["reason"] == "unknown_intent"


def test_no_pending_row_at_all_is_nothing_to_dispatch(env):
    """The lease's own missing-row branch: nothing has reached SUBMIT for
    this id, so there is nothing to dispatch -- not an error, and NOT
    ``unknown_intent`` (which requires a PENDING row that lost its intent)."""
    from src.app_github_authority import lambda_handler

    assert lambda_handler({"intent_id": "never-submitted"}, _Context()) == {
        "outcome": "skip",
        "reason": "nothing_to_dispatch",
    }


def test_an_auto_approved_request_executes_without_a_human_click(env):
    """AUTOMATIC APPROVAL MUST COMMIT A DECISION ROW AT CREATION.

    The handler requires ``EVIDENCE#decision.decision == "approve"`` and
    nothing else counts (see this module's docstring). If auto-approval only
    recorded ``approval_mode: "global"`` on the evaluation row, an
    auto-approved request would be a DEAD path: it could never execute, and it
    could never be approved either, because there is no button on an
    auto-approved notice. Asserting on ``record.evaluation`` alone cannot see
    that -- only driving the handler can.
    """
    from src.app_github_authority import lambda_handler
    from src.security.store import EvidenceReplayStore

    store, inputs, _ = env
    inputs.auto_approve_enabled = True

    replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    record = _create(store, inputs, replay_store=replay)
    assert record.evaluation["approval_mode"] == "global"
    _dispatchable(store)

    # NO _approve(store) here. That is the whole point.
    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "proceed"
    assert result["approved_duration_hours"] == 4

    decision = store.read_evidence(INTENT_ID, "decision")
    assert decision["decision"] == "approve"
    assert decision["approver_id"] == "authority:auto", (
        "the approver must be an authority sentinel that cannot collide with a Slack user id"
    )


def test_a_later_human_click_replays_the_automatic_decision(env):
    """One decision per intent, EVER (Task 8's action-agnostic DECISION key).

    An auto-approval consumes that key, so a human clicking approve afterwards
    must REPLAY the stored result rather than record a second decision.
    """
    from src.security.store import EvidenceReplayStore

    store, inputs, _ = env
    inputs.auto_approve_enabled = True
    replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    _create(store, inputs, replay_store=replay)
    _dispatchable(store)

    from src.security.decision_dispatch import decision_replay_key

    outcome = replay.begin_claim(decision_replay_key(INTENT_ID), claimant="human", now=NOW)
    assert outcome.replayed is True
    assert outcome.result["decision"] == "approve"


def test_an_auto_approvable_request_without_a_replay_store_fails_loudly(env):
    """Silently skipping the commit would create an intent that can never
    run -- a dead request the requester is told was approved."""
    store, inputs, _ = env
    inputs.auto_approve_enabled = True

    with pytest.raises(ValueError):
        _create(store, inputs)


# ---------------------------------------------------------------------------
# TASK 10: the signed execution authorization
#
# EVERY TEST BELOW DRIVES ``lambda_handler``, not a signing primitive. That is
# the point: a test calling ``AuthorizationSigner.sign`` directly would prove
# the signer works while saying nothing about whether the PRODUCTION path ever
# reaches it, whether it binds the fields the decision actually carries, or
# whether the deadline it anchors is the one the renewal preserves.
# ---------------------------------------------------------------------------


@pytest.fixture
def signing_env(env):
    """The handler's signing dependencies, as ``env`` already wired them.

    ``env`` seeds a REAL (moto) asymmetric key and the protected installation
    document, because both are on the PROCEED path for every test in this
    module now. This fixture only hands back the key so a test can build the
    verifier a WORKER would build -- moto drives real ``cryptography`` RSA, so
    a signature the handler produces is one a worker genuinely accepts or
    genuinely refuses.
    """
    import os

    store, inputs, mp = env
    kms = boto3.client("kms", region_name="us-east-1")
    return store, inputs, mp, kms, os.environ["GITHUB_AUTHORIZATION_KEY_ID"]


def _verifier(kms, key_id, audience=None):
    from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationVerifier

    return AuthorizationVerifier(kms_client=kms, key_id=key_id, audience=audience or GRANT_AUDIENCE)


def test_an_approved_request_is_handed_a_signed_authorization_a_worker_accepts(signing_env):
    """END TO END: create, approve, authorize -- and the token the handler
    returned verifies against the pinned key with the fields the DECISION
    carried, not fields the test chose."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store, hours=4)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "proceed"
    assert "authorization" not in result, (
        "the token must travel ONLY through the grant queue, never through the handler's return value"
    )

    authorization = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))
    assert authorization.request_id == INTENT_ID
    assert authorization.repository_id == REPO_ID
    assert authorization.organization_id == ORG_ID
    assert authorization.installation_id == INSTALLATION_ID
    assert authorization.user_id == "MDQ6VXNlcjE="
    assert authorization.role == "write"
    assert authorization.approved_duration_hours == 4
    assert authorization.action == "grant"
    assert authorization.nonce
    assert authorization.operation_generation >= 1


def test_the_signed_duration_is_the_APPROVED_one_not_the_requested_one(signing_env):
    """A requester asking for 12 hours whom the approver granted 2 must be
    signed for 2. The envelope is what the worker obeys; if it carried the
    request rather than the decision, the approval would be decorative."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs, hours=12)
    _approve(store, hours=2)

    lambda_handler({"intent_id": INTENT_ID}, _Context())

    authorization = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))
    assert authorization.approved_duration_hours == 2


def test_an_unapproved_request_is_never_signed(signing_env):
    """The gate that already existed must still hold once signing is wired:
    no decision row, no envelope."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, _, _ = signing_env
    _create(store, inputs)
    _dispatchable(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "not_approved"}
    assert "authorization" not in result


def test_a_cancelled_intent_is_never_signed(signing_env):
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import record_cancellation

    store, inputs, _, _, _ = signing_env
    _create(store, inputs)
    _approve(store)
    record_cancellation(store=store, intent_id=INTENT_ID, reason="withdrawn", actor_id=ACTOR, now=NOW)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "deny"
    assert "authorization" not in result


def test_eligibility_lost_since_approval_is_never_signed(signing_env):
    """Validate the envelope fields FIRST, then read CURRENT state -- and the
    current state here says no. A signature would prove the envelope was
    minted; the point is that it must never be."""
    from src.app_github_authority import lambda_handler

    store, inputs, monkeypatch, _, _ = signing_env
    _create(store, inputs)
    _approve(store)
    revoked = _Inputs(
        inputs.duration_catalog,
        ruleset={"policy_id": "ruleset", "version": 9, "default_action": "deny", "rules": []},
    )
    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", lambda **kwargs: revoked)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "eligibility_revoked"}


def test_an_unconfigured_installation_blocks_signing_rather_than_guessing(env):
    """GitHub is closed by a THIRD independent fact, and it fails CLOSED.

    ``installation_id`` has no source anywhere in the tree before this task.
    A placeholder would be a hollow value that passes every test and mints
    envelopes naming an installation that does not exist.
    """
    from src.app_github_authority import lambda_handler
    from src.security.policy_authority import PolicyAuthorityStore

    store, inputs, _ = env
    boto3.resource("dynamodb", region_name="us-east-1").Table(POLICY_TABLE).delete_item(
        Key={"authority_key": f"github_installation#{ORG_ID}"}
    )
    assert (
        PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1").read_optional(
            f"github_installation#{ORG_ID}"
        )
        is None
    ), "the unconfigured state this test is about must actually be unconfigured"
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "installation_unconfigured"}


def test_an_installation_document_for_a_DIFFERENT_organization_blocks_signing(env):
    """The configured installation must cover the intent's own organization.
    Signing across organizations would let one org's installation token be
    aimed at another org's repository."""
    from src.app_github_authority import lambda_handler
    from src.security.policy_authority import PolicyAuthorityStore

    store, inputs, _ = env
    policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
    # REPLACE the fixture's document with one naming a different org.
    policy_store.put(
        f"github_installation#{ORG_ID}",
        {"organization_id": "O_kgDOSomeoneElse", "installation_id": "77777"},
        expected_version=policy_store.read(f"github_installation#{ORG_ID}").version,
        updated_by="admin",
        now=NOW,
    )
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "installation_organization_mismatch"}


# ---------------------------------------------------------------------------
# Renewal after a dispatch delay
# ---------------------------------------------------------------------------


def test_renewal_after_a_dispatch_delay_issues_a_new_nonce_and_generation(signing_env):
    """THE DELAY ATTACK. The envelope's 120-second execution window closed
    before the worker got to it, so the worker asks the authority again. It
    must get a genuinely NEW authorization -- new nonce, higher generation,
    fresh window -- because the old one is now worthless."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store)

    lambda_handler({"intent_id": INTENT_ID}, _Context())
    first_auth = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))

    # TASK 20: the first mint is now genuinely SENT and recorded -- force
    # the sent window to expire so the second call renews instead of
    # re-observing step 5's ``already_sent``.
    _expire_sent_window(store)
    second = lambda_handler({"intent_id": INTENT_ID}, _Context())
    second_auth = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))

    assert second_auth.nonce != first_auth.nonce
    assert second_auth.operation_generation > first_auth.operation_generation
    assert second["outcome"] == "proceed"


def test_renewal_NEVER_moves_the_durable_grant_deadline(signing_env):
    """A DISPATCH DELAY MUST NOT BUY EXTRA ACCESS -- the single sharpest rule
    in this task.

    The envelope's short lifetime renews. The durable deadline -- when the
    GitHub access actually ends -- is anchored ONCE by the authority at first
    authorization and is byte-identical afterwards. If the deadline were
    computed at grant time from ``now + approved_duration_hours``, a worker
    that sat in a queue for two hours would silently extend the grant by two
    hours, and every test would still be green.
    """
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID

    store, inputs, _, _, _ = signing_env
    _create(store, inputs)
    _approve(store, hours=4)

    lambda_handler({"intent_id": INTENT_ID}, _Context())
    anchored = store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID)["grant_deadline"]

    # TASK 20: force the renewal past the now-real ``already_sent`` gate.
    _expire_sent_window(store)
    lambda_handler({"intent_id": INTENT_ID}, _Context())
    after_renewal = store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID)["grant_deadline"]

    assert after_renewal == anchored, "the durable deadline is anchored once and a renewal must not move it"

    # And it must be the APPROVED window from the FIRST authorization, not
    # from the renewal -- proved against the anchor time the row records.
    anchored_at = datetime.fromisoformat(store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID)["anchored_at"])
    assert datetime.fromisoformat(anchored) - anchored_at == timedelta(hours=4)


def test_the_envelope_lifetime_and_the_grant_duration_are_DIFFERENT_clocks(signing_env):
    """Two clocks, deliberately kept apart. A 4-hour grant is authorized by a
    120-second envelope; conflating them would either expire the grant in two
    minutes or leave the envelope replayable for four hours."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.config import GitHubJitConfig

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store, hours=4)

    lambda_handler({"intent_id": INTENT_ID}, _Context())
    authorization = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))

    ttl = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
    assert authorization.expires_at - authorization.issued_at == timedelta(
        seconds=ttl.execution_authorization_ttl_seconds
    )
    assert authorization.approved_duration_hours == 4
    assert authorization.expires_at - authorization.issued_at < timedelta(hours=4)


def test_a_superseded_authorization_is_recorded_so_a_worker_can_refuse_it(signing_env):
    """Renewal RECORDS SUPERSESSION. Without it, both envelopes verify and
    both look current -- two live authorizations for one operation, which is
    exactly the double-grant the generation exists to prevent."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store)

    lambda_handler({"intent_id": INTENT_ID}, _Context())
    first_auth = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))
    # TASK 20: force the renewal past the now-real ``already_sent`` gate.
    _expire_sent_window(store)
    lambda_handler({"intent_id": INTENT_ID}, _Context())

    row = store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID)
    assert int(row["generation"]) > first_auth.operation_generation
    assert row["supersedes"] is not None
    assert int(row["supersedes"]) == first_auth.operation_generation
    assert row["nonce"] != first_auth.nonce


def test_renewal_requires_the_SAME_approved_intent_and_refuses_a_cancelled_one(signing_env):
    """A renewal is not a fresh authorization: it is the same approved intent
    asking again. An intent cancelled between the two must not renew."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.authority import record_cancellation

    store, inputs, _, _, _ = signing_env
    _create(store, inputs)
    _approve(store)

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"
    record_cancellation(store=store, intent_id=INTENT_ID, reason="manual_revoke", actor_id=ACTOR, now=NOW)
    # TASK 20: without this, step 5's now-real ``already_sent`` gate would
    # refuse the second call before it ever reached the cancellation check
    # this test is actually about.
    _expire_sent_window(store)

    second = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert second["outcome"] == "deny"
    assert "authorization" not in second


def test_a_decision_row_without_a_policy_version_refuses_rather_than_signing_a_blank(signing_env):
    """NO SILENT FALLBACK ON THE FIELD THAT SAYS WHAT AUTHORIZED THIS.

    Every decision row this system writes carries a policy_version, so a row
    without one did not come from either approval path. Falling back to the
    evaluation row's version -- or to "" -- would sign an envelope claiming
    authority from a policy nobody can point at.
    """
    from src.app_github_authority import lambda_handler

    store, inputs, _, _, _ = signing_env
    _create(store, inputs)
    _approve(store, policy_version=None)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "no_policy_version"}
    assert "authorization" not in result


def test_the_signed_policy_version_is_the_one_the_APPROVER_decided_under(signing_env):
    """Not the current one. An administrator who edits the ruleset after an
    approval must not have their new version stamped on an envelope the old
    version authorized."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store, policy_version="7")
    assert inputs.ruleset["version"] == 8, "the CURRENT version must differ, or this test proves nothing"

    lambda_handler({"intent_id": INTENT_ID}, _Context())

    authorization = _verifier(kms, key_id).verify(_sent_authorization(), now=datetime.now(UTC))
    assert authorization.policy_version == "7"


def test_a_requester_offboarded_after_approval_never_reaches_execution(env):
    """BLOCKER 3, CRITERIA 2 AND 3. The pending request that must not grant.

    A request is created and APPROVED while the requester is employed. SCIM
    then deactivates them -- an offboarding -- and the delivery arrives. The
    authority Lambda must refuse before it claims the intent or signs an
    execution envelope, because the envelope is the ONLY thing the grant
    worker will act on.

    THE RULESET DEFAULTS TO ``allow`` AND HAS NO RULES, deliberately. Under
    the fixture's default-deny document this would refuse whatever the guard
    did, and the test would assert a value that is correct anyway. Here the
    ONLY thing standing between an offboarded person and a signed grant
    authorization is the active-identity gate.

    The REAL ``load_policy_inputs`` runs -- the fixture's monkeypatched stub
    is deliberately undone -- so the refusal comes from the production
    resolver reading a real (moto) SCIM table, not from a bundle a test
    constructed with ``group_ids=None``.
    """
    from unittest.mock import patch

    from src.app_github_authority import lambda_handler

    store, inputs, monkeypatch = env
    _create(store, inputs)
    _approve(store)

    # THE STUB IS REPLACED BY THE REAL LOADER. Everything above ran against
    # the allow-everything bundle, exactly as it would have while the
    # requester was employed; from here the production function reads.
    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", _REAL_LOAD_POLICY_INPUTS)

    # BLOCKER 1: the ruleset, the workflow rows, the auto_approve toggle and
    # the AWS reference row are SEEDED into protected storage, because that is
    # where the real loader reads them from now. Previously they were patched
    # into the public readers. Neither is the thing under test -- an offboarded
    # requester must refuse whatever ceiling the mapping resolves to.
    _seed_protected_inputs()

    with (
        # THE OFFBOARDING. Patched at core.policies' binding site, which is
        # where both the strict resolver and evaluate_request read it.
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": False, "group_ids": []}),
    ):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "requester_inactive"}, (
        "an approved request granted after the requester was offboarded"
    )

    # AND NOTHING WAS CLAIMED. A refusal that still consumed the intent's
    # execution claim would be a different bug wearing this one's clothes.
    assert store.read_evidence(INTENT_ID, "execution_authorization") is None


def test_the_offboarding_refusal_is_the_scim_row_and_not_the_harness(env):
    """THE CONTROL for the test above, and it is not decoration.

    ``_user_group_ids_strict`` returns ``None`` from ``_normalize_email``
    BEFORE it ever reads the directory when the email is empty -- and
    ``reevaluate_before_execution`` sources the email from the stored
    evaluation row. So a harness whose stored email was blank would produce
    ``requester_inactive`` without the SCIM patch ever being consulted, and
    the test above would assert the right string for entirely the wrong
    reason.

    Same fixture, same real loader, same default-allow ruleset -- the ONLY
    difference is ``active: True``. If this also refused as
    ``requester_inactive``, the email would be the cause rather than the SCIM
    row.
    """
    from unittest.mock import patch

    from src.app_github_authority import lambda_handler

    store, inputs, monkeypatch = env
    _create(store, inputs)
    _approve(store)

    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", _REAL_LOAD_POLICY_INPUTS)

    _seed_protected_inputs()

    with (
        # THE ONLY LINE THAT DIFFERS from the offboarding test.
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
    ):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result.get("reason") != "requester_inactive", (
        "an ACTIVE requester was refused as inactive -- the refusal comes from the harness "
        "(most likely an empty stored email short-circuiting the resolver), not from the SCIM row"
    )


# ---------------------------------------------------------------------------
# TASK 20: the authority SENDS the signed authorization to the grant queue.
#
# Everything above this point proves the handler MINTS. None of it proves the
# mint ever reaches a worker -- and until this task, it didn't: the handler
# pushed the row out with ``last_reason="not_sent"`` and returned. These tests
# drive the real ``lambda_handler`` against a real (moto) SQS queue.
# ---------------------------------------------------------------------------


def test_the_authority_is_the_one_that_enqueues_and_records_the_sent_generation(signing_env):
    """THE HAPPY PATH. A mint that is never sent is not an authorization
    that ever executes -- this is what actually hands the envelope to the
    worker, and it must record exactly what it sent so a later invocation
    (Task 19b's already-sent gate) knows not to re-mint."""
    from src.app_github_authority import lambda_handler

    store, inputs, _, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store)
    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    # OPUS REVIEW, FIX ROUND 1 (minor 4): the token travels ONLY through the
    # queue now -- asserted here, alongside the message shape, so a
    # regression that put it back on the return value would fail loudly.
    assert "authorization" not in result

    (message,) = _drain_grant_queue()
    body = json.loads(message["Body"])
    assert body.keys() == {"authorization", "intent_id", "generation"}
    assert body["intent_id"] == INTENT_ID
    assert body["generation"] == result["operation_generation"]
    # THE TOKEN ITSELF, PROVEN REAL rather than merely present: it must
    # verify against the pinned key, and name this exact intent.
    authorization = _verifier(kms, key_id).verify(body["authorization"], now=datetime.now(UTC))
    assert authorization.request_id == INTENT_ID
    assert authorization.operation_generation == result["operation_generation"]

    row = _pending(store)
    assert int(row["sent_generation"]) == result["operation_generation"]
    assert row["last_reason"] == "sent"
    # THE TIGHTENED DUE TIME, PINNED EXACTLY: `sent_expires_at + 60s`, not
    # merely "later than before" -- a due time that quietly reverted to the
    # old 10-minute dispatch due would still pass a weaker assertion.
    assert datetime.fromisoformat(row["pending_due_at"]) == datetime.fromisoformat(row["sent_expires_at"]) + timedelta(
        seconds=60
    )


def test_a_send_failure_leaves_sent_generation_unset_and_the_retry_supersedes(signing_env, monkeypatch):
    """THE ORDER THAT MAKES A SEND FAILURE SAFE TO RETRY. ``record_sent_
    generation`` must happen AFTER the send succeeds, never before or
    alongside it -- a send that raises must leave the row exactly as if
    nothing had been sent, so the async retry re-enters, finds no
    ``sent_generation``, and mints a FRESH (superseding) generation rather
    than believing generation 1 already went out when it never left this
    process."""
    from src.app_github_authority import lambda_handler

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    _make_sqs_fail_once(monkeypatch)
    # NARROWED (Opus review, fix round 1, minor 3): the exact simulated
    # failure, not a bare Exception -- a bare catch would also swallow an
    # unrelated bug (a TypeError from a signature mismatch, say) and still
    # report this test green.
    with pytest.raises(RuntimeError, match="simulated transient SQS failure"):
        lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert "sent_generation" not in _pending(store)

    retry = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert retry["operation_generation"] == 2
    (message,) = _drain_grant_queue()
    assert json.loads(message["Body"])["generation"] == 2


def test_a_second_invocation_after_a_send_does_not_mint_again(signing_env):
    """IDEMPOTENCY. A duplicate authority invocation after a successful send
    (a redelivered async Event, a duplicate F nudge) must not mint or send a
    second time -- Task 19b's step 5 (``already_sent``) is what refuses it,
    and this is the proof the refusal actually follows a real send rather
    than merely a recorded generation nothing ever transmitted."""
    from src.app_github_authority import lambda_handler

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    lambda_handler({"intent_id": INTENT_ID}, _Context())
    again = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert again["reason"] == "already_sent"
    assert len(_drain_grant_queue()) == 1


def test_the_enqueued_body_is_accepted_by_the_real_grant_worker_handler(signing_env, monkeypatch):
    """SPEC 11: THE ROUND TRIP. A message this handler enqueues must be one
    ``app_github_grant.lambda_handler`` -- the real SQS-triggered worker
    entry point, not a primitive -- actually accepts and hands to
    ``execute_grant``. ``_build_clients`` is stubbed to an empty dict (this
    test is about the MESSAGE SHAPE, not the worker's own AWS wiring, which
    Task 17's tests already cover) and ``execute_grant`` is stubbed to record
    the token it was asked to redeem."""
    from src import app_github_grant
    from src.app_github_authority import lambda_handler

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    lambda_handler({"intent_id": INTENT_ID}, _Context())
    (message,) = _drain_grant_queue()

    seen = []

    @dataclass
    class _Result:
        outcome: str = "active"
        reason: str | None = None
        entitlement_key: str = "k"

    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.grant.execute_grant", lambda token, **_: seen.append(token) or _Result())
    response = app_github_grant.lambda_handler({"Records": [{"messageId": "m1", "body": message["Body"]}]}, _Context())

    assert response == {"batchItemFailures": []}
    assert seen == [json.loads(message["Body"])["authorization"]]


def test_a_superseded_token_that_reached_the_queue_is_refused_by_the_real_grant_worker(signing_env):
    """THE SUPERSEDE PROOF THE HAPPY-PATH TESTS DO NOT COVER.

    ``test_a_send_failure_leaves_sent_generation_unset_and_the_retry_
    supersedes`` proves a re-mint happens when generation 1 never reached the
    queue. It does NOT prove the sharper claim: a generation-1 message that
    DID reach the queue, followed by a genuine re-mint (Task 19b's dispatch
    delay path), leaves that stale message unusable. This is the case a
    stuck/duplicated SQS delivery actually produces, and it is exactly what
    ``consume_authorization``'s live-generation check
    (``authority.py:1037-1042``) exists to refuse.

    Real ``execute_grant`` runs, against the SAME (moto) authority and
    entitlement stores the handler used -- not a stub -- because the
    property under test is a real cross-module state read, and only
    ``consume_authorization``'s first step (the envelope) plus its second
    (current authority state) are reached before the refusal: no broker,
    scheduler or lambda client is ever touched, so those may stay as stub
    values ``execute_grant`` never calls.
    """
    from src.app_github_authority import lambda_handler
    from src.github_jit.entitlement_store import EntitlementStore
    from src.github_jit.grant import execute_grant
    from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationVerifier

    store, inputs, mp, kms, key_id = signing_env
    _create(store, inputs)
    _approve(store)

    first = lambda_handler({"intent_id": INTENT_ID}, _Context())
    (stale_message,) = _drain_grant_queue()
    assert json.loads(stale_message["Body"])["generation"] == first["operation_generation"] == 1

    # FORCE A GENUINE RE-MINT (Task 19b's dispatch-delay path, not a send
    # failure): expire the recorded ``sent_expires_at`` so step 5's
    # already-sent gate no longer shields generation 1, then invoke again.
    _expire_sent_window(store)

    second = lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert second["operation_generation"] == 2, "the re-mint must supersede generation 1, or this test proves nothing"

    entitlement_store = EntitlementStore(table_name=ENTITLEMENTS_TABLE, region_name="us-east-1")
    verifier = AuthorizationVerifier(kms_client=kms, key_id=key_id, audience=GRANT_AUDIENCE)
    result = execute_grant(
        json.loads(stale_message["Body"])["authorization"],
        config=None,
        verifier=verifier,
        authority_store=store,
        entitlement_store=entitlement_store,
        catalog_store=None,
        scheduler_client=None,
        lambda_client=None,
        broker_function_name="unused",
        organization_logins={},
        admit_organization=lambda _org: None,
        revoke_queue_arn="unused",
        scheduler_role_arn="unused",
        worker_id="worker-1",
        invocation_deadline=datetime.now(UTC) + timedelta(seconds=30),
        now=datetime.now(UTC),
    )

    assert result.outcome == "refused"
    assert result.reason == "authorization_superseded", (
        f"the stale generation-1 message was NOT refused as superseded (got {result.reason!r}) -- "
        "a supersede-on-retry regression would let a duplicated SQS delivery execute a stale grant"
    )


# ---------------------------------------------------------------------------
# TASK 19b: the dispatch lease, gate order, and the A<->F loop.
# ---------------------------------------------------------------------------


def _entitlement_store():
    from src.github_jit.entitlement_store import EntitlementStore

    return EntitlementStore(table_name=ENTITLEMENTS_TABLE, region_name="us-east-1")


def _authorization_payload(*, generation, nonce, supersedes=None, approved_duration_hours=4):
    """The shape ``authorize_execution`` writes (authority_store.py:542-590's
    ``record_authorization`` validates only that ``payload["generation"]``
    exists; this mirrors every field a reader -- ``operation_belongs_to_intent``,
    the ``already_sent`` gate -- actually looks at)."""
    return {
        "generation": generation,
        "nonce": nonce,
        "action": "grant",
        "audience": "github-jit-grant",
        "policy_version": "8",
        "approved_duration_hours": approved_duration_hours,
        "grant_deadline": (NOW + timedelta(hours=approved_duration_hours)).isoformat(),
        "anchored_at": NOW.isoformat(),
        "issued_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(seconds=120)).isoformat(),
        "supersedes": supersedes,
    }


def _delete_installation_document():
    """Undo what ``env`` seeded: the UNCONFIGURED state (Task 19b's
    ``installation_unconfigured`` configuration-refusal exit)."""
    boto3.resource("dynamodb", region_name="us-east-1").Table(POLICY_TABLE).delete_item(
        Key={"authority_key": f"github_installation#{ORG_ID}"}
    )


class _RecordingGateway:
    """The minimal F-facing gateway: this section's scenarios never reach a
    surface to re-render (no ``slack_confirmation``/``slack_approval``
    evidence is seeded), so only the requester-DM send needs a real method."""

    def __init__(self):
        self.calls: list[tuple] = []

    def post_requester_dm(self, *, user_id, text):
        self.calls.append((user_id, text))
        return {"ok": True}


def _followup_deps(store, *, invoke_authority, now=None):
    """A real ``FollowupDeps`` over the SAME moto tables, like Task 15's own
    fixture (``tests/security/test_github_followup.py``'s ``deps()``) -- the
    entitlement read and the config read are the only two narrow callables F
    needs beyond the authority store itself."""
    from src.security.github_followup import FollowupDeps

    return FollowupDeps(
        authority_store=store,
        replay_store=None,
        gateway=_RecordingGateway(),
        read_operation=lambda entitlement_key: _entitlement_store().read_operation_for_action(entitlement_key),
        read_config=lambda key: None,
        repository_name=lambda repository_id, *, organization_id: None,
        invoke_authority=invoke_authority,
        now=now if now is not None else datetime.now(UTC),
    )


def test_grant_disabled_closes_as_granting_paused_with_no_claim_sign_or_send(signing_env, monkeypatch):
    """I5/Q7: off means expire, never a burst on resume."""
    from src.app_github_authority import lambda_handler

    store, inputs, mp, kms, key_id = signing_env
    mp.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "granting_paused"}
    assert store.read_evidence(INTENT_ID, "cancellation")["reason"] == "granting_paused"
    assert getattr(store.read_intent_for_action(INTENT_ID), "claimed_by", None) is None
    assert store.read_evidence(INTENT_ID, "authorization") is None
    assert _pending(store)["phase"] == "closed"


def test_grant_enabled_proceeds(signing_env):
    from src.app_github_authority import lambda_handler

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"


PLAY_ORG_ID = "100000002"


def _second_org_intent(signing_env, monkeypatch, *, rollout, killed=False):
    """A configured, installed, approved NON-primary intent, with the
    multi-org flag in the requested state. The kill goes through the same
    ``_killed`` seam ``make kill`` feeds, never a patched ``is_enabled``."""
    from src.core import flags
    from src.security.policy_authority import PolicyAuthorityStore

    store, inputs, mp, *_ = signing_env
    mp.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:acmesecurity,{PLAY_ORG_ID}:acme-playground")
    mp.setenv("FLAG_GITHUB_JIT_MULTI_ORG_PICKER", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "github_jit.multi_org_picker")
    PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1").put(
        f"github_installation#{PLAY_ORG_ID}",
        {"organization_id": PLAY_ORG_ID, "installation_id": "70000001"},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    _create(store, inputs, organization_id=PLAY_ORG_ID)
    _approve(store)
    return store


@pytest.mark.parametrize(("rollout", "killed"), [("false", False), ("true", True)], ids=["never_enabled", "killed"])
def test_flag_off_a_non_primary_intent_is_cancelled_granting_paused_and_nothing_is_signed(
    signing_env, monkeypatch, caplog, rollout, killed
):
    from src.app_github_authority import lambda_handler

    store = _second_org_intent(signing_env, monkeypatch, rollout=rollout, killed=killed)

    with caplog.at_level("INFO"):
        result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "granting_paused"}
    assert store.read_evidence(INTENT_ID, "cancellation")["reason"] == "granting_paused"
    assert store.read_evidence(INTENT_ID, "authorization") is None
    assert _pending(store)["phase"] == "closed"
    assert _drain_grant_queue() == []
    assert f"github_jit.authority.organization_paused organization={PLAY_ORG_ID}" in caplog.text


def test_flag_off_a_primary_intent_is_authorized_as_today(signing_env, monkeypatch):
    from src.app_github_authority import lambda_handler

    store, inputs, mp, *_ = signing_env
    mp.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:acmesecurity,{PLAY_ORG_ID}:acme-playground")
    mp.setenv("FLAG_GITHUB_JIT_MULTI_ORG_PICKER", "false")
    _create(store, inputs)
    _approve(store)

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"


def test_flag_on_a_non_primary_intent_is_authorized(signing_env, monkeypatch):
    from src.app_github_authority import lambda_handler

    _second_org_intent(signing_env, monkeypatch, rollout="true")

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"
    (message,) = _drain_grant_queue()
    assert message["Body"]


def test_two_concurrent_invocations_mint_one_generation(signing_env):
    """R11: the lease, not the claim, serialises them."""
    from src.app_github_authority import lambda_handler
    from src.github_jit import pending

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    held = pending.PendingStore(store._table, store._client)
    assert held.take_lease(INTENT_ID, "other-invocation", datetime.now(UTC))

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "skip", "reason": "dispatch_in_progress"}
    assert store.read_evidence(INTENT_ID, "authorization") is None


def test_not_submitted_refuses_even_with_an_approve_decision(env):
    """R15: the create-time auto decision cannot execute without a SUBMIT."""
    from src.app_github_authority import lambda_handler
    from src.github_jit import pending

    store, inputs, _ = env
    _create(store, inputs)
    store.save_evidence(
        INTENT_ID,
        evidence_id="decision",
        payload={
            "decision": "approve",
            "approver_id": "authority:auto",
            "approved_duration_hours": 4,
            "policy_version": "8",
        },
        now=NOW,
    )
    store._client.transact_write_items(
        TransactItems=[
            pending.dispatch_put_from_submit(
                store.table_name, INTENT_ID, now=datetime.now(UTC), approved_at=datetime.now(UTC)
            )
        ]
    )
    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "not_submitted"


@dataclass
class _GateScenario:
    name: str
    arrange: "Callable[[object, object, object], dict]"
    #: PF13/item 21: the fixed ``github_jit.authority.dispatch_failed`` token
    #: this scenario's exit must log, or ``None`` for an exit that does not
    #: (an ordinary refusal/expiry with no alert-worthy closure).
    expect_log_token: "str | None" = None
    #: FIX ROUND 1 item 3 (Opus review): the exact reason this scenario's
    #: exit must record -- ``closed_reason`` when the row closes, or
    #: ``last_reason`` when it stays open and is only pushed out. Every
    #: scenario names one (``None`` would defeat the property test's whole
    #: point of proving the RIGHT reason landed, not merely SOME reason).
    expect_reason: str = ""
    #: Whether this scenario's exit CLOSES the row (``True``) or merely
    #: PUSHES its due time forward while staying open (``False``).
    expect_closed: bool = True
    #: TASK 20: the ONE exit (``sent``) that TIGHTENS the due time instead of
    #: extending it -- the successful-send push moves the due to just past
    #: the envelope's own (120s) expiry, which is SOONER than the 10-minute
    #: dispatch-phase due this scenario's row was arranged with. Every other
    #: scenario's exit still pushes strictly forward.
    tightens_due: bool = False


def _arrange_not_submitted(store, inputs, mp):
    from src.github_jit import pending as pending_mod

    _create(store, inputs)
    store._client.transact_write_items(
        TransactItems=[
            pending_mod.dispatch_put_from_submit(
                store.table_name, INTENT_ID, now=datetime.now(UTC), approved_at=datetime.now(UTC)
            )
        ]
    )
    return _pending(store)


def _arrange_not_approved(store, inputs, mp):
    _create(store, inputs)
    _dispatchable(store)
    return _pending(store)


def _arrange_already_sent(store, inputs, mp):
    from src.github_jit.pending import PendingStore

    _create(store, inputs)
    _approve(store)
    store.record_authorization(
        INTENT_ID, evidence_id="authorization", payload=_authorization_payload(generation=1, nonce="n1"), now=NOW
    )
    PendingStore(store._table, store._client).record_sent_generation(
        INTENT_ID, 1, datetime.now(UTC) + timedelta(minutes=10)
    )
    return _pending(store)


def _arrange_dispatch_expired(store, inputs, mp):
    from src.github_jit import pending as pending_mod

    _create(store, inputs)
    _approve(store)
    old_row = dict(_pending(store))
    old_row["approved_at"] = pending_mod.iso(datetime.now(UTC) - pending_mod.DISPATCH_WINDOW - timedelta(hours=1))
    # A plain resource-level Put (not the low-level *_put transact helpers):
    # this test is REPLACING the whole row with an earlier approved_at, which
    # none of the production TransactItems builders express -- they only ever
    # advance a row forward.
    store._table.put_item(Item=old_row)
    return _pending(store)


def _arrange_granting_paused(store, inputs, mp):
    _create(store, inputs)
    _approve(store)
    mp.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    return _pending(store)


def _arrange_attempts_exhausted(store, inputs, mp):
    from src.github_jit.pending import PendingStore

    _create(store, inputs)
    _approve(store)
    held = PendingStore(store._table, store._client)
    for _ in range(5):
        held.increment_attempts(INTENT_ID)
    return _pending(store)


def _arrange_reevaluation_denied(store, inputs, mp):
    _create(store, inputs)
    _approve(store)
    revoked = _Inputs(
        inputs.duration_catalog,
        ruleset={"policy_id": "ruleset", "version": 9, "default_action": "deny", "rules": []},
    )
    mp.setattr("src.github_jit.inputs.load_policy_inputs", lambda **kwargs: revoked)
    return _pending(store)


def _arrange_routing_tightened(store, inputs, mp):
    """I3's `requires_reapproval` exit: an auto-approved intent whose route
    TIGHTENED (auto -> manual) before dispatch. `_evaluate` derives
    `requires_human` from `inputs.auto_approve_enabled`
    (`authority.py:280`/`:292`), and the SAME `inputs` object is what
    `load_policy_inputs` is stubbed to return on every call (the `env`
    fixture), so flipping it in place after creation is what makes the
    re-evaluation at dispatch see a TIGHTENED route without a second
    `_Inputs` instance."""
    from src.security.store import EvidenceReplayStore

    inputs.auto_approve_enabled = True
    replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    _create(store, inputs, replay_store=replay)
    _dispatchable(store)
    inputs.auto_approve_enabled = False
    return _pending(store)


def _arrange_cancelled_at_claim(store, inputs, mp):
    from src.github_jit.authority import record_cancellation

    _create(store, inputs)
    _approve(store)
    record_cancellation(store=store, intent_id=INTENT_ID, reason="withdrawn", actor_id=ACTOR, now=NOW)
    return _pending(store)


def _arrange_installation_refused(store, inputs, mp):
    _create(store, inputs)
    _approve(store)
    _delete_installation_document()
    return _pending(store)


def _arrange_success(store, inputs, mp):
    _create(store, inputs)
    _approve(store)
    return _pending(store)


GATE_SCENARIOS = [
    _GateScenario("not_submitted", _arrange_not_submitted, expect_reason="not_submitted"),
    _GateScenario("not_approved", _arrange_not_approved, expect_reason="not_approved"),
    _GateScenario("already_sent", _arrange_already_sent, expect_reason="already_sent", expect_closed=False),
    _GateScenario(
        "dispatch_expired",
        _arrange_dispatch_expired,
        expect_log_token="dispatch_expired",
        expect_reason="dispatch_expired",
    ),
    _GateScenario("granting_paused", _arrange_granting_paused, expect_reason="granting_paused"),
    _GateScenario(
        "attempts_exhausted",
        _arrange_attempts_exhausted,
        expect_log_token="dispatch_exhausted",
        expect_reason="dispatch_exhausted",
    ),
    _GateScenario("reevaluation_denied", _arrange_reevaluation_denied, expect_reason="eligibility_revoked"),
    _GateScenario("routing_tightened", _arrange_routing_tightened, expect_reason="routing_tightened"),
    _GateScenario("cancelled_at_claim", _arrange_cancelled_at_claim, expect_reason="cancelled"),
    _GateScenario(
        "installation_refused",
        _arrange_installation_refused,
        expect_reason="installation_unconfigured",
        expect_closed=False,
    ),
    _GateScenario("success", _arrange_success, expect_reason="sent", expect_closed=False, tightens_due=True),
]


@pytest.mark.parametrize("scenario", GATE_SCENARIOS, ids=lambda s: s.name)
def test_every_exit_closes_the_row_or_pushes_its_due_time(signing_env, scenario, caplog):
    """R12, as a property over every returned exit.

    FIX ROUND 1 item 3 (Opus review): the property alone (closed, or pushed
    forward) is satisfied by ANY reason landing in the right attribute -- it
    would not notice a scenario recording the WRONG reason as long as it
    picked one. ``expect_reason``/``expect_closed`` pin the exact
    ``closed_reason``/``last_reason`` this scenario's exit must record, per
    scenario, closing that gap.

    TASK 20's ``sent`` exit is the one exception to "pushed forward":
    ``tightens_due`` scenarios are asserted the OTHER direction -- due time
    strictly EARLIER than what the row was arranged with, but still strictly
    in the FUTURE (a push into the past would fire F's next check
    immediately, which R12's real concern -- "never left both open and
    unmoved" -- does not actually forbid, but a passing property test should
    still catch).
    """
    from src.github_jit import pending as pending_mod

    from src.app_github_authority import lambda_handler

    store, inputs, mp, *_ = signing_env
    before = scenario.arrange(store, inputs, mp)
    with caplog.at_level("ERROR"):
        lambda_handler({"intent_id": INTENT_ID}, _Context())
    after = _pending(store)

    if scenario.tightens_due:
        assert after["phase"] != "closed", scenario.name
        assert before["pending_due_at"] > after["pending_due_at"] > pending_mod.iso(datetime.now(UTC)), scenario.name
    else:
        assert after["phase"] == "closed" or after["pending_due_at"] > before["pending_due_at"], scenario.name

    if scenario.expect_closed:
        assert after["phase"] == "closed", scenario.name
        assert after["closed_reason"] == scenario.expect_reason, scenario.name
    else:
        assert after["phase"] != "closed", scenario.name
        assert after["last_reason"] == scenario.expect_reason, scenario.name

    if scenario.expect_log_token is not None:
        token = f"github_jit.authority.dispatch_failed reason={scenario.expect_log_token} intent_id={INTENT_ID}"
        assert any(token in record.getMessage() for record in caplog.records), (
            f"{scenario.name}: expected the fixed dispatch_failed token in the logs, got "
            f"{[r.getMessage() for r in caplog.records]}"
        )


@pytest.mark.parametrize(
    "state,outcome,reason,expect",
    [
        ("grant_pending", "unknown", None, "handed_to_reconcile"),
        ("grant_pending", "not_attempted", "baseline_unresolved", "handed_to_reconcile"),
        ("active", "observed_success", None, "handed_to_reconcile"),
        ("failed", "not_attempted", "already_sufficient", "handed_to_reconcile"),
        ("failed", "not_attempted", "baseline_unresolved", "grant_failed"),
        # FIX ROUND 1 item 4 (Opus review): the SECOND alerted resolution
        # reason (_ALERTED_GRANT_FAILED_RESOLUTIONS has exactly two members)
        # had no test at all -- only baseline_unresolved was exercised.
        ("failed", "not_attempted", "entitlement_frozen", "grant_failed"),
        ("failed", "definite_rejection", "github_rejected", "grant_failed"),
    ],
)
def test_an_existing_operation_closes_the_dispatch_and_only_a_definitive_failure_cancels(
    signing_env, state, outcome, reason, expect, caplog
):
    """R5/R6 at the authority."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.models import OperationLifecycleState, ProviderOutcome

    store, inputs, mp, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    # The intent's CURRENT authorization pointer names nonce n1; read the
    # payload shape record_authorization requires (authority_store.py:542-590).
    store.record_authorization(
        INTENT_ID, evidence_id="authorization", payload=_authorization_payload(generation=1, nonce="n1"), now=NOW
    )
    entitlements = _entitlement_store()
    key = store.read_intent_for_action(INTENT_ID).intent.entitlement_key()
    begun = entitlements.begin_operation(
        key, operation_id="op_n1", nonce="n1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    if state == "active":
        # advance_generation REFUSES a direct transition to ACTIVE (it is
        # reachable in production only through record_active_grant, which
        # also lands a GRANT# row and its expiry reservation -- none of
        # which this scenario, about the AUTHORITY's classification of an
        # already-resolved operation, needs). A raw update bypasses that
        # domain guard for exactly this test-only shape.
        entitlements._table.update_item(  # noqa: SLF001 -- test-only, see comment above
            Key={"pk": entitlements._pk(key), "sk": "OPERATION"},
            UpdateExpression="SET #state = :state, outcome = :outcome, generation = :next",
            ExpressionAttributeNames={"#state": "state"},
            ExpressionAttributeValues={
                ":state": OperationLifecycleState.ACTIVE.value,
                ":outcome": ProviderOutcome(outcome).value,
                ":next": begun.operation.generation + 1,
            },
        )
    elif state != "grant_pending" or outcome != "not_attempted":
        entitlements.advance_generation(
            key,
            operation_id="op_n1",
            expected_generation=begun.operation.generation,
            state=OperationLifecycleState(state),
            outcome=ProviderOutcome(outcome),
            now=NOW,
            resolution_reason=reason,
        )
    elif reason:
        entitlements.record_refusal_reason(
            key, operation_id="op_n1", expected_generation=begun.operation.generation, reason=reason, now=NOW
        )

    with caplog.at_level("ERROR"):
        lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert _pending(store)["closed_reason"] == expect
    cancellation = store.read_evidence(INTENT_ID, "cancellation")
    assert (cancellation is not None and cancellation["reason"] == "grant_failed") == (expect == "grant_failed")
    assert store.read_evidence(INTENT_ID, "authorization")["generation"] == 1, "a closed dispatch must never re-mint"

    # PF13/item 21 (FIX ROUND 1 item 4 extends this to BOTH alerted reasons,
    # not just the first): only the TWO entitlement-store admission refusals
    # (baseline_unresolved, entitlement_frozen) get the fixed alert token on
    # a grant_failed close -- an ordinary provider rejection (github_rejected)
    # must NOT double-page an operator who already gets the plain
    # grant_failed cancellation.
    token = f"github_jit.authority.dispatch_failed reason=grant_refused:{reason} intent_id={INTENT_ID}"
    logged = any(token in record.getMessage() for record in caplog.records)
    if expect == "grant_failed" and reason in ("baseline_unresolved", "entitlement_frozen"):
        assert logged, f"expected the fixed dispatch_failed token, got {[r.getMessage() for r in caplog.records]}"
    else:
        assert not logged, f"unexpected dispatch_failed token for reason={reason!r}"


def test_an_operation_for_another_intents_nonce_is_not_this_dispatch(signing_env):
    """P2: the operation row is per entitlement; only a nonce match counts."""
    from src.app_github_authority import lambda_handler
    from src.github_jit.models import OperationLifecycleState

    store, inputs, *_ = signing_env
    _create(store, inputs)
    _approve(store)
    key = store.read_intent_for_action(INTENT_ID).intent.entitlement_key()
    _entitlement_store().begin_operation(
        key, operation_id="op_other", nonce="other", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"


def test_one_configuration_refusal_and_its_followup_invoke_the_authority_exactly_once(env, monkeypatch):
    """PF3 (spec flaw, the A<->F loop). A refuses on a configuration state and
    pushes the row 10 min out with a last_reason; its finally-nudge runs F; F
    must NOT invoke A again for a row that is not due. Without this, each
    pass burns an attempt and a configuration wait becomes dispatch_exhausted
    within seconds."""
    from src import app_github_authority
    from src.github_jit import followup_nudge
    from src.security import github_followup

    store, inputs, _ = env
    _create(store, inputs)
    _approve(store)
    _delete_installation_document()  # installation_unconfigured: a configuration refusal
    invocations = []

    def _authority(intent_id):
        invocations.append(intent_id)
        app_github_authority.lambda_handler({"intent_id": intent_id}, _Context())
        return True

    def _nudge(intent_id, **_):
        github_followup.run_followup(intent_id, _followup_deps(store, invoke_authority=_authority))
        return True

    monkeypatch.setattr(followup_nudge, "nudge", _nudge)
    _authority(INTENT_ID)

    assert invocations == [INTENT_ID]
    row = _pending(store)
    assert row["last_reason"] == "installation_unconfigured"
    assert int(row["attempts"]) == 1


def test_an_unexpected_exception_pushes_the_row_before_reraising_so_the_loop_is_bounded(env, monkeypatch):
    """FIX ROUND 1 (Opus review, livelock). Before this fix, an exception
    raised anywhere in steps 1-7 (here: ``is_enabled`` itself raising, a
    PRE-STEP-8 dependency) propagated straight past every row-moving exit --
    the row kept its stale ``pending_due_at`` and had no ``last_reason`` at
    all, which F's own ``should_invoke_authority`` (PF3) reads as "never ran,
    invoke immediately". Wired to the REAL ``run_followup`` (not a stub, same
    shape as ``test_one_configuration_refusal_and_its_followup_invoke_the_
    authority_exactly_once`` above), this reproduced as an UNBOUNDED A<->F
    loop: the reviewer measured 9+ authority invocations for a single
    failure, and Lambda's own async-invoke retry policy would multiply it
    further in production.

    The fix makes this test assert EXACTLY ONE authority invocation (the
    initial one below, driven through ``_authority`` for symmetry with the
    other test's shape): the exception propagates out of that call, but by
    the time ``lambda_handler``'s ``finally`` fires the nudge, the row has
    ALREADY been pushed out with ``last_reason="authority_error"`` -- so
    F's own ``should_invoke_authority`` sees a due time in the future and
    does NOT invoke the authority a second time. Without the fix, F would
    see no ``last_reason`` at all and re-invoke immediately, and so on.

    MUTATION-PROVABLE: removing the ``push_due`` call from ``_dispatch``'s
    except-clause (reverting to the pre-fix behaviour) turns this into an
    unbounded recursive A<->F loop that only stops at Python's own
    recursion limit -- i.e. ``invocations`` ends up with far more than one
    entry, or the test errors out on ``RecursionError`` instead of the
    simulated fault. Verified by hand against the pre-fix shape while
    building this test.
    """
    from src import app_github_authority
    from src.core import flags
    from src.github_jit import followup_nudge
    from src.security import github_followup

    store, inputs, _ = env
    _create(store, inputs)
    _approve(store)

    def _raise_is_enabled(name):
        raise RuntimeError("simulated transient fault reading the grant_enabled flag")

    monkeypatch.setattr(flags, "is_enabled", _raise_is_enabled)

    invocations = []

    def _authority(intent_id):
        invocations.append(intent_id)
        with pytest.raises(RuntimeError, match="simulated transient fault"):
            app_github_authority.lambda_handler({"intent_id": intent_id}, _Context())
        return True

    def _nudge(intent_id, **_):
        github_followup.run_followup(intent_id, _followup_deps(store, invoke_authority=_authority))
        return True

    monkeypatch.setattr(followup_nudge, "nudge", _nudge)
    _authority(INTENT_ID)

    assert invocations == [INTENT_ID], (
        "the authority must be invoked exactly once -- a second entry would mean F re-invoked it "
        "immediately instead of waiting for the pushed-out due time"
    )
    row = _pending(store)
    assert row["last_reason"] == "authority_error"
    assert row["phase"] == "dispatch", "an error must push the row out, never close it"


def test_a_legacy_document_naming_another_org_is_unconfigured_for_this_org(env):
    """Controller ruling F2: only a PER-ORG document naming another org is a
    mismatch. A legacy one naming another org is treated as absent."""
    from src.app_github_authority import lambda_handler
    from src.security.policy_authority import PolicyAuthorityStore

    store, inputs, _ = env
    _delete_installation_document()
    PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1").put(
        "github_installation",
        {"organization_id": "100000002", "installation_id": "77777"},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    _create(store, inputs)
    _approve(store)

    assert lambda_handler({"intent_id": INTENT_ID}, _Context()) == {
        "outcome": "deny",
        "reason": "installation_unconfigured",
    }


def test_an_unconfigured_org_pushes_the_row_out_with_the_new_reason(env):
    """An intent whose org is not in GITHUB_ORGANIZATIONS refuses with
    organization_not_configured and is pushed out, not closed."""
    from src.app_github_authority import lambda_handler

    store, inputs, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "999:elsewhere")
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "organization_not_configured"}
    row = _pending(store)
    assert row["last_reason"] == "organization_not_configured"


# ---------------------------------------------------------------------------
# No repository grant is signed while the cleanup sweep cannot vouch for removals
# ---------------------------------------------------------------------------


def _cleanup_store():
    return EntitlementStore(table_name=ENTITLEMENTS_TABLE, region_name="us-east-1")


@pytest.mark.parametrize(
    "stalled, age",
    [(3, timedelta(0)), (0, timedelta(minutes=11)), (None, None)],
    ids=["stalled", "stale", "never_reported"],
)
def test_nothing_is_signed_while_cleanup_is_not_healthy(signing_env, stalled, age):
    from src.app_github_authority import lambda_handler

    store, inputs, mp, kms, key_id = signing_env
    cleanup = _cleanup_store()
    if stalled is None:
        cleanup._table.delete_item(Key={"pk": "CLEANUP#status", "sk": "STATUS"})
        assert cleanup.read_cleanup_status() is None
    else:
        cleanup.publish_cleanup_status(overdue_count=stalled, stalled_count=stalled, now=datetime.now(UTC) - age)
    _create(store, inputs)
    _approve(store)

    result = lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "deny", "reason": "cleanup_behind"}
    assert store.read_evidence(INTENT_ID, "cancellation") is None
    assert store.read_evidence(INTENT_ID, "authorization") is None
    row = _pending(store)
    assert (row["phase"], row["last_reason"]) == ("dispatch", "cleanup_behind")
    assert int(row.get("attempts", 0)) == 0
    due = datetime.fromisoformat(row["pending_due_at"]) - datetime.now(UTC)
    assert timedelta(minutes=4) < due <= timedelta(minutes=5)


def test_a_postponed_request_is_signed_once_cleanup_recovers(signing_env):
    from src.app_github_authority import lambda_handler

    store, inputs, mp, kms, key_id = signing_env
    _cleanup_store().publish_cleanup_status(overdue_count=0, now=datetime.now(UTC) - timedelta(minutes=11))
    _create(store, inputs)
    _approve(store)
    for _ in range(12):
        assert lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "cleanup_behind"

    _cleanup_store().publish_cleanup_status(overdue_count=0, now=datetime.now(UTC))

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"


def test_the_first_sweep_of_a_fresh_installation_opens_dispatch(signing_env):
    from src.app_github_authority import lambda_handler
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    store, inputs, mp, kms, key_id = signing_env
    cleanup = _cleanup_store()
    cleanup._table.delete_item(Key={"pk": "CLEANUP#status", "sk": "STATUS"})
    reconcile_due_work(
        entitlement_store=cleanup,
        sqs_client=None,
        revoke_queue_url="unused",
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        sweep_id="first",
        now=datetime.now(UTC),
    )
    _create(store, inputs)
    _approve(store)

    assert lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "proceed"
