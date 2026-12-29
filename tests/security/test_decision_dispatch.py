"""The decision path's ORDER, pinned by tests rather than by prose.

Every carried obligation from Tasks 6 and 7 is a statement about ordering, and
none of them can be enforced structurally:

* ``verify_click_coordinate`` MUST run before ``bind_action``. The gateway
  cannot enforce its own call -- ``response_url`` and OPS_BOT_TOKEN paths never
  reach it -- so the obligation is held HERE, by
  :func:`test_bind_action_is_unreachable_without_a_prior_coordinate_check`.
* The Task 7 nonce MUST be consumed at the authority, because an approve/deny
  replayed there is a SECOND DECISION.
* Verification MUST precede the claim, so a rejected click leaves no PENDING
  row that would lock out the genuine one.

Real objects throughout: a real ``SlackGateway`` over a real
``ProtectedMessageStore``, a real ``AuthorityStore`` and a real
``EvidenceReplayStore``, all against moto. A double here would only prove this
file agrees with itself; what is under test is that DynamoDB's conditions and
the gateway's real refusals compose into the ordering above.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit import pending as pending_mod
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.security.decision_dispatch import (
    ApproverPolicy,
    DecisionRefused,
    decision_replay_key,
    dispatch_decision,
)
from src.security.evidence import Action, VerifiedSlackAction, intent_digest
from src.security.policy_authority import ADMIN_USERS_KEY, PolicyAuthorityStore
from src.security.protected_messages import ProtectedMessageStore
from src.security.slack_gateway import SlackGateway
from src.security.store import EvidenceReplayStore
from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS
from tests.security.test_slack_gateway import _RecordingSlack

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"
PROTECTED_TABLE = "CloudAccess-ProtectedMessages"
POLICY_TABLE = "CloudAccess-PolicyAuthority"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
INTENT_ID = "intent-1"
WORKSPACE = "T0000WORK"
REQUESTER = "U_REQUESTER"
APPROVER = "U_APPROVER"
CHANNEL = "C_APPROVALS"
MESSAGE_TS = "222.333"


def _intent() -> GrantIntent:
    return GrantIntent(
        intent_id=INTENT_ID,
        identity=VerifiedGitHubIdentity(
            actor_id=REQUESTER,
            github_user_id="gh-1",
            github_login="alice",
            evidence_ref="saml-evidence-1",
        ),
        actor_id=REQUESTER,
        organization_id="org-1",
        repository_id="repo-1",
        role="write",
        requested_duration_hours=4,
        justification="ship the fix",
        requested_at=NOW,
    )


def _evidence(
    *,
    action: Action = Action.APPROVE,
    actor_id: str = APPROVER,
    digest: str | None = None,
    channel_id: str | None = CHANNEL,
    message_ts: str | None = MESSAGE_TS,
    intent_id: str = INTENT_ID,
    signed_at: datetime = NOW,
) -> VerifiedSlackAction:
    """Evidence as the ingress would hand it over: already signature-verified.

    ``signed_at`` is relative to the dispatch ``now`` a caller will pass, NOT
    always ``NOW``: ``bind_action`` runs before every other check, so a click
    simulated hours after ``NOW`` must carry evidence signed just before its
    own ``now``, or it is refused ``evidence_expired`` and the test passes for
    the wrong reason (PF1; reused by Tasks 13/17).
    """
    return VerifiedSlackAction(
        actor_id=actor_id,
        workspace_id=WORKSPACE,
        action=action,
        intent_id=intent_id,
        claimed_intent_digest=digest if digest is not None else intent_digest(_intent()),
        replay_key="replay-1",
        signed_at=signed_at,
        expires_at=signed_at + timedelta(minutes=5),
        body_sha256="b" * 64,
        channel_id=channel_id,
        message_ts=message_ts,
    )


class _Harness:
    """The real objects, wired the way the boundary wires them."""

    def __init__(self):
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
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
            TableName=PROTECTED_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        resource = boto3.resource("dynamodb", region_name="us-east-1")

        self.authority = AuthorityStore(
            table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1"
        )
        self.replay = EvidenceReplayStore(
            table_name=REPLAY_TABLE,
            region_name="us-east-1",
            dynamodb_resource=resource,
            dynamodb_client=client,
        )
        self.protected = ProtectedMessageStore(table=resource.Table(PROTECTED_TABLE))
        self.gateway = SlackGateway(slack_client=None, protected_store=self.protected)
        self.policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
        self.policy = ApproverPolicy(self.policy_store)

        self.authority.save_intent(_intent(), now=NOW)
        self.protected.record(CHANNEL, MESSAGE_TS, INTENT_ID, kind="approval")
        self.policy_store.seed_baseline(ADMIN_USERS_KEY, [APPROVER], source="inventory", reviewed_by="alexm", now=NOW)

        # The PENDING approval row production writes at SUBMIT. Without it
        # every approve now fails its §6.4a condition by design -- do NOT
        # loosen the condition to make old tests pass.
        client.transact_write_items(
            TransactItems=[pending_mod.approval_put(AUTHORITY_TABLE, INTENT_ID, submitted_at=NOW - timedelta(hours=1))]
        )

    def dispatch(self, evidence, **kwargs):
        return dispatch_decision(
            evidence,
            authority_store=self.authority,
            replay_store=self.replay,
            gateway=self.gateway,
            policy_authority=self.policy,
            now=kwargs.pop("now", NOW),
            **kwargs,
        ).result

    def dispatch_outcome(self, evidence, **kwargs):
        return dispatch_decision(
            evidence,
            authority_store=self.authority,
            replay_store=self.replay,
            gateway=self.gateway,
            policy_authority=self.policy,
            now=kwargs.pop("now", NOW),
            **kwargs,
        )

    def decision_row(self):
        return (
            boto3.resource("dynamodb", region_name="us-east-1")
            .Table(REPLAY_TABLE)
            .get_item(Key={"replay_key": decision_replay_key(INTENT_ID)}, ConsistentRead=True)
            .get("Item")
        )


@pytest.fixture
def harness():
    with mock_aws():
        yield _Harness()


# ---------------------------------------------------------------------------
# 1. The happy path, with exact stored values
# ---------------------------------------------------------------------------


def test_a_legitimate_approval_commits_the_decision_and_its_evidence(harness):
    result = harness.dispatch(_evidence())

    assert result["decision"] == "approve"
    assert result["approver_id"] == APPROVER
    assert result["intent_id"] == INTENT_ID

    stored = harness.authority.read_evidence(INTENT_ID, "decision")
    assert stored["decision"] == "approve"
    assert stored["approver_id"] == APPROVER
    assert stored["binding_digest"] == result["binding_digest"]
    # Task 9 binds its authorization to the policy generation that decided.
    assert stored["policy_version"] == "1"

    assert harness.decision_row()["state"] == "complete"


# ---------------------------------------------------------------------------
# 2. THE TASK 6 CARRIED OBLIGATION
# ---------------------------------------------------------------------------


def test_a_click_from_an_unrecognised_message_is_refused(harness):
    """A lookalike posted by a response_url or the OPS_BOT_TOKEN client.

    It carries a REAL intent_id and a REAL digest, so every cryptographic
    check downstream passes. Only the coordinate check catches it.
    """
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(channel_id="C_ATTACKER", message_ts="999.999"))

    assert raised.value.reason == "unrecognised_approval_message"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    assert harness.decision_row() is None, "a refused click must leave no claim behind"


def test_a_genuine_message_clicked_for_a_different_intent_is_refused(harness):
    """Two individually valid halves, one invalid RELATIONSHIP.

    The approval message is real and the intent is real -- they just are not
    the same request. This is the pairing check, and it is the reason the
    obligation cannot be satisfied by checking either half alone.
    """
    harness.protected.record("C_OTHER", "444.555", "intent-other", kind="approval")

    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(channel_id="C_OTHER", message_ts="444.555"))

    assert raised.value.reason == "intent_coordinate_mismatch"
    assert harness.decision_row() is None


def test_bind_action_is_unreachable_without_a_prior_coordinate_check(harness, monkeypatch):
    """THE OBLIGATION, pinned as an ordering rather than as prose.

    ``verify_click_coordinate`` has no structural enforcement: the gateway
    cannot require its own call, because the ``response_url`` and
    OPS_BOT_TOKEN paths never reach the gateway at all. So this test asserts
    the call ORDER directly -- if a future edit moves ``bind_action`` ahead of
    the coordinate check, or drops the check, this fails.

    Recording the order (rather than patching ``bind_action`` to explode) is
    deliberate: patching the function under test is one of the vacuity
    mechanisms this feature has already been bitten by. Here both real
    functions still run; only their sequence is observed.
    """
    calls: list[str] = []

    real_verify = harness.gateway.verify_click_coordinate

    def _record_verify(**kwargs):
        calls.append("verify_click_coordinate")
        return real_verify(**kwargs)

    monkeypatch.setattr(harness.gateway, "verify_click_coordinate", _record_verify)

    import src.security.decision_dispatch as dispatch_module
    from src.security.evidence import bind_action as real_bind

    def _record_bind(*args, **kwargs):
        calls.append("bind_action")
        return real_bind(*args, **kwargs)

    monkeypatch.setattr("src.security.evidence.bind_action", _record_bind)
    assert dispatch_module.dispatch_decision is dispatch_decision

    harness.dispatch(_evidence())

    assert calls == ["verify_click_coordinate", "bind_action"], (
        "bind_action ran without a prior verify_click_coordinate on the same coordinate"
    )


def test_the_coordinate_check_precedes_binding_even_when_binding_would_fail(harness):
    """Order proven by OUTCOME, not only by observation.

    The digest is wrong AND the coordinate is wrong. Whichever check runs
    first decides the reason code, so the reason is a witness to the order
    that survives any refactor of how the calls are instrumented.
    """
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(digest="f" * 64, channel_id="C_ATTACKER", message_ts="1.1"))

    assert raised.value.reason == "unrecognised_approval_message"


# ---------------------------------------------------------------------------
# 3. THE TASK 7 CARRIED OBLIGATION: the nonce is consumed
# ---------------------------------------------------------------------------


def test_a_replayed_decision_returns_the_original_and_grants_nothing_new(harness):
    """ "Replay is idempotent, not a new grant" (design section 4 point 3)."""
    first = harness.dispatch(_evidence())
    second = harness.dispatch(_evidence())

    assert second == first
    # Still exactly ONE evidence row: the second delivery committed nothing.
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "approve"


def test_a_deny_cannot_follow_an_approve_on_the_same_intent(harness):
    """The claim key is ACTION-AGNOSTIC, and this is why.

    Keyed by action, one intent could be both approved and denied -- each the
    "first" for its own key. The deny below must be told the decision is
    already made and must return the APPROVE result unchanged.
    """
    approved = harness.dispatch(_evidence(action=Action.APPROVE))
    replayed = harness.dispatch(_evidence(action=Action.DENY))

    assert replayed["decision"] == "approve"
    assert replayed == approved
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "approve"


def test_a_decision_already_in_flight_is_refused_rather_than_duplicated(harness):
    """Another worker holds a LIVE claim: refuse, never invent a result."""
    harness.replay.begin_claim(decision_replay_key(INTENT_ID), claimant="other-worker", now=NOW)

    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence())

    assert raised.value.reason == "decision_in_progress"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None


# ---------------------------------------------------------------------------
# 4. Approver identity, verified against PROTECTED policy
# ---------------------------------------------------------------------------


def test_a_non_administrator_cannot_approve(harness):
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(actor_id="U_RANDOM"))

    assert raised.value.reason == "ineligible_approver"
    assert harness.decision_row() is None


def test_the_requester_cannot_approve_their_own_request(harness):
    """Even if they are on the admin list.

    An authority that lets the requester satisfy its own approver check
    verifies nothing, so the self-approval guard is applied BEFORE the list.

    DELIBERATE CONTRACT CHANGE: this used to assert ``ineligible_approver``.
    ``ApproverPolicy.authorize`` now RAISES ``DecisionRefused("self_approval",
    ...)`` on the Slack-id self-match instead of returning ``(False, None)``,
    so the reason is now distinguishable from a genuine non-admin refusal --
    see the module docstring on ``authorize``.
    """
    harness.policy_store.put(ADMIN_USERS_KEY, [APPROVER, REQUESTER], expected_version=1, updated_by="alexm", now=NOW)

    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(actor_id=REQUESTER))

    assert raised.value.reason == "self_approval"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None


def test_tampering_with_the_public_admin_list_cannot_authorize_an_approver(harness, monkeypatch):
    """DIVERGENCE: the public admin list names the attacker; protected does not.

    THE PUBLIC READER IS PATCHED AT ITS SOURCE rather than being simulated by
    writing a moto row, and that detail is the whole test. Seeding
    ``CloudAccess-Config`` under moto does NOT work: ``dynamo._get_dynamodb()``
    caches a module-level resource, so ``get_admin_user_ids`` returns ``[]``
    whatever the row says, and its own ``except`` swallows the failure. A test
    written that way passes just as happily against an implementation that
    reads the public table -- it was written that way first, and mutating
    ``ApproverPolicy`` to call ``get_admin_user_ids()`` did not fail it.

    Patching the reader makes the public source genuinely say "U_ATTACKER is
    an admin", so the only way to refuse is to not consult it.
    """
    monkeypatch.setattr("src.core.config.get_admin_user_ids", lambda: ["U_ATTACKER"])
    monkeypatch.setattr("src.core.config.get_admin_emails", lambda: ["U_ATTACKER"])

    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(actor_id="U_ATTACKER"))

    assert raised.value.reason == "ineligible_approver"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None


def test_an_approver_added_to_protected_storage_may_decide(harness):
    """The other half of the divergence, so "always refuse" cannot pass."""
    harness.policy_store.put(ADMIN_USERS_KEY, [APPROVER, "U_SECOND"], expected_version=1, updated_by="alexm", now=NOW)

    result = harness.dispatch(_evidence(actor_id="U_SECOND"))

    assert result["approver_id"] == "U_SECOND"
    # The version bump is recorded, so Task 9 binds to the right generation.
    assert harness.authority.read_evidence(INTENT_ID, "decision")["policy_version"] == "2"


# ---------------------------------------------------------------------------
# 4a. R2: THE WEB-ORIGIN SELF-APPROVAL GUARD
#
# A web-origin intent's actor_id ("web:<email>") never equals any Slack user
# id, so R1 (the Slack-id compare) is silently vacuous for it -- a requester
# who submitted from the web and is ALSO a Slack admin could approve their
# own click through Slack. R2 resolves the clicker's Slack profile email
# (one bounded users_info lookup, injected as `approver_email_resolver`) and
# compares it, case/whitespace-insensitively, against every email the
# intent's requester is known by.
# ---------------------------------------------------------------------------

WEB_INTENT_ID = "intent-web-1"
WEB_REQUESTER_EMAIL = "Alice@Example.Test "  # deliberately mixed case + trailing whitespace
WEB_CHANNEL = "C_WEB_APPROVALS"
WEB_MESSAGE_TS = "555.666"


def _web_intent(prefix: str = "web:", email: str | None = None) -> GrantIntent:
    email = WEB_REQUESTER_EMAIL if email is None else email
    return GrantIntent(
        intent_id=WEB_INTENT_ID,
        identity=VerifiedGitHubIdentity(
            actor_id=f"{prefix}{email}",
            github_user_id="gh-2",
            github_login="alex",
            evidence_ref=f"saml:{email}",
        ),
        actor_id=f"{prefix}{email}",
        organization_id="org-1",
        repository_id="repo-1",
        role="write",
        requested_duration_hours=4,
        justification="ship the fix",
        requested_at=NOW,
    )


def _web_evidence(
    *,
    action: Action = Action.APPROVE,
    actor_id: str = APPROVER,
    signed_at: datetime = NOW,
    intent: GrantIntent | None = None,
) -> VerifiedSlackAction:
    return VerifiedSlackAction(
        actor_id=actor_id,
        workspace_id=WORKSPACE,
        action=action,
        intent_id=WEB_INTENT_ID,
        claimed_intent_digest=intent_digest(intent or _web_intent()),
        replay_key="replay-web-1",
        signed_at=signed_at,
        expires_at=signed_at + timedelta(minutes=5),
        body_sha256="c" * 64,
        channel_id=WEB_CHANNEL,
        message_ts=WEB_MESSAGE_TS,
    )


class _RecordingResolver:
    """A fake `approver_email_resolver`: records every call and returns a
    fixed answer, or raises a fixed exception -- never both."""

    def __init__(self, *, email: str | None = None, raises: Exception | None = None):
        self._email = email
        self._raises = raises
        self.calls: list[tuple[str, float]] = []

    def __call__(self, slack_user_id: str, timeout: float) -> str | None:
        self.calls.append((slack_user_id, timeout))
        if self._raises is not None:
            raise self._raises
        return self._email


@pytest.fixture
def web_harness(harness):
    """The same real objects as `harness`, plus a second, WEB-ORIGIN intent
    seeded alongside the Slack-origin one -- so a test can prove a web-only
    code path never touches the Slack-origin intent's rows, and vice versa.
    """
    return _seed_email_intent(harness, _web_intent())


@pytest.fixture
def mcp_harness(harness):
    """Like `web_harness`, but the intent is MCP-origin (``mcp:`` actor)."""
    return _seed_email_intent(harness, _web_intent("mcp:", "Alice@Example.Test"))


def _seed_email_intent(harness, intent: GrantIntent):
    harness.authority.save_intent(intent, now=NOW)
    harness.protected.record(WEB_CHANNEL, WEB_MESSAGE_TS, WEB_INTENT_ID, kind="approval")
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.transact_write_items(
        TransactItems=[pending_mod.approval_put(AUTHORITY_TABLE, WEB_INTENT_ID, submitted_at=NOW - timedelta(hours=1))]
    )
    return harness


def _dispatch_web(harness, evidence, *, resolver, **kwargs):
    policy = ApproverPolicy(harness.policy_store, approver_email_resolver=resolver)
    return dispatch_decision(
        evidence,
        authority_store=harness.authority,
        replay_store=harness.replay,
        gateway=harness.gateway,
        policy_authority=policy,
        now=kwargs.pop("now", NOW),
        **kwargs,
    )


def test_an_mcp_requester_cannot_approve_their_own_request_across_email_case(mcp_harness):
    """The approver's Slack profile email differs from the MCP requester's
    OAuth email only in case: the self-approval guard must still refuse."""
    resolver = _RecordingResolver(email="alice@example.test")
    evidence = _web_evidence(intent=_web_intent("mcp:", "Alice@Example.Test"))

    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(mcp_harness, evidence, resolver=resolver)

    assert raised.value.reason == "self_approval"
    assert mcp_harness.authority.read_evidence(WEB_INTENT_ID, "decision") is None
    assert (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": decision_replay_key(WEB_INTENT_ID)}, ConsistentRead=True)
        .get("Item")
        is None
    ), "a refused click must leave no claim behind"
    assert resolver.calls == [(APPROVER, 0.5)]


def test_web_origin_intent_approved_by_the_same_person_via_slack_is_refused(web_harness):
    """THE GAP THIS GUARD CLOSES. APPROVER is a Slack admin whose profile
    email happens to be the web requester's email -- R1 cannot catch this
    (a Slack id never equals "web:<email>"), so only R2 can."""
    resolver = _RecordingResolver(email="alice@example.test")

    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(web_harness, _web_evidence(), resolver=resolver)

    assert raised.value.reason == "self_approval"
    assert web_harness.authority.read_evidence(WEB_INTENT_ID, "decision") is None
    assert (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": decision_replay_key(WEB_INTENT_ID)}, ConsistentRead=True)
        .get("Item")
        is None
    ), "a refused click must leave no claim behind"
    assert resolver.calls == [(APPROVER, 0.5)]


@pytest.mark.parametrize(
    "resolved_email",
    [
        # No stripping needed, only casefold -- proves casefold alone.
        "ALICE@EXAMPLE.TEST",
        # Leading whitespace plus a case difference.
        "  Alice@Example.Test",
        # Trailing whitespace plus a case difference.
        "alice@example.test\t",
    ],
)
def test_self_approval_match_ignores_case_and_whitespace(web_harness, resolved_email):
    resolver = _RecordingResolver(email=resolved_email)

    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(web_harness, _web_evidence(), resolver=resolver)

    assert raised.value.reason == "self_approval"


def test_web_origin_intent_approved_by_a_different_admin_commits(web_harness):
    resolver = _RecordingResolver(email="someone.else@acme.example")

    outcome = _dispatch_web(web_harness, _web_evidence(), resolver=resolver)

    assert outcome.result["decision"] == "approve"
    stored = web_harness.authority.read_evidence(WEB_INTENT_ID, "decision")
    assert stored["approver_email"] == "someone.else@acme.example"


@pytest.mark.parametrize(
    "resolver",
    [
        _RecordingResolver(raises=RuntimeError("simulated SlackApiError")),
        _RecordingResolver(raises=TimeoutError("simulated timeout")),
        _RecordingResolver(email=None),
        _RecordingResolver(email=""),
    ],
    ids=["slack_api_error", "timeout_error", "none_email", "blank_email"],
)
def test_approver_email_lookup_failure_is_refused_not_allowed(web_harness, resolver):
    """Every lookup failure refuses `busy`, NEVER allows. This is the
    single most important property of R2: a Slack outage must never become
    a silent self-approval."""
    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(web_harness, _web_evidence(), resolver=resolver)

    assert raised.value.reason == "busy"
    assert web_harness.authority.read_evidence(WEB_INTENT_ID, "decision") is None
    assert (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": decision_replay_key(WEB_INTENT_ID)}, ConsistentRead=True)
        .get("Item")
        is None
    ), "a busy refusal must leave the replay key free for a retry"


def test_missing_resolver_fails_closed_for_web_origin_intents(web_harness):
    """`ApproverPolicy(store)` with no resolver at all -- the fail-closed
    default. A misconfigured wiring must never silently skip R2."""
    policy = ApproverPolicy(web_harness.policy_store)

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _web_evidence(),
            authority_store=web_harness.authority,
            replay_store=web_harness.replay,
            gateway=web_harness.gateway,
            policy_authority=policy,
            now=NOW,
        )

    assert raised.value.reason == "busy"


def test_missing_verify_not_requester_method_fails_closed_for_web_origin_intents(web_harness):
    """The `getattr(..., "verify_not_requester", None)` fallback in
    `dispatch_decision` (a pre-existing test double that predates this
    guard) must ALSO fail closed for a web-origin intent, not silently
    allow it through."""

    class _BareDouble:
        def __init__(self, store):
            self._store = store

        def authorize(self, *, actor_id, intent):
            from src.security.policy_authority import ADMIN_USERS_KEY

            if actor_id == intent.actor_id:
                raise DecisionRefused("self_approval", "You cannot decide your own request.")
            document = self._store.read(ADMIN_USERS_KEY)
            return actor_id in set(document.value or []), document.version

    bare = _BareDouble(web_harness.policy_store)

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _web_evidence(),
            authority_store=web_harness.authority,
            replay_store=web_harness.replay,
            gateway=web_harness.gateway,
            policy_authority=bare,
            now=NOW,
        )

    assert raised.value.reason == "busy"


def test_approver_lookup_is_skipped_when_budget_cannot_cover_it_and_the_policy_floor(web_harness):
    """A `Deadline` with under ~2.0s remaining (0.5s lookup + 1.5s policy
    floor) must refuse `busy` WITHOUT ever calling the resolver."""
    from src.security.deadline import Deadline

    resolver = _RecordingResolver(email="someone.else@acme.example")
    tight = Deadline.start(100.0, clock=lambda: 100.0 + (2.5 - 1.9))  # ~1.9s remaining

    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(web_harness, _web_evidence(), resolver=resolver, deadline=tight)

    assert raised.value.reason == "busy"
    assert resolver.calls == [], "the resolver must never be called when the budget cannot cover it"


def test_web_origin_approval_with_ample_budget_commits(web_harness):
    """The mirror of the previous test: ample budget lets the lookup (and
    therefore the whole approval) proceed."""
    from src.security.deadline import Deadline

    resolver = _RecordingResolver(email="someone.else@acme.example")
    ample = Deadline.start(100.0, clock=lambda: 100.1)  # ~2.4s remaining

    outcome = _dispatch_web(web_harness, _web_evidence(), resolver=resolver, deadline=ample)

    assert outcome.result["decision"] == "approve"
    assert resolver.calls == [(APPROVER, 0.5)]


def test_slack_origin_self_approval_is_still_refused_without_any_lookup(harness):
    """THE EXISTING REQUESTER CASE, re-pinned here with an explicit resolver
    installed -- proving R1 alone refuses a Slack-origin self-approval
    without ever calling R2's resolver."""
    harness.policy_store.put(ADMIN_USERS_KEY, [APPROVER, REQUESTER], expected_version=1, updated_by="alexm", now=NOW)
    resolver = _RecordingResolver(email="should-never-be-used@acme.example")
    policy = ApproverPolicy(harness.policy_store, approver_email_resolver=resolver)

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _evidence(actor_id=REQUESTER),
            authority_store=harness.authority,
            replay_store=harness.replay,
            gateway=harness.gateway,
            policy_authority=policy,
            now=NOW,
        )

    assert raised.value.reason == "self_approval"
    assert resolver.calls == []


def test_slack_origin_approval_by_another_admin_makes_no_lookup(harness):
    """A Slack-origin intent never pays a Slack call, and its evidence never
    carries an `approver_email` -- R2 is a complete no-op for this shape."""
    resolver = _RecordingResolver(email="should-never-be-used@acme.example")
    policy = ApproverPolicy(harness.policy_store, approver_email_resolver=resolver)

    result = dispatch_decision(
        _evidence(),
        authority_store=harness.authority,
        replay_store=harness.replay,
        gateway=harness.gateway,
        policy_authority=policy,
        now=NOW,
    ).result

    assert result["decision"] == "approve"
    assert resolver.calls == []
    stored = harness.authority.read_evidence(INTENT_ID, "decision")
    assert "approver_email" not in stored


def test_non_admin_on_web_origin_intent_is_refused_before_any_lookup(web_harness):
    resolver = _RecordingResolver(email="someone.else@acme.example")

    with pytest.raises(DecisionRefused) as raised:
        _dispatch_web(web_harness, _web_evidence(actor_id="U_RANDOM"), resolver=resolver)

    assert raised.value.reason == "ineligible_approver"
    assert resolver.calls == []


def test_deny_on_web_origin_intent_makes_no_lookup(web_harness):
    """DENY is a withdrawal and grants nothing -- R2 does not apply to it,
    even when the clicker's Slack profile email WOULD match the requester's
    (a false alias, or the same human clicking from their own Slack account).
    A regression that ran R2 on DENY would fail this: the resolver is set up
    to return the requester's own email, so if it were ever called AND its
    result were checked, this would refuse `self_approval` instead of
    recording an ordinary deny."""
    web_harness.policy_store.put(
        ADMIN_USERS_KEY, [APPROVER, "U_WEB_REQUESTER_SLACK"], expected_version=1, updated_by="alexm", now=NOW
    )
    resolver = _RecordingResolver(email="alice@example.test")

    result = _dispatch_web(
        web_harness, _web_evidence(action=Action.DENY, actor_id="U_WEB_REQUESTER_SLACK"), resolver=resolver
    )

    assert result.result["decision"] == "deny"
    assert resolver.calls == []


# ---------------------------------------------------------------------------
# 4b. I2 (Opus review): an UNVERIFIABLE requester-email set must fail closed.
#
# `requester_emails(intent)` can legitimately return an EMPTY frozenset: a
# `GrantIntent` with `actor_id="web: "` (blank after stripping) and a
# non-`saml:` `evidence_ref` (e.g. a `jumpcloud:` scheme) has no candidate
# email at all. `x in frozenset()` is `False`, so a check that only
# membership-tests against this result would silently ALLOW such an intent
# -- exactly the silent-commit hole this section closes. This is reachable
# at the boundary: `requester_emails` there is called with NO evaluation
# row (only the intent), so the `evaluation["requester_email"]` fallback a
# reader might expect is never available to save it.
# ---------------------------------------------------------------------------

UNVERIFIABLE_INTENT_ID = "intent-web-unverifiable"
UNVERIFIABLE_CHANNEL = "C_WEB_UNVERIFIABLE"
UNVERIFIABLE_MESSAGE_TS = "777.888"


def _unverifiable_intent() -> GrantIntent:
    """A web-origin intent whose `requester_emails(intent)` is EMPTY: the
    actor_id is blank after `norm_email` strips it, and the evidence_ref
    uses a non-`saml:` scheme (`jumpcloud:`), which `requester_emails`
    deliberately ignores (its format is not guaranteed outside `saml:`, per
    `authority.py`'s own docstring)."""
    return GrantIntent(
        intent_id=UNVERIFIABLE_INTENT_ID,
        identity=VerifiedGitHubIdentity(
            actor_id="web: ",
            github_user_id="gh-3",
            github_login="ghost",
            evidence_ref="jumpcloud:x",
        ),
        actor_id="web: ",
        organization_id="org-1",
        repository_id="repo-1",
        role="write",
        requested_duration_hours=4,
        justification="ship the fix",
        requested_at=NOW,
    )


def _unverifiable_evidence(*, action: Action = Action.APPROVE, actor_id: str = APPROVER) -> VerifiedSlackAction:
    return VerifiedSlackAction(
        actor_id=actor_id,
        workspace_id=WORKSPACE,
        action=action,
        intent_id=UNVERIFIABLE_INTENT_ID,
        claimed_intent_digest=intent_digest(_unverifiable_intent()),
        replay_key="replay-unverifiable-1",
        signed_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        body_sha256="f" * 64,
        channel_id=UNVERIFIABLE_CHANNEL,
        message_ts=UNVERIFIABLE_MESSAGE_TS,
    )


@pytest.fixture
def unverifiable_harness(harness):
    harness.authority.save_intent(_unverifiable_intent(), now=NOW)
    harness.protected.record(UNVERIFIABLE_CHANNEL, UNVERIFIABLE_MESSAGE_TS, UNVERIFIABLE_INTENT_ID, kind="approval")
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.transact_write_items(
        TransactItems=[
            pending_mod.approval_put(AUTHORITY_TABLE, UNVERIFIABLE_INTENT_ID, submitted_at=NOW - timedelta(hours=1))
        ]
    )
    return harness


def test_an_intent_with_no_verifiable_requester_email_is_refused_not_allowed(unverifiable_harness):
    """THE HOLE I2 CLOSES. The resolver returns a genuinely different,
    valid email (never the requester's, since there IS no requester email
    to match) -- proving the refusal comes from the EMPTY set, not from a
    self-approval match. Without the fix this would silently COMMIT."""
    policy = ApproverPolicy(
        unverifiable_harness.policy_store,
        approver_email_resolver=_RecordingResolver(email="someone.else@acme.example"),
    )

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _unverifiable_evidence(),
            authority_store=unverifiable_harness.authority,
            replay_store=unverifiable_harness.replay,
            gateway=unverifiable_harness.gateway,
            policy_authority=policy,
            now=NOW,
        )

    assert raised.value.reason == "requester_unverified"
    assert unverifiable_harness.authority.read_evidence(UNVERIFIABLE_INTENT_ID, "decision") is None
    assert (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": decision_replay_key(UNVERIFIABLE_INTENT_ID)}, ConsistentRead=True)
        .get("Item")
        is None
    ), "a refused click must leave no claim behind"


def test_an_unverifiable_requester_never_reaches_the_resolver(unverifiable_harness):
    """The empty-set refusal must run BEFORE the budget check and the
    network call -- it is a property of the STORED INTENT, not of the
    clicker's remaining budget, so there is nothing a retry could fix and
    no reason to pay a Slack call first."""
    resolver = _RecordingResolver(email="someone.else@acme.example")
    policy = ApproverPolicy(unverifiable_harness.policy_store, approver_email_resolver=resolver)

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _unverifiable_evidence(),
            authority_store=unverifiable_harness.authority,
            replay_store=unverifiable_harness.replay,
            gateway=unverifiable_harness.gateway,
            policy_authority=policy,
            now=NOW,
        )

    assert raised.value.reason == "requester_unverified"
    assert resolver.calls == []


def test_an_unverifiable_requester_is_refused_even_with_an_exhausted_deadline(unverifiable_harness):
    """ORDERING WITNESS: an exhausted `Deadline` must still surface
    `requester_unverified`, never `busy` -- proving the empty-set check
    runs BEFORE the budget-floor check, not after it. If the two were
    swapped, this same call would incorrectly report `busy` (implying a
    retry could help) instead of the true, unfixable reason."""
    from src.security.deadline import Deadline

    resolver = _RecordingResolver(email="someone.else@acme.example")
    policy = ApproverPolicy(unverifiable_harness.policy_store, approver_email_resolver=resolver)
    exhausted = Deadline.start(100.0, clock=lambda: 102.5)  # 0.0s remaining

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _unverifiable_evidence(),
            authority_store=unverifiable_harness.authority,
            replay_store=unverifiable_harness.replay,
            gateway=unverifiable_harness.gateway,
            policy_authority=policy,
            now=NOW,
            deadline=exhausted,
        )

    assert raised.value.reason == "requester_unverified"
    assert resolver.calls == []


# ---------------------------------------------------------------------------
# 5. Binding: an approval cannot be reused for a modified request
# ---------------------------------------------------------------------------


def test_an_approval_bound_to_a_different_snapshot_is_refused(harness):
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(digest="f" * 64))

    assert raised.value.reason == "intent_digest_mismatch"
    assert harness.decision_row() is None, "a refused binding must leave no claim behind"


def test_an_unknown_intent_is_refused_without_touching_storage(harness):
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(intent_id="intent-nonexistent"))

    assert raised.value.reason == "unknown_intent"


def test_expired_evidence_is_refused(harness):
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(), now=NOW + timedelta(hours=2))

    assert raised.value.reason == "evidence_expired"
    assert harness.decision_row() is None


# ---------------------------------------------------------------------------
# 6. Every rejection leaves the intent decidable by a genuine click
# ---------------------------------------------------------------------------


def test_a_rejected_click_does_not_lock_out_the_genuine_one(harness):
    """The reason verification precedes the claim.

    If the claim came first, any attacker able to produce one bad click would
    occupy the replay key for a lease period and the real approver would be
    told "already being decided" -- a denial-of-approval bug handed out for
    free.
    """
    for bad in (
        _evidence(channel_id="C_ATTACKER", message_ts="9.9"),
        _evidence(digest="f" * 64),
        _evidence(actor_id="U_RANDOM"),
    ):
        with pytest.raises(DecisionRefused):
            harness.dispatch(bad)

    assert harness.decision_row() is None

    result = harness.dispatch(_evidence())
    assert result["decision"] == "approve"


# ---------------------------------------------------------------------------
# 7. Only a DECISION may take the decision key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", [Action.SUBMIT, Action.REVOKE])
def test_a_non_decision_action_never_takes_the_decision_key(harness, action):
    """A SUBMIT or REVOKE must not be recorded as the intent's decision.

    ``_ACTION_IDS`` maps four actions and the boundary routes every
    ``github_jit_*`` interaction here, so without an explicit gate a SUBMIT
    would claim ``DECISION#<intent_id>`` and record ``"submit"`` as the
    decision. The genuine approve that follows would then be told the work is
    already done and would REPLAY the submit -- the request could never be
    approved, and its stored decision would name an action nobody approved.
    """
    with pytest.raises(DecisionRefused) as raised:
        harness.dispatch(_evidence(action=action))

    assert raised.value.reason == "not_a_decision"
    assert harness.decision_row() is None
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None


def test_a_submit_does_not_block_the_real_approval(harness):
    """The consequence stated end to end, which is what actually matters."""
    with pytest.raises(DecisionRefused):
        harness.dispatch(_evidence(action=Action.SUBMIT))

    result = harness.dispatch(_evidence(action=Action.APPROVE))
    assert result["decision"] == "approve"
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "approve"


# ---------------------------------------------------------------------------
# 8. THE WIRING (Task 7's deferred obligation 3): ingress dispatches DIRECTLY
#    to the authority. Driven through lambda_handler with a REAL HMAC.
# ---------------------------------------------------------------------------


SIGNING_SECRET = "boundary-only-signing-secret"


def _signed_interaction_event(
    *,
    action_id: str = "github_jit_approve",
    intent_id: str = INTENT_ID,
    digest: str,
    user_id: str = APPROVER,
) -> dict:
    """A genuinely signed block_actions event, as API Gateway delivers it."""
    import hashlib
    import hmac as hmac_mod
    import json as json_mod
    import time
    import urllib.parse

    payload = {
        "type": "block_actions",
        "team": {"id": WORKSPACE},
        "user": {"id": user_id, "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-1",
        "channel": {"id": CHANNEL},
        "container": {"type": "message", "message_ts": MESSAGE_TS, "channel_id": CHANNEL},
        "actions": [
            {
                "action_id": action_id,
                "value": json_mod.dumps(
                    {
                        "action": action_id.removeprefix("github_jit_"),
                        "intent_id": intent_id,
                        "intent_digest": digest,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            }
        ],
    }
    body = urllib.parse.urlencode({"payload": json_mod.dumps(payload)}).encode()
    timestamp = str(int(time.time()))
    base = b"v0:" + timestamp.encode() + b":" + body
    signature = "v0=" + hmac_mod.new(SIGNING_SECRET.encode(), base, hashlib.sha256).hexdigest()
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": signature,
            "x-slack-request-timestamp": timestamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": body.decode(),
        "isBase64Encoded": False,
    }


class FakeLambda:
    """Records every ``invoke(**kwargs)`` -- stands in for
    ``boundary._get_ack_lambda_client()`` (Task 18a)."""

    def __init__(self):
        self.calls: list[dict] = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        return {"StatusCode": 202}


class _RecordingSlackWithFailures(_RecordingSlack):
    """As ``test_slack_gateway.py``'s ``_RecordingSlack``, plus the ability
    to make one named method raise on its NEXT call -- Task 18a's
    "a failing re-render must never unwind the commit" test needs a real
    Slack-shaped failure, not a patched production function."""

    def __init__(self, response=None):
        super().__init__(response=response)
        self._raise_on: set[str] = set()

    def raise_on(self, method: str) -> None:
        self._raise_on.add(method)

    def api_call(self, api_method, **kwargs):
        if api_method in self._raise_on:
            from slack_sdk.errors import SlackApiError

            raise SlackApiError("boom", {"ok": False, "error": "boom"})
        return super().api_call(api_method, **kwargs)


def _wire_boundary(harness, monkeypatch):
    """Point the boundary's lazy factories at the harness's REAL stores.

    Returns ``(boundary, fake_lambda, slack)`` (Task 18a): every caller now
    destructures the tuple, since the ack path's F/A invokes and its own
    re-render/ephemeral gateway are exercised for the first time here.
    """
    import src.app_identity_boundary as boundary
    from src.security.deadline import HANDLER_BUDGET_SECONDS, Deadline

    # Every handler deadline runs on a FROZEN clock. `lambda_handler` anchors its deadline to the real
    # `time.monotonic()`, so on a stalled runner the 2.5 s budget went on moto and the 1.5 s authority-invoke floor
    # skipped A (by design), making the recorded invokes come up one short. `_exhaust()` still works: it replaces
    # the instance's `_clock`. A caller that passes its OWN clock (the importers of this helper build deadlines on
    # a controllable `_Clock`) keeps it: only the real-clock default is frozen.
    real_start = Deadline.start.__func__

    def _frozen_start(cls, received_at=None, *, clock=None, budget_seconds=HANDLER_BUDGET_SECONDS):
        if clock is not None:
            return real_start(cls, received_at, clock=clock, budget_seconds=budget_seconds)
        return real_start(cls, 0.0, clock=lambda: 0.0, budget_seconds=budget_seconds)

    monkeypatch.setattr(Deadline, "start", classmethod(_frozen_start))
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
    monkeypatch.setenv("SLACK_WORKSPACE_ID", WORKSPACE)
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")
    monkeypatch.setattr(boundary, "_get_gateway", lambda: harness.gateway)
    # Task 18b: the real _get_decision_stores gained a `bounded` kwarg (the
    # interaction path now asks for the bounded variant). This fixture stands
    # in for BOTH -- one harness's worth of real stores is what every existing
    # test here already exercises against, bounded or not.
    #
    # Fix round 1 (Opus review, finding 2): RECORD the `bounded` value each
    # call site passed -- `harness.bounded_calls` -- rather than silently
    # accepting either. A reviewer reverted every ack call site back to
    # `bounded=False` (the unbounded stores) and every existing behavioural
    # test still passed 797/797, because this fixture served the identical
    # harness objects either way. Recording the calls, and a dedicated test
    # asserting `True` was passed at every ack call site, is what actually
    # kills that mutant.
    harness.bounded_calls = []

    def _fake_get_decision_stores(*, bounded=False):
        harness.bounded_calls.append(bounded)
        return {
            "authority_store": harness.authority,
            "replay_store": harness.replay,
            "policy_authority": harness.policy,
            "protected_store": harness.protected,
            "view_claim_store": EvidenceReplayStore(
                table_name=REPLAY_TABLE, region_name="us-east-1", lease_seconds=VIEW_CLAIM_LEASE_SECONDS
            ),
        }

    monkeypatch.setattr(boundary, "_get_decision_stores", _fake_get_decision_stores)

    fake_lambda = FakeLambda()
    monkeypatch.setattr(boundary, "_get_ack_lambda_client", lambda: fake_lambda)

    slack = _RecordingSlackWithFailures()
    monkeypatch.setattr(
        boundary, "_ack_gateway", lambda deadline: SlackGateway(slack_client=slack, protected_store=harness.protected)
    )
    # Fix round 1 (finding 1): the SEPARATE gateway the clicked coordinate is
    # verified through (dispatch_decision/dispatch_submission's own
    # `verify_click_coordinate` call) -- distinct from `_ack_gateway` (that
    # one is deadline-scoped and rebuilt fresh per call). Same recording
    # slack/protected store, since this test suite's own assertions read
    # through `harness.protected`/`slack.calls` either way.
    monkeypatch.setattr(
        boundary,
        "_get_ack_verify_gateway",
        lambda: SlackGateway(slack_client=slack, protected_store=harness.protected),
    )

    # boundary.lambda_handler stamps dispatch_decision's `now` from the REAL
    # wall clock (datetime.now(UTC)), not the harness's fixed NOW -- so the
    # harness's PENDING row (anchored to the fixed NOW) would already be past
    # its 48h approval_deadline by the time this runs. Overwrite it, anchored
    # to the real clock instead, same as production's SUBMIT would write.
    # A plain put_item, not approval_put's TransactItem: that helper's
    # condition (attribute_not_exists(pk)) refuses to overwrite the row the
    # harness already seeded.
    real_now = datetime.now(UTC)
    fresh_item = pending_mod.approval_put(AUTHORITY_TABLE, INTENT_ID, submitted_at=real_now - timedelta(hours=1))[
        "Put"
    ]["Item"]
    boto3.client("dynamodb", region_name="us-east-1").put_item(TableName=AUTHORITY_TABLE, Item=fresh_item)
    return boundary, fake_lambda, slack


def _exhaust(deadline, *, leave: float) -> None:
    """Move ``deadline``'s clock so ``remaining() == leave`` (Task 18a).

    ``Deadline`` is a frozen dataclass, so its private ``_clock`` is replaced
    via ``object.__setattr__`` rather than ordinary attribute assignment.
    """
    object.__setattr__(deadline, "_clock", lambda: deadline._deadline_at - leave)


def test_a_signed_approval_click_is_decided_by_the_authority_end_to_end(harness, monkeypatch):
    """Obligation 3: ingress dispatches DIRECTLY to the authority.

    Before this, ``handle_github_jit_interaction`` returned "not enabled yet".
    The whole path runs here -- real HMAC, real evidence verification, real
    gateway coordinate check, real claim and real co-committed evidence -- so
    the dispatch has a production caller rather than only a unit test.

    Task 18a: the response is a BARE 200 (block_actions bodies render
    nothing); the outcome is proven through the F/A invokes and the
    ``chat.update`` re-render instead.
    """
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)

    response = boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)

    assert response == {"statusCode": 200, "body": "", "headers": {}}
    invokes = [(c["FunctionName"], c.get("Qualifier"), c["InvocationType"]) for c in fake_lambda.calls]
    assert invokes == [
        ("cloud-access-bot-slack-boundary", "live", "Event"),
        ("cloud-access-bot-github-authority", None, "Event"),
    ], "F first (mandatory), then A"
    updates = [c for c in slack.calls if c[0] == "chat.update"]
    assert updates and updates[0][1]["json"]["ts"] == MESSAGE_TS
    assert "actions" not in str(updates[0][1]["json"]["blocks"])

    # The decision really was committed, not merely acknowledged.
    stored = harness.authority.read_evidence(INTENT_ID, "decision")
    assert stored["decision"] == "approve"
    assert stored["approver_id"] == APPROVER
    assert harness.decision_row()["state"] == "complete"


def test_the_ack_path_asks_for_the_bounded_decision_stores_everywhere(harness, monkeypatch):
    """Task 18b fix round 1 (Opus review, finding 2): every DynamoDB read the
    ack path makes -- ``_handle_decision``'s own stores AND
    ``_already_decided_text``'s extra read -- must ask for the BOUNDED
    (``ack_client_config()``) variant, never the unbounded one F/anything
    else reads.

    ``_wire_boundary``'s fixture serves the identical harness objects
    regardless of ``bounded``, so a call-site regression (a reviewer once
    reverted every ack call site back to ``bounded=False`` here) would leave
    every OTHER test in this suite green -- 797/797 passed against that
    mutant. This test's whole job is to make that mutant red, by asserting
    on ``harness.bounded_calls`` -- the actual keyword each call site passed
    -- rather than on any behaviour the fixture cannot distinguish.

    FIX ROUND 2 (Opus review, finding 3): step 2 below used to be
    ALICE-APPROVES-THEN-BOB-DENIES -- which is NOT an ``already_decided``/
    ``intent_cancelled`` refusal at all. ``decision_replay_key`` is keyed
    ONLY by ``intent_id`` (``decision_dispatch.py``), so a second decision
    click against an intent whose FIRST decision already COMPLETED (not a
    genuine concurrent race) is a REPLAY of that first decision -- it
    returns the original ``DecisionOutcome`` with ``replayed=True`` and
    falls straight through ``_handle_decision``'s SUCCESS path, never
    raising ``DecisionRefused`` at all. ``_already_decided_text`` therefore
    never ran here, and this test's step 2 was, in fact, re-proving step 1's
    own property a second time -- it never covered the code path its
    docstring claimed to, and reverting ``_already_decided_text``'s own
    bounded call site left this test green.

    The genuine ``intent_cancelled`` shape (proven correct already by
    ``test_alice_denies_then_bob_approves_the_re_render_shows_the_deny_
    never_the_approve``, above) is ALICE DENIES FIRST -- her deny co-commits
    a cancellation row -- THEN BOB'S APPROVE is refused at ``bind_action``'s
    cancellation check, before any claim is even attempted. Reordered to
    that shape below (deny then approve, not approve then deny), with an
    added instrumentation spy proving ``_already_decided_text`` itself was
    actually called -- not merely that SOME bounded call happened somewhere
    on the refusal path.
    """
    import src.app_identity_boundary as boundary_module

    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    ALICE = "U_ALICE"
    BOB = "U_BOB"
    harness.policy_store.put(ADMIN_USERS_KEY, [ALICE, BOB], expected_version=1, updated_by="x", now=NOW)

    # 1. _handle_decision's own stores() call, on Alice's deny -- the
    # WINNING decision this test's step 2 relies on already being recorded.
    boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_deny", digest=intent_digest(_intent()), user_id=ALICE),
        None,
    )
    assert harness.bounded_calls, "no _get_decision_stores call was recorded at all"
    assert all(harness.bounded_calls), (
        f"the ack path asked for the UNBOUNDED decision stores: {harness.bounded_calls} -- every DynamoDB "
        "client on this path must be the bounded (ack_client_config()) one"
    )

    # 2. A GENUINE already_decided/intent_cancelled refusal: Bob's approve
    # click, AFTER Alice's deny already co-committed a cancellation row, is
    # refused at bind_action's cancellation check -- a real
    # DecisionRefused("intent_cancelled", ...), which is what actually
    # reaches _already_decided_text (see _handle_decision's own
    # `if refused.reason in ("already_decided", "intent_cancelled")` branch).
    # A spy on _already_decided_text proves this test's own claim: that
    # function must genuinely run, not merely "some bounded call" happening
    # somewhere on the refusal path.
    already_decided_calls: list = []
    real_already_decided_text = boundary_module._already_decided_text

    def _spy_already_decided_text(intent_id, *, fallback):
        already_decided_calls.append(intent_id)
        return real_already_decided_text(intent_id, fallback=fallback)

    monkeypatch.setattr(boundary_module, "_already_decided_text", _spy_already_decided_text)

    harness.bounded_calls.clear()
    boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_approve", digest=intent_digest(_intent()), user_id=BOB),
        None,
    )

    assert already_decided_calls == [INTENT_ID], (
        "_already_decided_text was never called -- this test's own claim (that the second click reaches it) "
        "was not proven"
    )
    assert harness.bounded_calls, "Bob's refused click recorded no _get_decision_stores call"
    assert all(harness.bounded_calls), (
        f"_already_decided_text (or the refused decision path) asked for the UNBOUNDED stores: {harness.bounded_calls}"
    )


def test_the_wired_path_still_refuses_a_click_from_an_unrecognised_message(harness, monkeypatch):
    """The coordinate obligation survives the wiring, not just the unit test."""
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    harness.protected._table.delete_item(Key={"message_key": f"{CHANNEL}#{MESSAGE_TS}"})

    response = boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)

    assert response == {"statusCode": 200, "body": "", "headers": {}}
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    assert harness.decision_row() is None


def test_the_wired_path_never_reaches_the_authority_without_a_valid_signature(harness, monkeypatch):
    """An unsigned click must be refused by the INGRESS, before any store."""
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    event = _signed_interaction_event(digest=intent_digest(_intent()))
    event["headers"]["x-slack-signature"] = "v0=" + "0" * 64

    response = boundary.lambda_handler(event, None)

    assert response["statusCode"] == 401
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    assert harness.decision_row() is None


def test_a_deny_fires_the_followup_only(harness, monkeypatch):
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_deny", digest=intent_digest(_intent())), None
    )
    assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-slack-boundary"]


def test_every_refusal_is_a_bare_200_and_an_ephemeral_to_the_clicker(harness, monkeypatch):
    boundary, _, slack = _wire_boundary(harness, monkeypatch)
    harness.policy_store.put(ADMIN_USERS_KEY, ["U_SOMEONE"], expected_version=1, updated_by="x", now=NOW)
    response = boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)
    assert response == {"statusCode": 200, "body": "", "headers": {}}
    ((method, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
    assert (kwargs["json"]["channel"], kwargs["json"]["user"]) == (CHANNEL, APPROVER)


def test_self_approval_refusal_copy_is_distinct_from_ineligible_approver(harness, monkeypatch):
    """A requester's own click reaches the clicker as an ephemeral whose text
    is clearly a SELF-approval refusal, never the generic "you are not an
    eligible approver" text (which would read as a false accusation of not
    being an admin, when the real problem is deciding their own request)."""
    boundary, _, slack = _wire_boundary(harness, monkeypatch)
    harness.policy_store.put(ADMIN_USERS_KEY, [APPROVER, REQUESTER], expected_version=1, updated_by="x", now=NOW)

    response = boundary.lambda_handler(
        _signed_interaction_event(digest=intent_digest(_intent()), user_id=REQUESTER), None
    )

    assert response == {"statusCode": 200, "body": "", "headers": {}}
    ((_, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
    assert kwargs["json"]["text"] == "You cannot decide your own request."
    assert "eligible approver" not in kwargs["json"]["text"]


def test_a_short_budget_skips_the_authority_and_the_re_render_but_never_the_followup(harness, monkeypatch):
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", lambda d: _exhaust(d, leave=0.4))
    boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)
    assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-slack-boundary"]
    assert not [c for c in slack.calls if c[0] == "chat.update"]
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "approve"


def test_a_slow_runner_does_not_change_the_approve_click_invokes(harness, monkeypatch):
    """Regression for the CI flake: ``lambda_handler`` anchors its 2.5 s deadline to
    ``time.monotonic()``, so a runner that stalled ~1.2 s before the post-commit check
    left < 1.5 s (INVOKE_WORST_CASE_SECONDS) and production skipped A on purpose. The
    boundary clock is shifted here to simulate that stall deterministically; the helper
    must make the handler's deadline independent of it."""
    import time

    boundary, fake_lambda, _ = _wire_boundary(harness, monkeypatch)
    real_monotonic = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real_monotonic() - 1.2)

    boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)

    assert [c["FunctionName"] for c in fake_lambda.calls] == [
        "cloud-access-bot-slack-boundary",
        "cloud-access-bot-github-authority",
    ]


def test_a_failing_re_render_never_unwinds_the_commit(harness, monkeypatch):
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    slack.raise_on("chat.update")
    response = boundary.lambda_handler(_signed_interaction_event(digest=intent_digest(_intent())), None)
    assert response["statusCode"] == 200
    assert harness.decision_row()["state"] == "complete"


# ---------------------------------------------------------------------------
# Fix round 1 (Opus review): carried behaviours the first pass left untested.
# ---------------------------------------------------------------------------


def test_an_approved_click_replayed_still_fires_F_and_A_and_rerenders_the_approval(harness, monkeypatch):
    """M1: a replayed APPROVE must not silently stop the pipeline.

    Task 14 CARRY: a dropped first response (Slack retries) must not mean the
    second delivery does nothing -- it still fires F, still invokes A, and
    still re-renders the clicked message to the SAME approve text, from the
    ORIGINAL stored result rather than a freshly recomputed one.
    """
    from src.security.slack_rendering import ACK_TEXT

    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    event = _signed_interaction_event(digest=intent_digest(_intent()))

    first = boundary.lambda_handler(event, None)
    second = boundary.lambda_handler(event, None)

    assert first == {"statusCode": 200, "body": "", "headers": {}}
    assert second == {"statusCode": 200, "body": "", "headers": {}}
    # F THEN A, TWICE -- once per delivery, not once total.
    invokes = [(c["FunctionName"], c.get("Qualifier")) for c in fake_lambda.calls]
    assert invokes == [
        ("cloud-access-bot-slack-boundary", "live"),
        ("cloud-access-bot-github-authority", None),
        ("cloud-access-bot-slack-boundary", "live"),
        ("cloud-access-bot-github-authority", None),
    ]
    updates = [c for c in slack.calls if c[0] == "chat.update"]
    assert len(updates) == 2
    expected_text = ACK_TEXT["approved_by"].format(actor=APPROVER)
    assert updates[0][1]["json"]["text"] == expected_text
    assert updates[1][1]["json"]["text"] == expected_text


def test_alice_denies_then_bob_approves_the_re_render_shows_the_deny_never_the_approve(harness, monkeypatch):
    """M4 + M5: the lost-race loser must fire F and show the WINNER's state.

    Alice denies first (the winner); Bob's later approve click is refused
    ``already_decided`` -- but F must still fire (so every coordinate is
    re-rendered to Alice's deny), and the ephemeral Bob sees must name
    Alice's decision, freshly read from storage, never Bob's own attempted
    action.
    """
    ALICE = "U_ALICE"
    BOB = "U_BOB"
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    harness.policy_store.put(ADMIN_USERS_KEY, [ALICE, BOB], expected_version=1, updated_by="x", now=NOW)

    denied = boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_deny", digest=intent_digest(_intent()), user_id=ALICE),
        None,
    )
    fake_lambda.calls.clear()
    slack.calls.clear()

    approved = boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_approve", digest=intent_digest(_intent()), user_id=BOB),
        None,
    )

    assert denied == {"statusCode": 200, "body": "", "headers": {}}
    assert approved == {"statusCode": 200, "body": "", "headers": {}}
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "deny"

    # M4: F still fires on the loser's refusal.
    assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-slack-boundary"]
    # NEVER an authority invoke for a losing approve -- nothing to execute.
    assert "cloud-access-bot-github-authority" not in [c["FunctionName"] for c in fake_lambda.calls]

    # M5: the ephemeral names ALICE's deny, not Bob's attempted approve.
    ((_, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
    assert kwargs["json"]["user"] == BOB
    assert f"Already decided: deny by <@{ALICE}>" == kwargs["json"]["text"]
    assert "approve" not in kwargs["json"]["text"]


def test_already_decided_text_never_raises_and_falls_back_to_the_generic_message(harness, monkeypatch):
    """Item 2: ``_already_decided_text`` is a BEST-EFFORT extra read on an
    already-refused click -- every caller already has a perfectly good
    ``fallback`` message. A transport failure on that read must fall back to
    it, never turn the refusal's bare 200 into an unhandled 500."""
    ALICE = "U_ALICE"
    BOB = "U_BOB"
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    harness.policy_store.put(ADMIN_USERS_KEY, [ALICE, BOB], expected_version=1, updated_by="x", now=NOW)

    boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_deny", digest=intent_digest(_intent()), user_id=ALICE),
        None,
    )
    slack.calls.clear()

    real_read_evidence = harness.authority.read_evidence

    def _selective_raise(intent_id, evidence_id, *args, **kwargs):
        # ONLY the "decision" read this test targets raises.
        # dispatch_decision's OWN cancellation-channel read (bind_action's
        # caller, step 3) must keep working, or the RuntimeError propagates
        # from inside dispatch_decision itself -- an unrelated failure this
        # test does not intend to exercise.
        if evidence_id == "decision":
            raise RuntimeError("dynamodb read failed")
        return real_read_evidence(intent_id, evidence_id, *args, **kwargs)

    monkeypatch.setattr(harness.authority, "read_evidence", _selective_raise)

    response = boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_approve", digest=intent_digest(_intent()), user_id=BOB),
        None,
    )

    assert response == {"statusCode": 200, "body": "", "headers": {}}
    ((_, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
    # THE GENERIC FALLBACK -- decision_dispatch's own DecisionRefused message
    # for this refusal (Bob's approve lands on an intent_cancelled snapshot,
    # since Alice's deny co-commits a cancellation) -- never a raised
    # exception, and never the successful-read "Already decided: ..." text.
    assert kwargs["json"]["text"] == "this decision could not be bound to the request"


def test_already_decided_text_is_never_read_when_the_budget_is_gone(harness, monkeypatch):
    """Item 2: no budget left -- _ack_ephemeral will not send anyway, so the
    extra read must not happen either (it would be pure waste on the way to
    a call that is skipped regardless).

    Drives ``handle_github_jit_interaction`` DIRECTLY with a manually
    exhausted ``Deadline``, rather than through ``lambda_handler``: the
    refusal path never calls ``_post_commit_deadline_hook`` (that hook only
    runs after a COMMIT), so there is no seam on the success path to reuse
    for exhausting the budget ahead of a refusal.
    """
    from src.security.deadline import Deadline

    ALICE = "U_ALICE"
    BOB = "U_BOB"
    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)
    harness.policy_store.put(ADMIN_USERS_KEY, [ALICE, BOB], expected_version=1, updated_by="x", now=NOW)

    boundary.lambda_handler(
        _signed_interaction_event(action_id="github_jit_deny", digest=intent_digest(_intent()), user_id=ALICE),
        None,
    )
    slack.calls.clear()

    # Only the "decision" reads -- dispatch_decision's OWN cancellation-
    # channel read (bind_action's caller, step 3) is unrelated to
    # _already_decided_text and must not be mistaken for it.
    decision_read_calls = []
    real_read_evidence = harness.authority.read_evidence

    def _recording_read(intent_id, evidence_id, *args, **kwargs):
        if evidence_id == "decision":
            decision_read_calls.append((intent_id, evidence_id))
        return real_read_evidence(intent_id, evidence_id, *args, **kwargs)

    monkeypatch.setattr(harness.authority, "read_evidence", _recording_read)

    exhausted = Deadline.start()
    _exhaust(exhausted, leave=0.0)

    from src.security.evidence import verify_slack_request

    assertion_event = _signed_interaction_event(
        action_id="github_jit_approve", digest=intent_digest(_intent()), user_id=BOB
    )
    evidence = verify_slack_request(
        assertion_event["body"].encode(),
        assertion_event["headers"],
        signing_secret=SIGNING_SECRET,
        expected_workspace_id=WORKSPACE,
        now=datetime.now(UTC),
    )
    response = boundary._handle_decision(evidence, exhausted)

    assert response == {"statusCode": 200, "body": "", "headers": {}}
    assert not [c for c in slack.calls if c[0] == "chat.postEphemeral"], "no budget left to send one"
    assert decision_read_calls == [], (
        "the extra 'decision' read must not happen when there is no budget left to use its result"
    )


# ---------------------------------------------------------------------------
# 9. The recorded policy_version is the one the decision was MADE under
# ---------------------------------------------------------------------------


def test_the_recorded_policy_version_is_the_one_the_approver_was_checked_against(harness, monkeypatch):
    """No TOCTOU between the approver check and the version stamp.

    ``is_approver`` and ``policy_version`` both read the admin document. Read
    twice, a concurrent admin edit lands between them and the evidence records
    a generation the decision was NOT made under -- and section 11 tells Task 9
    to bind its KMS authorization to exactly that field, so the authorization
    would attest to the wrong policy.

    Simulated by mutating the document DURING the approver check, which is the
    only moment a real concurrent edit could land.
    """
    real_read = harness.policy_store.read
    state = {"edited": False}

    def _read_then_edit(key):
        document = real_read(key)
        if not state["edited"]:
            state["edited"] = True
            # A concurrent admin edit, committed between the two reads.
            harness.policy_store.put(
                ADMIN_USERS_KEY, [APPROVER, "U_LATER"], expected_version=1, updated_by="someone", now=NOW
            )
        return document

    monkeypatch.setattr(harness.policy_store, "read", _read_then_edit)

    harness.dispatch(_evidence())

    stored = harness.authority.read_evidence(INTENT_ID, "decision")
    assert stored["policy_version"] == "1", "the evidence records a policy version the decision was not made under"


# ---------------------------------------------------------------------------
# 9. TASK 9: the REQUEST re-check, distinct from the APPROVER check
# ---------------------------------------------------------------------------


class _Refuser:
    """A request policy that always refuses, recording that it was asked."""

    def __init__(self, reason="ineligible_request"):
        self.reason = reason
        self.calls = []

    def authorize_request(self, intent):
        self.calls.append(intent.intent_id)
        return False, {"reason": self.reason}


class _Allower:
    """A request policy that authorizes and reports approved hours."""

    def __init__(self, hours=4):
        self.hours = hours
        self.calls = []

    def authorize_request(self, intent):
        self.calls.append(intent.intent_id)
        return True, {
            "approved_duration_hours": self.hours,
            "policy_versions": {"ruleset": "8"},
            "rule_id": "r_gh_allow",
        }


def test_an_approval_on_an_ineligible_request_is_refused(harness):
    """Task 8 checked WHO clicked and never whether the REQUEST was still
    allowed. An administrator approving something the ruleset denies must be
    refused -- the click is legitimate and the request is not."""
    policy = _Refuser()

    with pytest.raises(DecisionRefused) as excinfo:
        harness.dispatch(_evidence(), request_policy=policy)

    assert excinfo.value.reason == "ineligible_request"
    assert policy.calls == [INTENT_ID], "the request policy must actually be consulted"


def test_a_refused_request_leaves_no_pending_claim(harness):
    """THE ORDERING CLAIM, as an outcome rather than a call-order recording.

    The re-check must run BEFORE begin_claim. If it ran after, the refused
    click would leave a PENDING row occupying the decision key, and a later
    legitimate approval would be told "this request is already being decided"
    for a whole lease period -- a denial-of-approval bug handed to anyone who
    can get one ineligible click in first.
    """
    with pytest.raises(DecisionRefused):
        harness.dispatch(_evidence(), request_policy=_Refuser())

    assert harness.decision_row() is None, "a refused approval must not occupy the decision key"

    # And the proof that the absence above is meaningful: the very same intent
    # still approves once policy allows it.
    result = harness.dispatch(_evidence(), request_policy=_Allower())
    assert result["decision"] == "approve"


def test_an_authorized_request_stamps_its_approved_hours_on_the_evidence(harness):
    """Task 10 signs ``approved_duration_hours`` into the execution
    authorization, so it must be the value the APPROVAL was granted under."""
    result = harness.dispatch(_evidence(), request_policy=_Allower(hours=6))

    # A STRING in the replay result -- the same contract that forces
    # policy_version to a string, because the result round-trips through
    # DynamoDB and a replayed delivery must return an identical value.
    assert result["approved_duration_hours"] == "6"
    stored = harness.authority.read_evidence(INTENT_ID, "decision")
    assert stored["approved_duration_hours"] == 6
    assert stored["request_policy_versions"] == {"ruleset": "8"}


def test_a_denial_does_not_consult_the_request_policy(harness):
    """A DENY must always be recordable. Refusing to record a denial because
    the request became ineligible would strand it forever -- pending, with no
    way to close it."""
    policy = _Refuser()

    result = harness.dispatch(_evidence(action=Action.DENY), request_policy=policy)

    assert result["decision"] == "deny"
    assert policy.calls == []


def test_the_hook_is_optional_and_absent_by_default(harness):
    """Task 8's callers pass nothing and must be unaffected."""
    result = harness.dispatch(_evidence())
    assert result["decision"] == "approve"
    assert "approved_duration_hours" not in result


def test_a_missing_protected_baseline_refuses_instead_of_raising(harness):
    """Task 10: an unreadable protected document (``BaselineMissing``) is a
    CONFIGURATION problem, not the request's fault. Before this task it
    propagated out of ``GitHubRequestPolicy.authorize_request`` as an
    unhandled exception; now it is a ``DecisionRefused`` like any other
    refused request, so the ack path can answer the click instead of
    crashing."""
    from src.github_jit.authority import GitHubRequestPolicy
    from src.security.policy_authority import BaselineMissing

    def _raise(**_):
        raise BaselineMissing("ruleset")

    policy = GitHubRequestPolicy(store=harness.authority, load_inputs=_raise)

    with pytest.raises(DecisionRefused) as excinfo:
        harness.dispatch(_evidence(), request_policy=policy)

    assert excinfo.value.reason == "baseline_missing"
    assert harness.decision_row() is None, "a refused approval must not occupy the decision key"


class _Crasher:
    """A request policy that raises something OTHER than the two exceptions
    ``GitHubRequestPolicy.authorize_request`` itself classifies -- a raw
    ``ClientError`` from a SCIM read is the motivating example (Task 10
    CARRY)."""

    def __init__(self, exc: Exception):
        self._exc = exc
        self.calls = []

    def authorize_request(self, intent):
        self.calls.append(intent.intent_id)
        raise self._exc


def test_an_unexpected_request_policy_exception_refuses_as_configuration(harness):
    """TASK 10 CARRY: an unclassified exception (unlike ``PolicyBlocked`` or
    ``PolicyAuthorityError``, which ``GitHubRequestPolicy`` itself already
    turns into a ``(False, detail)`` pair) must not propagate out of
    ``dispatch_decision`` as a raw 500 -- it is a configuration/transport
    problem, not the request's fault, so it refuses cleanly like every other
    configuration refusal on this path."""
    from botocore.exceptions import ClientError

    error = ClientError({"Error": {"Code": "InternalServiceError", "Message": "boom"}}, "ListGroupsForUser")
    policy = _Crasher(error)

    with pytest.raises(DecisionRefused) as excinfo:
        harness.dispatch(_evidence(), request_policy=policy)

    assert excinfo.value.reason == "request_policy_unavailable"
    assert policy.calls == [INTENT_ID], "the request policy must actually have been consulted"
    assert harness.decision_row() is None, "a refused approval must not occupy the decision key"
    assert harness.authority.read_pending(INTENT_ID)["phase"] == "approval"


# ---------------------------------------------------------------------------
# 10. TASK 9 REVIEW: a DENY must become a cancellation IN PRODUCTION
# ---------------------------------------------------------------------------


def test_a_deny_records_an_immutable_cancellation_intent(harness):
    """THE PRODUCTION PATH, not ``record_cancellation`` called directly.

    ``tests/github_jit/test_authority.py`` proves the cancellation MECHANISM
    works when something invokes it. That proves nothing about deny unless the
    deny path invokes it -- and for the first version of this change it did
    not: ``dispatch_decision`` wrote decision="deny" evidence and stopped
    there, so the brief's "deny/withdraw/manual-revoke become immutable
    cancellation intents" held only for the two authority-internal reasons.

    Tests that call ``record_cancellation`` themselves are the "test injects
    what production omits" mechanism -- the same one that hid Task 8's dead
    credential sweep. This one clicks deny and looks for the row.
    """
    from src.github_jit.authority import CANCELLATION_EVIDENCE_ID

    result = harness.dispatch(_evidence(action=Action.DENY))

    assert result["decision"] == "deny"
    cancellation = harness.authority.read_evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID)
    assert cancellation is not None, "a denial must become an immutable cancellation intent"
    assert cancellation["reason"] == "denied"
    assert cancellation["actor_id"] == APPROVER


def test_a_deny_goes_through_the_one_cancellation_payload_helper(harness, monkeypatch):
    """TASK 1 CARRY: variable-reason cancellation writers must route through
    ``cancellation_payload``, the ONE place membership in
    ``CANCELLATION_REASONS`` is checked -- not construct the payload dict by
    hand and bypass it.

    Pinned by REMOVING ``"denied"`` from the reason set the helper actually
    consults and asserting nothing was committed rather than silently writing
    a payload the helper would have rejected. A test that only checked the
    stored payload's shape (as
    ``test_a_deny_records_an_immutable_cancellation_intent`` above does) would
    still pass against a version of this function that builds
    ``{"reason": "denied", "actor_id": ...}`` directly, in parallel with the
    helper -- the two would just happen to agree on the one reason this path
    uses today.

    ``AuthorityRefused``, not ``DecisionRefused``: the helper raises before any
    transaction is attempted, and a reason falling out of the vocabulary is a
    programming/configuration error, not an illegitimate click -- exactly the
    ``EvidenceError``-vs-``EvidenceRejected`` distinction this module's own
    logging contract draws elsewhere, so it must propagate rather than be
    flattened into a refusal response.
    """
    from src.github_jit.authority import CANCELLATION_EVIDENCE_ID, AuthorityRefused

    monkeypatch.setattr("src.github_jit.authority.CANCELLATION_REASONS", frozenset())

    with pytest.raises(AuthorityRefused) as refused:
        harness.dispatch(_evidence(action=Action.DENY))

    assert refused.value.reason == "unknown_cancellation_reason"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    assert harness.authority.read_evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID) is None
    # Nothing committed -- the PENDING row must not have moved either.
    assert harness.authority.read_pending(INTENT_ID)["phase"] == "approval"


def test_a_denied_intent_can_never_be_claimed_for_execution(harness):
    """The consequence, which is the point of the row rather than the row.

    A denied intent is already blocked two other ways -- the execution gate
    requires an "approve" decision row, and the DECISION# key is consumed so
    it can never be re-decided. The cancellation is the third and the only one
    a worker enforces atomically at claim time.
    """
    from src.github_jit.authority_store import IntentCancelled

    harness.dispatch(_evidence(action=Action.DENY))

    with pytest.raises(IntentCancelled):
        harness.authority.claim_intent_for_execution(INTENT_ID, worker_id="w1", now=NOW)


def test_an_approval_does_not_cancel_the_intent(harness):
    """The mirror image: the cancellation must be bound to the DECISION, not
    written on every path through the commit."""
    from src.github_jit.authority import CANCELLATION_EVIDENCE_ID

    harness.dispatch(_evidence(), request_policy=_Allower())

    assert harness.authority.read_evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID) is None
    claimed = harness.authority.claim_intent_for_execution(INTENT_ID, worker_id="w1", now=NOW)
    assert claimed.intent.intent_id == INTENT_ID


# ---------------------------------------------------------------------------
# 11. TASK 12: the §6.4a PENDING co-commit, DecisionOutcome, deadline checks
# ---------------------------------------------------------------------------


def test_dispatch_returns_the_stored_intent_and_whether_it_replayed(harness):
    first = harness.dispatch_outcome(_evidence())
    again = harness.dispatch_outcome(_evidence())
    assert (first.replayed, again.replayed) == (False, True)
    assert first.stored_intent.intent.intent_id == INTENT_ID
    assert again.result == first.result


def test_an_approval_moves_the_pending_row_to_dispatch_in_the_same_atom(harness):
    harness.dispatch(_evidence())
    row = harness.authority.read_pending(INTENT_ID)
    assert row["phase"] == "dispatch"
    assert row["pending_due_at"] == pending_mod.iso(NOW + timedelta(minutes=10))


def test_a_denial_closes_the_pending_row_and_leaves_the_index(harness):
    harness.dispatch(_evidence(action=Action.DENY))
    row = harness.authority.read_pending(INTENT_ID)
    assert row["phase"] == "closed"
    assert "pending_shard" not in row and "pending_due_at" not in row


def test_an_approval_after_the_48h_deadline_is_refused_before_any_claim(harness):
    late = NOW - timedelta(hours=1) + timedelta(hours=48)
    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(signed_at=late - timedelta(seconds=1)), now=late)
    assert refused.value.reason == "approval_expired"
    assert harness.decision_row() is None


def test_a_deny_is_still_allowed_after_the_deadline(harness):
    late = NOW + timedelta(hours=60)
    harness.dispatch(_evidence(action=Action.DENY, signed_at=late - timedelta(seconds=1)), now=late)
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "deny"


def test_an_approval_with_no_pending_row_cannot_commit_and_leaves_no_claim(harness):
    """A click on a prompt for a request that was never submitted."""
    boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).delete_item(
        Key={"pk": f"INTENT#{INTENT_ID}", "sk": "PENDING"}
    )
    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())
    assert refused.value.reason == "already_decided"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    row = harness.decision_row()
    # M7: release_claim is UpdateItem, never DeleteItem (Ruling P1) -- the row
    # always still exists after a release, so `row is None` was a dead
    # disjunct. Assert the actual post-release shape directly.
    assert row["state"] == "pending" and row["lease_expires_at"] <= NOW.isoformat(), (
        "the loser's claim must be released, not left for a 120 s lease"
    )


def test_a_short_budget_refuses_without_claiming(harness):
    from src.security.deadline import Deadline

    tight = Deadline.start(100.0, clock=lambda: 101.9)  # remaining 0.6 < CLAIM_FLOOR
    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(), deadline=tight)
    assert refused.value.reason == "busy"
    assert harness.decision_row() is None


def test_a_slow_start_refuses_before_the_request_policy_runs(harness):
    """P3/PF8: the policy read cannot take a per-call timeout, so it must not
    START without room for itself and the claim."""
    from src.security.deadline import Deadline

    policy = _Allower()
    tight = Deadline.start(100.0, clock=lambda: 101.2)  # remaining 1.3 < POLICY_FLOOR 1.5
    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(), deadline=tight, request_policy=policy)
    assert refused.value.reason == "busy"
    # The brief's literal assertion is `policy.calls == 0`; _Allower.calls is
    # a list (`[]` when unconsulted), so the intended check is emptiness, not
    # equality with the int 0 -- fixed here rather than reproducing a
    # brief typo that would fail even against a correct implementation.
    assert policy.calls == [] and harness.decision_row() is None


def test_the_approval_coordinate_check_requires_kind_approval(harness):
    harness.protected.record("D_DM", "7.000100", INTENT_ID, kind="confirmation")
    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(channel_id="D_DM", message_ts="7.000100"))
    assert refused.value.reason == "wrong_message_kind"
    assert harness.decision_row() is None


# ---------------------------------------------------------------------------
# 12. FIX ROUND 1 -- I1: the lost-race approval_expired branch, DETERMINISTIC.
#
# The harness seeds `approval_deadline = NOW - 1h + 48h = NOW + 47h` (Task 12's
# `submitted_at=NOW - timedelta(hours=1)`). A click at `NOW + 46h59m` passes
# 4c's own early-expiry check (`approval_deadline <= now` is False: `NOW+47h`
# is NOT `<=` `NOW+46h59m`), so it reaches begin_claim/complete_claim. F's
# independent expiry sweep, simulated here as committing its own transaction
# BETWEEN begin_claim and complete_claim, runs at `NOW + 47h` -- exactly the
# stored deadline, so its OWN condition (`approval_deadline <= :now`) holds and
# it wins the race. The click's approve transaction then loses on `phase =
# :approval` (F already moved the row to `closed`), producing a REAL
# CoCommitRejected from REAL DynamoDB semantics, not a mocked exception.
# ---------------------------------------------------------------------------


def _race_click_and_sweep_times():
    """`(click_now, sweep_now)`: click passes 4c, F's sweep condition holds.

    The harness seeds `submitted_at = NOW - 1h`, so the stored
    `approval_deadline = submitted_at + 48h = NOW + 47h` (`pending.py`'s
    `APPROVAL_WINDOW`). `sweep_now` is exactly that deadline, so F's own
    `closed_put(condition="expiry")` (`approval_deadline <= :now`) holds;
    `click_now` is one minute earlier, so 4c's own check (the SAME
    condition) does NOT yet block the click.
    """
    deadline = NOW - timedelta(hours=1) + timedelta(hours=48)
    sweep_now = deadline
    click_now = deadline - timedelta(minutes=1)
    return click_now, sweep_now


def _let_f_win_the_race(harness, monkeypatch, *, sweep_now, closed_reason="approval_expired"):
    """Patch ``begin_claim`` so that, immediately after the REAL claim
    succeeds, F's own expiry transaction commits -- simulating the other
    worker's independent sweep landing in the window between this worker's
    claim and its commit. Returns nothing; the mutation is for the DURATION
    of the harness's next ``dispatch`` call only (the caller is expected to
    call this once per test, right before dispatching)."""
    from src.github_jit.authority import cancellation_payload

    real_begin_claim = harness.replay.begin_claim

    def _begin_claim_then_let_f_win(*args, **kwargs):
        outcome = real_begin_claim(*args, **kwargs)
        harness.authority.transact_write(
            [
                harness.authority.evidence_transact_item(
                    INTENT_ID,
                    evidence_id="cancellation",
                    payload=cancellation_payload(closed_reason, actor_id="authority:sweep"),
                    now=sweep_now,
                ),
                pending_mod.closed_put(
                    AUTHORITY_TABLE,
                    INTENT_ID,
                    now=sweep_now,
                    closed_reason=closed_reason,
                    condition="expiry",
                ),
            ]
        )
        return outcome

    monkeypatch.setattr(harness.replay, "begin_claim", _begin_claim_then_let_f_win)


def test_a_lost_approve_race_against_f_expiry_reports_approval_expired_and_releases(harness, monkeypatch):
    """I1: mutation target ``winner_cancellation.get("reason") ==
    "approval_expired"`` -> ``False`` must FAIL this test (proven below by
    actually applying that mutant)."""
    click_now, sweep_now = _race_click_and_sweep_times()
    _let_f_win_the_race(harness, monkeypatch, sweep_now=sweep_now)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(signed_at=click_now - timedelta(seconds=1)), now=click_now)

    assert refused.value.reason == "approval_expired"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None

    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "co_commit_rejected"
    assert claim["lease_expires_at"] == click_now.isoformat()
    # THE PROOF the release actually freed the key, not left it for the full
    # 120s lease: read_claim's lease_expires_at is the CLICK's own `now`, not
    # `now + DEFAULT_LEASE_SECONDS` -- release_claim rewrites it to `now`
    # exactly (store.py's Ruling P1), which is what lets the NEXT begin_claim
    # (a retry, or F's own later sweep confirming its win) take the row over
    # immediately instead of waiting out the rest of the lease.


def test_a_lost_deny_race_against_f_expiry_reports_approval_expired_and_releases(harness, monkeypatch):
    """M5: the deny variant. Deny has no 4c early-expiry check of its own
    (only approve reads PENDING before the claim), so ANY post-deadline click
    time reaches the transaction, which is exactly what makes this the
    sharper proof that the shared re-read -- not a duplicated approve-only
    check -- is what reports the true outcome."""
    _, sweep_now = _race_click_and_sweep_times()
    click_now = sweep_now + timedelta(hours=1)
    _let_f_win_the_race(harness, monkeypatch, sweep_now=sweep_now)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(action=Action.DENY, signed_at=click_now - timedelta(seconds=1)), now=click_now)

    assert refused.value.reason == "approval_expired"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["released_reason"] == "co_commit_rejected"


# ---------------------------------------------------------------------------
# 13. FIX ROUND 1 -- I2: a GENUINE TransactionConflict, not a condition that
# was evaluated and found false. Simulated by patching the low-level client:
# moto does not itself produce this code under any load this suite can create.
# ---------------------------------------------------------------------------


def test_a_genuine_transaction_conflict_refuses_busy_and_releases_the_claim(harness, monkeypatch):
    """I2: before this fix, a real concurrent writer got the raw
    ``ClientError`` (``_reraise_unexpected_cancellation`` re-raised it),
    which would have propagated out of ``dispatch_decision`` as an unhandled
    500 and left the claim live for its full 120s lease."""
    from botocore.exceptions import ClientError

    real_transact_write_items = harness.replay._client.transact_write_items
    calls = {"n": 0}

    def _conflict_on_complete(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            # begin_claim's single-item transaction: pass through untouched.
            return real_transact_write_items(**kwargs)
        # complete_claim's co-committed transaction: a genuinely concurrent
        # writer collided, per AWS's own documented shape for this error.
        raise ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
                "CancellationReasons": [{"Code": "None"}, {"Code": "None"}, {"Code": "TransactionConflict"}],
            },
            "TransactWriteItems",
        )

    monkeypatch.setattr(harness.replay._client, "transact_write_items", _conflict_on_complete)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())

    assert refused.value.reason == "busy"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "co_commit_conflict"
    # Nothing else wrote a PENDING transition either -- it is still exactly
    # where SUBMIT left it.
    assert harness.authority.read_pending(INTENT_ID)["phase"] == "approval"

    # THE PROOF the release actually freed the key, unpatched: the SAME
    # intent approves cleanly on the very next click.
    monkeypatch.setattr(harness.replay._client, "transact_write_items", real_transact_write_items)
    result = harness.dispatch(_evidence())
    assert result["decision"] == "approve"




def test_a_rejected_co_commit_with_pending_still_open_refuses_already_decided_not_busy(harness):
    """A STRAY decision-evidence row already occupies the slot the approve
    transaction's own Put would have written -- so its condition
    (``attribute_not_exists``) is evaluated and found FALSE (a genuine
    ``CoCommitRejected``, not a conflict), while the PENDING row itself is
    untouched (still `approval`, since the stray row is a DIFFERENT item).
    ``busy`` here would tell the clicker to retry against the same stray row
    forever; ``already_decided`` stops the loop.
    """
    harness.authority.save_evidence(INTENT_ID, evidence_id="decision", payload={"decision": "stray"}, now=NOW)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())

    assert refused.value.reason == "already_decided"
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["released_reason"] == "co_commit_rejected"
    assert harness.authority.read_pending(INTENT_ID)["phase"] == "approval"
    # The stray row is untouched -- this path never overwrites evidence.
    assert harness.authority.read_evidence(INTENT_ID, "decision") == {"decision": "stray"}


# ---------------------------------------------------------------------------
# 15. FIX ROUND 2 -- finding 1: every M3 branch, individually proven.
# ---------------------------------------------------------------------------


def _patch_complete_claim_transact(harness, *, raise_after_real_call: bool, exc):
    """Patch the low-level client so ``begin_claim``'s single-item
    transaction passes through untouched, and ``complete_claim``'s
    co-committed transaction either raises immediately or raises AFTER the
    real call actually commits (the "committed-then-timeout" shape)."""
    real_transact_write_items = harness.replay._client.transact_write_items
    calls = {"n": 0}

    def _patched(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_transact_write_items(**kwargs)
        if raise_after_real_call:
            real_transact_write_items(**kwargs)
        raise exc

    harness.replay._client.transact_write_items = _patched
    return real_transact_write_items


def test_a_complete_claim_transport_error_refuses_busy_and_releases_the_claim(harness):
    """(a): complete_claim itself raises a BotoCoreError (e.g. a read
    timeout) BEFORE the transaction is known to have committed. Refuses
    busy, and the claim is released with the transport reason -- distinct
    from released_reason for the two co-commit exceptions."""
    from botocore.exceptions import ReadTimeoutError

    _patch_complete_claim_transact(
        harness, raise_after_real_call=False, exc=ReadTimeoutError(endpoint_url="https://dynamodb")
    )

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())

    assert refused.value.reason == "busy"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "complete_claim_transport"


def test_a_complete_claim_timeout_AFTER_a_real_commit_never_reopens_the_claim(harness):
    """(b): the transaction genuinely COMMITTED, but the response never made
    it back (a read timeout on the way out). Refuses busy on THIS call --
    the caller cannot know it succeeded -- but the release is a FENCED no-op:
    the claim row is already COMPLETE, so release_claim's own condition
    (``state = pending``) fails and the committed decision is never reopened.
    A later delivery of the SAME evidence must replay the real result, not
    re-authorize."""
    from botocore.exceptions import ReadTimeoutError

    _patch_complete_claim_transact(
        harness, raise_after_real_call=True, exc=ReadTimeoutError(endpoint_url="https://dynamodb")
    )

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())
    assert refused.value.reason == "busy"

    # The decision REALLY committed underneath the timeout.
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["state"] == "complete"
    assert "released_reason" not in claim
    assert harness.authority.read_evidence(INTENT_ID, "decision")["decision"] == "approve"

    # A later delivery, with the transient failure gone (a fresh client
    # against the same moto backend), REPLAYS -- it does not re-authorize a
    # second time.
    harness.replay._client = boto3.client("dynamodb", region_name="us-east-1")
    outcome = harness.dispatch_outcome(_evidence())
    assert outcome.replayed is True
    assert outcome.result["decision"] == "approve"


def test_step_4c_pending_read_transport_error_refuses_busy_without_claiming(harness, monkeypatch):
    """(c): the 4c read_pending call itself fails transiently, BEFORE any
    claim is taken. Refuses busy; no claim row exists at all."""
    from botocore.exceptions import ReadTimeoutError

    real_read_pending = harness.authority.read_pending

    def _raise(*_args, **_kwargs):
        raise ReadTimeoutError(endpoint_url="https://dynamodb")

    monkeypatch.setattr(harness.authority, "read_pending", _raise)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())

    assert refused.value.reason == "busy"
    assert harness.decision_row() is None
    monkeypatch.setattr(harness.authority, "read_pending", real_read_pending)


def test_lost_race_reread_transport_error_refuses_busy_after_releasing(harness, monkeypatch):
    """(d): the lost-race re-read (PENDING + cancellation, AFTER the claim
    was already released) fails transiently. 4c's OWN read_pending must
    still succeed (it runs before any race), so only the SECOND call --
    inside ``_refuse_after_lost_race`` -- is made to fail."""
    from botocore.exceptions import ReadTimeoutError

    click_now, sweep_now = _race_click_and_sweep_times()
    _let_f_win_the_race(harness, monkeypatch, sweep_now=sweep_now)

    real_read_pending = harness.authority.read_pending
    calls = {"n": 0}

    def _fail_on_second_call(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_read_pending(*args, **kwargs)
        raise ReadTimeoutError(endpoint_url="https://dynamodb")

    monkeypatch.setattr(harness.authority, "read_pending", _fail_on_second_call)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence(signed_at=click_now - timedelta(seconds=1)), now=click_now)

    assert refused.value.reason == "busy"
    # The release DID run (before the failed re-read), so the claim shows
    # the race's own release reason, not left dangling.
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["released_reason"] == "co_commit_rejected"


def test_release_itself_failing_still_answers_honestly_and_logs(harness, monkeypatch, caplog):
    """(e): release_claim ITSELF raises transiently. The re-read still runs
    (M3's fallback is only for the RE-READ failing, not the release), so the
    honest answer -- approval_expired, since F's sweep genuinely won -- is
    still returned; the release failure is logged and the claim is left for
    its ordinary lease to recover, rather than escaping as an exception on
    top of an already-failing path."""
    import logging

    from botocore.exceptions import ReadTimeoutError

    click_now, sweep_now = _race_click_and_sweep_times()
    _let_f_win_the_race(harness, monkeypatch, sweep_now=sweep_now)

    def _raise(*_args, **_kwargs):
        raise ReadTimeoutError(endpoint_url="https://dynamodb")

    monkeypatch.setattr(harness.replay, "release_claim", _raise)

    with caplog.at_level(logging.WARNING, logger="src.security.decision_dispatch"):
        with pytest.raises(DecisionRefused) as refused:
            harness.dispatch(_evidence(signed_at=click_now - timedelta(seconds=1)), now=click_now)

    assert refused.value.reason == "approval_expired"
    assert any("release_claim_failed" in record.message for record in caplog.records)

    # The claim was NEVER released (release_claim raised before writing
    # anything) -- it is left exactly as begin_claim left it, to recover via
    # its ordinary lease rather than the release path.
    claim = harness.replay.read_claim(decision_replay_key(INTENT_ID))
    assert claim["state"] == "pending"
    assert "released_reason" not in claim




def test_a_plain_claim_lost_refuses_busy_without_releasing(harness, monkeypatch):
    """T14-R2: a PLAIN ``ClaimLost`` from ``complete_claim`` (this claimant's
    own lease expired mid-commit and another worker already took over) must
    refuse busy WITHOUT releasing -- the claim is not ours any more.

    MUTATION-PROVING: adding a ``release_best_effort(...)`` call to the
    ``except ClaimLost`` branch would not fail on its own (``release_claim``
    fences on ``claimant`` and would just no-op against a claim we no longer
    hold) -- the real proof is that ``begin_claim`` (unpatched) still left an
    ordinary live claim behind with no ``released_reason`` at all, exactly as
    if this losing call had never touched the row.
    """
    from src.security.store import ClaimLost

    def _raise_claim_lost(*args, **kwargs):
        raise ClaimLost("claimant lost the race")

    monkeypatch.setattr(harness.replay, "complete_claim", _raise_claim_lost)

    with pytest.raises(DecisionRefused) as refused:
        harness.dispatch(_evidence())

    assert refused.value.reason == "busy"
    assert harness.authority.read_evidence(INTENT_ID, "decision") is None
    claim = harness.decision_row()
    assert claim["state"] == "pending"
    assert "released_reason" not in claim
