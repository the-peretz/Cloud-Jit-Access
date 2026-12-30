"""The GitHub AUTHORITY: immutable requests, binding approval, re-evaluation.

WHAT MAKES THIS AN AUTHORITY AND NOT A HELPER. Four properties, each with its
own section below:

1. IT CREATES THE SNAPSHOT. The principal is resolved from VERIFIED evidence
   inside this module; a claimed actor on the submission is ignored, not
   trusted-and-checked. The snapshot is written once and never mutated.
2. IT COMPUTES THE DECISION. For automatic approval the authority reruns the
   trusted policy logic itself and never accepts a caller's claimed approval
   mode -- a submission asserting ``approval_mode: "global"`` gets whatever
   the toggle the authority read actually says.
3. IT BINDS APPROVAL TO THE SNAPSHOT DIGEST, and re-checks ELIGIBILITY at
   approval time, not just the approver's identity. Task 8's dispatch checked
   who was clicking; it would happily record "approve" on an intent whose
   stored evaluation was DENY. The AWS path re-checks at approval ("the
   approval-time re-check will refuse it"), so parity demands the same.
4. IT RE-EVALUATES AT EXECUTION, and NEVER EXTENDS the approved limit. A
   ceiling that shrank binds; a ceiling that grew does not.

THE STORAGE CONSTRAINT THAT SHAPES ALL OF THIS. Task 8 gave the trusted
boundary ``GetItem`` and ``PutItem`` ONLY on the authority table -- no
``UpdateItem``, no ``DeleteItem``, deliberately, so a future edit that dropped
an in-process condition still could not rewrite a stored decision. So every
state change this module makes is an APPEND-ONLY row at a fixed key, never a
mutation of the intent item. Cancellation is ``EVIDENCE#cancellation``;
re-evaluation is ``EVIDENCE#reevaluation``. Single fixed keys, because
DynamoDB cannot ``ConditionCheck`` a prefix -- and the worker's claim must be
able to condition on the cancellation atomically.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws
from src.github_jit.authority_store import AuthorityStore, IntentCancelled
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.security.policy_authority import PolicyAuthorityStore

AUTHORITY_TABLE = "test-github-authority"
AUDIT_TABLE = "test-github-authority-audit"
POLICY_TABLE = "test-policy-authority"
REPLAY_TABLE = "test-evidence-replay"

NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
INTENT_ID = "gh_intent_0001"
ACTOR = "U0REQUESTER"
APPROVER = "U0APPROVER"
REPO_ID = "R_kgDOAbCdEf"
ORG_ID = "O_kgDOAcmeSec"
REQUESTER = "dana@acme.example"


def _identity(actor_id=ACTOR):
    return VerifiedGitHubIdentity(
        actor_id=actor_id,
        github_user_id="MDQ6VXNlcjE=",
        github_login="dana",
        evidence_ref="saml:dana@acme.example",
    )


def _intent(*, role="write", hours=4, intent_id=INTENT_ID, actor_id=ACTOR):
    return GrantIntent(
        intent_id=intent_id,
        identity=_identity(actor_id),
        actor_id=actor_id,
        organization_id=ORG_ID,
        repository_id=REPO_ID,
        role=role,
        requested_duration_hours=hours,
        justification="investigating incident 4821",
        requested_at=NOW,
    )


def _catalog(*, write_default=4, write_maximum=12):
    """The five-role duration catalog document, mirroring
    ``tests/github_jit/test_protected_inputs.py``'s fixture -- every catalog
    ``resolve_duration_policy`` accepts must carry all five roles or it
    refuses as ``duration_catalog_invalid``, not the reason under test."""
    return {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": write_maximum, "default_hours": write_default},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }


def _rule(rule_id, *, action, permissions=None, accounts=None):
    return {
        "rule_id": rule_id,
        "action": action,
        "enabled": True,
        "providers": ["github"],
        "accounts": accounts or [REPO_ID],
        "permissions": permissions or ["*"],
        "principal": {"everyone": True},
    }


def _ruleset(rules=None, *, default_action="deny", version=8):
    return {
        "policy_id": "ruleset",
        "version": version,
        "default_action": default_action,
        "rules": rules if rules is not None else [_rule("r_gh_allow", action="allow")],
    }


class _Inputs:
    """Every policy input the authority consumes, as one explicit bundle.

    Passed in rather than read from storage inside the authority, for the
    same reason ``core.workflows.EvaluationContext`` exists: the evaluation
    must be a pure function of a snapshot the caller assembled, so the SAME
    inputs can be replayed at execution time and compared.
    """

    def __init__(self, *, ruleset=None, workflows=None, auto_approve=False, duration_catalog=None):
        self.ruleset = ruleset if ruleset is not None else _ruleset()
        self.workflows = workflows if workflows is not None else []
        self.auto_approve_enabled = auto_approve
        self.duration_catalog = duration_catalog
        self.group_ids: set[str] = set()
        self.live_group_ids: set[str] = set()
        self.approver_slack_ids: frozenset[str] = frozenset()


@pytest.fixture
def harness():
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
        yield _Harness()


class _Harness:
    def __init__(self):
        self.store = AuthorityStore(table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1")
        self.policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")

        from src.security.store import EvidenceReplayStore

        # A REAL replay store. Automatic approval commits its decision through
        # the same claim+co-commit atom a human click uses, so a double here
        # would not exercise the transaction the invariant depends on.
        self.replay = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")

    def seed_catalog(self, catalog=None):
        """Seed the duration catalog ONCE; later calls just read it back.

        Idempotent because several tests build two input bundles (the state
        at approval and the state at execution) and a second unconditional
        put would 409 on the version check.
        """
        from src.security.policy_authority import DURATION_CATALOG_PREFIX

        key = f"{DURATION_CATALOG_PREFIX}github"
        existing = self.policy_store.read_optional(key)
        if existing is None:
            self.policy_store.put(
                key,
                catalog if catalog is not None else _catalog(),
                expected_version=None,
                updated_by="admin",
                now=NOW,
            )
            existing = self.policy_store.read_optional(key)
        return existing

    def inputs(self, **kwargs):
        kwargs.setdefault("duration_catalog", self.seed_catalog())
        return _Inputs(**kwargs)


# ---------------------------------------------------------------------------
# 1. Authority-owned immutable request creation
# ---------------------------------------------------------------------------


class TestImmutableRequestCreation:
    def test_the_principal_comes_from_verified_evidence_not_from_the_claim(self, harness):
        """A submission naming somebody else's actor id must not create a
        request for them. The authority resolves the principal server-side
        and the claim is not consulted at all."""
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(),
            claimed_actor_id="U0ATTACKER",
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.intent.actor_id == ACTOR
        assert record.intent.identity.actor_id == ACTOR

    def test_a_claimed_approval_mode_is_ignored_and_recomputed(self, harness):
        """Design section 4 point 4: automatic approval reruns the trusted
        policy logic and never accepts a caller's claimed approval mode."""
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            # The toggle the AUTHORITY reads is off, so this must be manual
            # no matter what the caller asserts.
            inputs=harness.inputs(auto_approve=False),
            claimed_approval_mode="global",
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.evaluation["approval_mode"] == "manual"
        assert record.evaluation["requires_human"] is True

    def test_the_snapshot_is_stored_immutably_with_its_evaluation(self, harness):
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(),
            now=NOW,
            requester_email=REQUESTER,
        )
        stored = harness.store.read_intent_for_action(record.intent.intent_id)
        assert stored is not None
        assert stored.intent.role == "write"
        evaluation = harness.store.read_evidence(record.intent.intent_id, "evaluation")
        assert evaluation["rule_action"] == "allow"
        assert evaluation["rule_id"] == "r_gh_allow"

    def test_every_consumed_policy_version_is_saved_on_the_snapshot(self, harness):
        """REQUIREMENT: "evaluate protected policies and SAVE THEIR VERSIONS".
        Plural. One version is not enough -- the ruleset, the duration catalog
        and the workflow set each decide part of the outcome, and
        re-evaluation must be able to tell WHICH of them changed."""
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(),
            now=NOW,
            requester_email=REQUESTER,
        )
        versions = record.evaluation["policy_versions"]
        assert versions["ruleset"] == "8"
        assert versions["duration_catalog"] == "1"
        assert "workflows" in versions
        for value in versions.values():
            assert isinstance(value, str), (
                "versions are stored as STRINGS: DynamoDB returns numbers as Decimal, "
                "so a replayed result would differ by delivery count (Task 8 contract)"
            )

    def test_a_request_above_the_ceiling_is_refused_at_creation(self, harness):
        from src.github_jit.authority import create_request
        from src.github_jit.policy import PolicyBlocked

        with pytest.raises(PolicyBlocked) as excinfo:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=99,
                justification="investigating incident 4821",
                inputs=harness.inputs(),
                now=NOW,
                requester_email=REQUESTER,
            )
        assert excinfo.value.reason == "duration_above_maximum"

    def test_no_intent_is_stored_when_creation_is_refused(self, harness):
        """A refused request must leave the table untouched -- never a
        half-written intent whose evaluation row never arrived."""
        from src.github_jit.authority import create_request
        from src.github_jit.policy import PolicyBlocked

        with pytest.raises(PolicyBlocked):
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=99,
                justification="investigating incident 4821",
                inputs=harness.inputs(),
                intent_id=INTENT_ID,
                now=NOW,
                requester_email=REQUESTER,
            )
        assert harness.store.read_intent_for_action(INTENT_ID) is None

    def test_a_missing_mapping_blocks_creation_entirely(self, harness):
        """THE LIVE PATH: nothing seeds the duration catalog, exactly as production."""
        from src.github_jit.authority import create_request
        from src.github_jit.policy import PolicyBlocked
        from src.security.policy_authority import DURATION_CATALOG_PREFIX

        assert harness.policy_store.read_optional(f"{DURATION_CATALOG_PREFIX}github") is None
        inputs = _Inputs(duration_catalog=None)

        with pytest.raises(PolicyBlocked) as excinfo:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=inputs,
                now=NOW,
                requester_email=REQUESTER,
            )
        assert excinfo.value.reason == "duration_catalog_unconfigured"

    def test_a_denied_request_is_refused_before_anything_is_written(self, harness):
        """Spec 2 (Ruleset deny): create_request's own contract says a refused
        request leaves the table untouched. A deny used to save the intent and
        its evaluation, and the Slack path then posted a Submit button for it."""
        from src.github_jit.authority import create_request
        from src.github_jit.policy import PolicyBlocked

        with pytest.raises(PolicyBlocked) as refused:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=harness.inputs(ruleset=_ruleset([], default_action="deny")),
                intent_id=INTENT_ID,
                now=NOW,
                requester_email=REQUESTER,
            )

        assert refused.value.reason == "ineligible_request"
        assert harness.store.read_intent_for_action(INTENT_ID) is None
        assert harness.store.read_evidence(INTENT_ID, "evaluation") is None


class TestCreateRequestFailsClosedOnAMissingEmail:
    """PRODUCTION BUG, live 2026-09-27: neither Slack call site
    (``_create_and_confirm``) nor the web one (``create_from_email_boundary``)
    passed ``requester_email`` to ``create_request`` at all, so the authority
    stored ``requester_email=""`` on every evaluation row -- a request that
    passed CREATE (whose ruleset happened to be everyone-scoped) and then
    failed identically at SUBMIT re-evaluation, when
    ``GitHubRequestPolicy.authorize_request`` re-reads that same empty string.

    ``create_request`` is the SOLE writer of the evaluation row (the only
    ``save_evidence(..., evidence_id=EVALUATION_EVIDENCE_ID, ...)`` call in
    ``src/``), so this is the one choke point every caller -- Slack, web, and
    any future surface -- passes through. An empty/missing email must never
    silently become ``""`` and proceed to a write; it must refuse LOUDLY,
    before ``_evaluate`` runs and before anything is stored, and with a
    DIFFERENT reason than ``requester_inactive`` -- ``requester_inactive`` is
    a legitimate, expected refusal for a genuinely offboarded requester, and a
    caller bug must never be mistaken for that at the operator's console.
    """

    def test_a_missing_requester_email_refuses_before_any_write(self, harness):
        from src.github_jit.authority import create_request

        with pytest.raises((TypeError, ValueError)) as excinfo:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=harness.inputs(),
                intent_id=INTENT_ID,
                now=NOW,
                # requester_email omitted entirely -- the exact shape of the
                # live bug at both call sites.
            )
        assert "requester_inactive" not in str(excinfo.value), (
            "a caller bug (no email passed at all) must never be reported with the same "
            "reason code as a genuine offboarded-requester refusal"
        )
        assert harness.store.read_intent_for_action(INTENT_ID) is None
        assert harness.store.read_evidence(INTENT_ID, "evaluation") is None

    def test_a_blank_requester_email_also_refuses_before_any_write(self, harness):
        """The empty-string shape specifically -- ``requester_email or ""``'s
        own fallback, exercised directly rather than only via omission."""
        from src.github_jit.authority import create_request

        with pytest.raises((TypeError, ValueError)) as excinfo:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=harness.inputs(),
                intent_id=INTENT_ID,
                now=NOW,
                requester_email="",
            )
        assert "requester_inactive" not in str(excinfo.value)
        assert harness.store.read_intent_for_action(INTENT_ID) is None
        assert harness.store.read_evidence(INTENT_ID, "evaluation") is None

    def test_a_real_requester_email_still_creates_the_request(self, harness):
        """THE CONTROL. A guard that also refused a genuine email would make
        the two tests above vacuous -- pinned here so a broken guard (refusing
        everything) fails this test instead of merely not being noticed."""
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(),
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.evaluation["requester_email"] == REQUESTER


class TestCreateRequestFailsClosedOnAnInconsistentIdentity:
    """Round 2 (Opus review of 204bb9b), item 2: the GitHub subject and the
    SCIM subject must come from the SAME email.

    ``identity.evidence_ref`` is ``f"saml:{email}"`` by construction at BOTH
    production resolvers -- the email that resolved WHICH GitHub account this
    intent names. ``requester_email`` is the email eligibility is evaluated
    against -- WHOSE directory membership is checked. If a caller ever
    computed those from two different values, a request could bind one
    person's GitHub identity while being authorized against a different
    person's SCIM row. ``create_request`` refuses that combination before any
    write, with ``RequesterIdentityInconsistent`` -- the SAME exception class
    the blank-email guard above raises, and for the same reason: this is a
    caller bug, never a policy question, and must never share a reason code
    with ``PolicyBlocked("requester_inactive", ...)``.
    """

    def test_a_mismatched_requester_email_refuses_before_any_write(self, harness):
        from src.github_jit.authority import RequesterIdentityInconsistent, create_request

        with pytest.raises(RequesterIdentityInconsistent) as excinfo:
            create_request(
                store=harness.store,
                verified_actor_id=ACTOR,
                # _identity()'s evidence_ref is "saml:dana@acme.example" --
                # a DIFFERENT email than the requester_email below.
                identity=_identity(),
                organization_id=ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=harness.inputs(),
                intent_id=INTENT_ID,
                now=NOW,
                requester_email="other@acme.example",
            )
        assert "requester_inactive" not in str(excinfo.value), (
            "a caller bug (mismatched identity) must never be reported with the same reason "
            "code as a genuine offboarded-requester refusal"
        )
        assert harness.store.read_intent_for_action(INTENT_ID) is None
        assert harness.store.read_evidence(INTENT_ID, "evaluation") is None

    def test_a_non_saml_evidence_ref_skips_the_consistency_check(self, harness):
        """THE CONTROL for the ``.startswith("saml:")`` scoping. Without this,
        the mismatch guard's narrowing to the SAML-prefixed shape is
        unpinned: a mutant that widened the check to compare ANY
        ``evidence_ref`` against ``requester_email`` would still pass the
        test above, because that test's ``evidence_ref`` DOES start with
        ``saml:``. A caller with a differently-provenanced ``evidence_ref``
        (see ``grant.py``'s docstring: the format is not guaranteed) must not
        be refused merely for not matching a pattern this check has no
        business asserting about."""
        from src.github_jit.authority import create_request
        from src.github_jit.models import VerifiedGitHubIdentity

        identity = VerifiedGitHubIdentity(
            actor_id=ACTOR,
            github_user_id="MDQ6VXNlcjE=",
            github_login="dana",
            evidence_ref="probe:some-other-provenance-shape",
        )
        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=identity,
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(),
            now=NOW,
            requester_email="anything-not-matching-the-evidence-ref@acme.example",
        )
        assert record.evaluation["requester_email"] == "anything-not-matching-the-evidence-ref@acme.example"


def test_the_audit_record_names_the_duration_provider_and_catalog_version():
    """The audit record is keyed on ``duration_provider``/``duration_catalog_
    version`` now, not on an AWS-shaped ``reference_permission``/
    ``reference_account_id`` pair -- there is no AWS account behind a GitHub
    role any more, so those fields must be gone entirely, not merely renamed."""
    from src.github_jit.authority import _evaluate, _versions

    inputs = _Inputs(duration_catalog=SimpleNamespace(value=_catalog(), version=6))
    evaluation = _evaluate(
        inputs,
        actor_id=ACTOR,
        requester_slack_user_id=None,
        email=REQUESTER,
        repository_id=REPO_ID,
        role="write",
        requested_duration_hours=None,
    )
    assert evaluation["duration_provider"] == "github"
    assert evaluation["duration_catalog_version"] == 6
    assert "reference_permission" not in evaluation and "reference_account_id" not in evaluation
    assert _versions(inputs)["duration_catalog"] == "6"


# ---------------------------------------------------------------------------
# 2. Automatic approval is COMPUTED inside the authority
# ---------------------------------------------------------------------------


class TestAutomaticApproval:
    def test_the_toggle_the_authority_read_decides(self, harness):
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(auto_approve=True),
            replay_store=harness.replay,
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.evaluation["approval_mode"] == "global"
        assert record.evaluation["requires_human"] is False

    def test_a_require_approval_rule_defeats_the_toggle(self, harness):
        """The RULE FLOOR, end to end through the authority."""
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="admin",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=harness.inputs(
                ruleset=_ruleset([_rule("r_gh_ra", action="require_approval")]),
                auto_approve=True,
            ),
            replay_store=harness.replay,
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.evaluation["approval_mode"] == "manual"
        assert record.evaluation["requires_human"] is True

    def test_the_approved_duration_is_stamped_and_clamped(self, harness):
        from src.github_jit.authority import create_request

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            # The default catalog's "write" ceiling is 12h -- see _catalog().
            inputs=harness.inputs(auto_approve=True),
            replay_store=harness.replay,
            now=NOW,
            requester_email=REQUESTER,
        )
        assert record.evaluation["approved_duration_hours"] == 4


class TestMcpManualFloor:
    """The MCP floor, applied inside ``_evaluate`` at all three call sites."""

    def _create(self, harness, *, actor_id, slack_id=None, inputs=None, intent_id=None):
        from src.github_jit.authority import create_request

        return create_request(
            store=harness.store,
            verified_actor_id=actor_id,
            identity=_identity(actor_id),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=inputs if inputs is not None else harness.inputs(auto_approve=True),
            replay_store=harness.replay,
            now=NOW,
            requester_email=REQUESTER,
            requester_slack_user_id=slack_id,
            intent_id=intent_id,
        )

    def _decision_rows(self, harness, intent_id):
        return harness.store.read_evidence(intent_id, "decision")

    def test_an_mcp_intent_is_created_manual_with_auto_approve_on(self, harness):
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER))
        assert record.evaluation["requires_human"] is True
        assert record.evaluation["approval_mode"] == "manual"
        assert record.evaluation["approval_floor"] == "mcp"
        assert self._decision_rows(harness, record.intent.intent_id) is None

    def test_a_require_approval_rule_records_no_floor(self, harness):
        inputs = harness.inputs(ruleset=_ruleset([_rule("r_ra", action="require_approval")]), auto_approve=True)
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), inputs=inputs)
        assert record.evaluation["requires_human"] is True
        assert "approval_floor" not in record.evaluation

    def test_an_approvers_mcp_request_auto_approves(self, harness):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=inputs)
        assert record.evaluation["requires_human"] is False
        assert record.evaluation["approval_mode"] == "global"
        assert record.evaluation["approval_floor"] == "skipped_approver"
        decision = self._decision_rows(harness, record.intent.intent_id)
        assert decision is not None and decision["approver_id"] == "authority:auto"

    def test_a_non_approvers_mcp_request_goes_to_approval(self, harness):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_OTHER", inputs=inputs)
        assert record.evaluation["requires_human"] is True
        assert record.evaluation["approval_floor"] == "mcp"

    def test_an_approver_under_require_approval_still_needs_approval(self, harness):
        inputs = harness.inputs(ruleset=_ruleset([_rule("r_ra", action="require_approval")]), auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=inputs)
        assert record.evaluation["requires_human"] is True
        assert "approval_floor" not in record.evaluation

    @pytest.mark.parametrize("requester_id", ["U_ALEX", " U_ALEX ", "u_alex"])
    def test_a_stripped_or_case_different_slack_id_still_matches_the_admin_entry(self, harness, requester_id):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id=requester_id, inputs=inputs)
        assert record.evaluation["approval_floor"] == "skipped_approver"

    @pytest.mark.parametrize("requester_id", ["U_DUD", "U_ALEX2", "", "   "])
    def test_normalising_the_slack_id_never_widens_who_is_an_approver(self, harness, requester_id):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id=requester_id, inputs=inputs)
        assert record.evaluation["approval_floor"] == "mcp"

    def test_a_padded_admin_entry_matches_a_clean_slack_id(self, harness):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({" U_ALEX "})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=inputs)
        assert record.evaluation["approval_floor"] == "skipped_approver"

    def test_an_unknown_requester_slack_id_fails_closed_to_the_floor(self, harness):
        inputs = harness.inputs(auto_approve=True)
        inputs.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id=None, inputs=inputs)
        assert record.evaluation["requires_human"] is True
        assert record.evaluation["approval_floor"] == "mcp"

    def test_a_web_intent_still_auto_approves(self, harness):
        record = self._create(harness, actor_id=web_actor_id(REQUESTER))
        assert record.evaluation["requires_human"] is False
        assert "approval_floor" not in record.evaluation
        decision = self._decision_rows(harness, record.intent.intent_id)
        assert decision is not None and decision["approver_id"] == "authority:auto"

    def test_the_evaluation_always_carries_the_requester_slack_id(self, harness):
        record = self._create(harness, actor_id=web_actor_id(REQUESTER), slack_id="U_X")
        assert record.evaluation["requester_slack_user_id"] == "U_X"

    def test_an_approver_removed_before_execution_is_routing_tightened(self, harness):
        from src.github_jit.authority import reevaluate_before_execution

        approvers = harness.inputs(auto_approve=True)
        approvers.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=approvers)
        assert record.evaluation["approval_floor"] == "skipped_approver"

        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(auto_approve=True),  # approver_slack_ids now empty
            now=NOW,
        )
        assert verdict.outcome == "requires_reapproval"
        assert verdict.reason == "routing_tightened"

    def test_a_still_listed_approver_proceeds_at_execution(self, harness):
        """The exemption is carried through the execution re-check: a regression that read the wrong
        key would send every approver's MCP request back to manual approval."""
        from src.github_jit.authority import reevaluate_before_execution

        approvers = harness.inputs(auto_approve=True)
        approvers.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=approvers)
        assert record.evaluation["approval_floor"] == "skipped_approver"

        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=approvers,
            now=NOW,
        )
        assert verdict.outcome == "proceed"
        assert verdict.reason is None

    def test_the_approval_recheck_exempts_a_listed_approver_and_tightens_when_unlisted(self, harness):
        from src.github_jit.authority import GitHubRequestPolicy

        approvers = harness.inputs(auto_approve=True)
        approvers.approver_slack_ids = frozenset({"U_ALEX"})
        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER), slack_id="U_ALEX", inputs=approvers)
        assert record.evaluation["approval_floor"] == "skipped_approver"

        listed = GitHubRequestPolicy(store=harness.store, inputs=approvers)
        authorized, detail = listed.authorize_request(record.intent)
        assert authorized is True
        assert detail["requires_human"] is False

        emptied = GitHubRequestPolicy(store=harness.store, inputs=harness.inputs(auto_approve=True))
        authorized, detail = emptied.authorize_request(record.intent)
        assert authorized is True
        assert detail["requires_human"] is True

    @pytest.mark.parametrize("lookalike", ["U_\u0131", "\u017f_ALEX", "U_DUD\u0131"])
    def test_non_ascii_lookalikes_never_match_an_ascii_approver(self, lookalike):
        """Unicode upper() maps dotless i and long s onto ASCII I and S; the match must stay ASCII-only."""
        from src.github_jit.authority import _is_listed_approver

        assert lookalike.upper().isascii(), "the fixture must actually fold to ASCII under upper()"
        ascii_twin = lookalike.upper()
        assert _is_listed_approver(lookalike, {ascii_twin}) is False
        assert _is_listed_approver(ascii_twin, {lookalike}) is False

    def test_the_approval_recheck_applies_the_floor(self, harness):
        from src.github_jit.authority import GitHubRequestPolicy

        record = self._create(harness, actor_id=mcp_actor_id(REQUESTER))
        policy = GitHubRequestPolicy(store=harness.store, inputs=harness.inputs(auto_approve=True))
        authorized, detail = policy.authorize_request(record.intent)
        assert authorized is True
        assert detail["requires_human"] is True

    def test_execution_reevaluation_applies_the_floor_from_the_intent_actor(self, harness):
        from src.github_jit.authority import reevaluate_before_execution

        intent = _intent(actor_id=mcp_actor_id(REQUESTER))
        harness.store.save_intent(intent, now=NOW)
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=intent,
            approved_duration_hours=4,
            stored_evaluation={"requester_email": REQUESTER, "requires_human": False},
            inputs=harness.inputs(auto_approve=True),
            now=NOW,
        )
        assert verdict.outcome == "requires_reapproval"
        assert verdict.reason == "routing_tightened"


# ---------------------------------------------------------------------------
# 3. Approval binds -- eligibility is re-checked, fields cannot be swapped
# ---------------------------------------------------------------------------


class TestApprovalBinding:
    def test_an_approval_on_a_denied_request_is_refused(self, harness):
        """THE HOLE TASK 8 LEFT. Its dispatch verified WHO clicked, never
        whether the request was eligible. An admin clicking approve on a
        request the ruleset denies must be refused.

        Since Task 2, ``create_request`` itself refuses a deny before any
        write -- so this case is no longer "created ineligible", it is "became
        ineligible after creation" (the ruleset tightened between submission
        and the approve click). Seed the intent and its evaluation directly to
        model that."""
        from src.github_jit.authority import GitHubRequestPolicy

        harness.store.save_intent(_intent(), now=NOW)
        harness.store.save_evidence(
            INTENT_ID,
            evidence_id="evaluation",
            payload={"requester_email": REQUESTER, "rule_action": "allow", "requires_human": True},
            now=NOW,
        )
        policy = GitHubRequestPolicy(
            store=harness.store, inputs=harness.inputs(ruleset=_ruleset([], default_action="deny"))
        )
        authorized, detail = policy.authorize_request(_intent())
        assert authorized is False
        assert detail["reason"] == "ineligible_request"

    def test_an_eligible_request_authorizes_and_reports_its_approved_hours(self, harness):
        from src.github_jit.authority import GitHubRequestPolicy, create_request

        inputs = harness.inputs()
        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=inputs,
            now=NOW,
            requester_email=REQUESTER,
        )
        policy = GitHubRequestPolicy(store=harness.store, inputs=inputs)
        authorized, detail = policy.authorize_request(record.intent)
        assert authorized is True
        assert detail["approved_duration_hours"] == 4
        assert detail["policy_versions"]["ruleset"] == "8"

    def test_a_user_scoped_rule_that_allowed_at_creation_still_allows_at_approval(self, harness):
        """THE REQUESTER'S EMAIL MUST SURVIVE CREATION.

        ``GrantIntent`` carries no email, so an approval-time re-check that
        re-evaluated with an empty one would match no ``principal.users``
        rule -- every user-scoped allow would pass creation and then report
        ``ineligible_request`` at approval. Every other test here uses
        ``everyone: True``, which cannot see that: this one is the reason the
        email is stamped onto the evaluation row.
        """
        from src.github_jit.authority import GitHubRequestPolicy, create_request

        rule = _rule("r_gh_user", action="allow")
        rule["principal"] = {"users": ["dana@acme.example"], "groups": []}
        inputs = harness.inputs(ruleset=_ruleset([rule]))

        record = create_request(
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            inputs=inputs,
            requester_email="dana@acme.example",
            now=NOW,
        )
        assert record.evaluation["rule_id"] == "r_gh_user"

        policy = GitHubRequestPolicy(store=harness.store, inputs=inputs)
        authorized, detail = policy.authorize_request(record.intent)
        assert authorized is True, "the approval-time re-check lost the requester's identity"
        assert detail["rule_id"] == "r_gh_user"

    def test_success_reports_requires_human(self, harness):
        from src.github_jit.authority import GitHubRequestPolicy

        harness.store.save_intent(_intent(), now=NOW)
        harness.store.save_evidence(
            INTENT_ID, evidence_id="evaluation", payload={"requester_email": REQUESTER}, now=NOW
        )
        authorized, detail = GitHubRequestPolicy(store=harness.store, inputs=harness.inputs()).authorize_request(
            _intent()
        )
        assert authorized is True
        assert detail["requires_human"] is True

    @pytest.mark.parametrize(
        ("reason", "classification"),
        [
            ("ineligible_request", "terminal"),
            ("requester_inactive", "terminal"),
            ("duration_above_maximum", "configuration"),
            ("invalid_duration", "configuration"),
            ("duration_catalog_unconfigured", "configuration"),
            ("duration_catalog_invalid", "configuration"),
            ("unknown_role", "configuration"),
        ],
    )
    def test_refusals_carry_their_classification(self, harness, reason, classification):
        from src.github_jit.authority import GitHubRequestPolicy
        from src.github_jit.policy import PolicyBlocked

        def _raise(**_):
            raise PolicyBlocked(reason, "x")

        harness.store.save_evidence(INTENT_ID, evidence_id="evaluation", payload={}, now=NOW)
        _, detail = GitHubRequestPolicy(store=harness.store, load_inputs=_raise).authorize_request(_intent())
        assert detail == {"reason": reason, "classification": classification}

    def test_a_duration_above_maximum_after_a_catalog_edit_does_not_cancel(self, harness):
        """The concrete scenario T10-R1 names: SUBMIT must refuse WITHOUT
        writing a cancellation when the re-check's own duration_above_maximum
        can only mean the catalog shrank since creation -- an operator
        problem, not grounds to cancel a live, previously-valid request."""
        from src.github_jit.authority import GitHubRequestPolicy
        from src.github_jit.policy import PolicyBlocked

        def _raise(**_):
            raise PolicyBlocked("duration_above_maximum", "the catalog's maximum shrank below the stored request")

        harness.store.save_evidence(INTENT_ID, evidence_id="evaluation", payload={}, now=NOW)
        authorized, detail = GitHubRequestPolicy(store=harness.store, load_inputs=_raise).authorize_request(_intent())
        assert authorized is False
        assert detail["classification"] == "configuration"

    def test_the_terminal_set_is_derived_from_the_cancellation_map(self):
        """ "One explicit mapping": TERMINAL_SUBMIT_REASONS must not be a
        second hand-maintained list that can drift from
        SUBMIT_CANCELLATION_REASON -- it is DERIVED from it, and every value
        in the cancellation map must be a real member of CANCELLATION_REASONS
        (the vocabulary a boundary Put is allowed to write)."""
        from src.github_jit.authority import SUBMIT_CANCELLATION_REASON, TERMINAL_SUBMIT_REASONS
        from src.github_jit.cancellation_reasons import CANCELLATION_REASONS

        assert TERMINAL_SUBMIT_REASONS == frozenset(SUBMIT_CANCELLATION_REASON)
        assert set(SUBMIT_CANCELLATION_REASON.values()) <= CANCELLATION_REASONS

    def test_every_known_policy_blocked_reason_is_classified(self):
        """A SCAN, not a hand-copied list: every ``PolicyBlocked("..."`` and
        ``DurationCatalogBlocked("..."`` reason literal actually raised under
        ``src/github_jit/`` and ``src/core/duration_catalog.py`` must be
        classified -- either TERMINAL or in the module's own
        KNOWN_CONFIGURATION_REASONS allow-list -- so a new reason added to
        the source without updating the classifier is caught here, not
        discovered later as a silent "defaults to configuration" surprise.

        ``reconcile.py``'s ``cleanup_status_unknown`` / ``cleanup_status_stale``
        / ``cleanup_overdue`` are excluded on purpose: they are raised by
        ``assert_cleanup_healthy``, a DIFFERENT call path (the reconciliation
        sweep's grant gate) that never reaches
        ``GitHubRequestPolicy.authorize_request``'s ``load_inputs``/``_evaluate``
        chain, so classifying them here would say something false about what
        this classifier actually sees.
        """
        import re
        from pathlib import Path

        from src.github_jit.authority import KNOWN_CONFIGURATION_REASONS, TERMINAL_SUBMIT_REASONS

        repo_root = Path(__file__).resolve().parents[2]
        scanned_files = [
            *sorted((repo_root / "src" / "github_jit").glob("*.py")),
            repo_root / "src" / "core" / "duration_catalog.py",
        ]
        excluded_files = {repo_root / "src" / "github_jit" / "reconcile.py"}
        pattern = re.compile(r"(?:PolicyBlocked|DurationCatalogBlocked)\(\s*\n?\s*\"([a-z_]+)\"")

        found_reasons: set[str] = set()
        for path in scanned_files:
            if path in excluded_files:
                continue
            found_reasons.update(pattern.findall(path.read_text()))

        assert found_reasons, "the scan found nothing -- it is no longer looking at the right files"
        classified = TERMINAL_SUBMIT_REASONS | KNOWN_CONFIGURATION_REASONS
        unclassified = found_reasons - classified
        assert not unclassified, f"reason(s) raised in source but not classified: {sorted(unclassified)}"

    def test_a_missing_protected_baseline_is_a_configuration_refusal_not_an_exception(self, harness):
        from src.github_jit.authority import GitHubRequestPolicy
        from src.security.policy_authority import BaselineMissing

        def _raise(**_):
            raise BaselineMissing("ruleset")

        harness.store.save_evidence(INTENT_ID, evidence_id="evaluation", payload={}, now=NOW)
        authorized, detail = GitHubRequestPolicy(store=harness.store, load_inputs=_raise).authorize_request(_intent())
        assert authorized is False
        assert detail == {"reason": "baseline_missing", "classification": "configuration"}


# ---------------------------------------------------------------------------
# 4. Re-evaluation between approval and execution
# ---------------------------------------------------------------------------


class TestReevaluationBeforeExecution:
    def _approved(self, harness, inputs, *, hours=4):
        from src.github_jit.authority import create_request

        return create_request(
            replay_store=harness.replay,
            store=harness.store,
            verified_actor_id=ACTOR,
            identity=_identity(),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=hours,
            justification="investigating incident 4821",
            inputs=inputs,
            now=NOW,
            requester_email=REQUESTER,
        )

    @pytest.mark.parametrize("workflow", [True, False])
    def test_guardrails_preempt_auto_approval(self, harness, monkeypatch, workflow):
        from src.core.workflows import WorkflowDecision
        from src.github_jit import authority

        decision = WorkflowDecision(workflow_id="wf_123", name="sample", duration_hours=1) if workflow else None
        monkeypatch.setattr(authority, "github_workflow_decision", lambda **kwargs: decision)
        monkeypatch.setenv("RISK_APPROVALS", '{"accounts":["' + REPO_ID + '"]}')
        record = self._approved(harness, harness.inputs(auto_approve=True))
        assert record.evaluation["approval_mode"] == "manual"
        assert record.evaluation["requires_human"] is True
        assert record.evaluation["workflow_id"] is None

    def test_new_guardrail_requires_reapproval(self, harness, monkeypatch):
        from src.github_jit.authority import reevaluate_before_execution

        inputs = harness.inputs(auto_approve=True)
        record = self._approved(harness, inputs)
        monkeypatch.setenv("RISK_APPROVALS", '{"permissions":["Wr*"]}')
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=inputs,
            now=NOW,
        )
        assert verdict.outcome == "requires_reapproval"

    def test_an_unchanged_policy_re_evaluates_clean(self, harness):
        from src.github_jit.authority import reevaluate_before_execution

        inputs = harness.inputs()
        record = self._approved(harness, inputs)
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=inputs,
            now=NOW,
        )
        assert verdict.outcome == "proceed"
        assert verdict.approved_duration_hours == 4

    def test_eligibility_lost_since_approval_denies(self, harness):
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs())
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(ruleset=_ruleset([], default_action="deny")),
            now=NOW,
        )
        assert verdict.outcome == "deny"
        assert verdict.reason == "eligibility_revoked"

    def test_routing_tightened_to_manual_requires_reapproval(self, harness):
        """An auto-approved request whose rule became require_approval must
        NOT execute on the strength of the automatic decision."""
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs(auto_approve=True))
        assert record.evaluation["approval_mode"] == "global"

        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(
                ruleset=_ruleset([_rule("r_gh_ra", action="require_approval")]),
                auto_approve=True,
            ),
            now=NOW,
        )
        assert verdict.outcome == "requires_reapproval"
        assert verdict.reason == "routing_tightened"

        # AND THE INTENT IS CANCELLED, which is the half that needs stating.
        # The DECISION# key is action-agnostic and the automatic approval
        # already consumed it, so a human clicking approve on THIS intent
        # would REPLAY that approval rather than re-decide it -- re-approval
        # of the same intent is structurally impossible. Leaving it
        # uncancelled would strand it: neither executable nor decidable. So
        # re-approval means a NEW intent, and this one is closed.
        with pytest.raises(IntentCancelled):
            harness.store.claim_intent_for_execution(record.intent.intent_id, worker_id="w1", now=NOW)

    def test_a_ceiling_that_fell_below_the_approved_limit_denies(self, harness):
        """A MATERIAL duration change. The brief: "deny or require
        re-approval when material eligibility/routing/DURATION changes."

        Executing at two hours something a human approved at eight is
        executing a different grant than the one approved -- so it denies and
        the requester resubmits within the new limit. It deliberately does NOT
        silently shorten: AWS's own min() at maybe_schedule_revocation is
        labelled defence-in-depth against a hand-edited row, not a designed
        re-evaluation path, so it is not the parity argument here.
        """
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs(), hours=8)
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=8,
            stored_evaluation=record.evaluation,
            # write_default must be <= write_maximum or the document itself
            # is invalid (duration_catalog_invalid), not the ceiling under test.
            inputs=harness.inputs(
                duration_catalog=SimpleNamespace(value=_catalog(write_default=2, write_maximum=2), version=1)
            ),
            now=NOW,
        )
        assert verdict.outcome == "deny"
        assert verdict.reason == "duration_above_maximum"

    def test_a_ceiling_that_shrank_but_still_covers_the_approval_proceeds(self, harness):
        """The case that proves a shrink is not blanket-denied. 12 -> 6 with
        four hours approved is still four hours of approved access."""
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs(), hours=4)
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(
                duration_catalog=SimpleNamespace(value=_catalog(write_default=4, write_maximum=6), version=1)
            ),
            now=NOW,
        )
        assert verdict.outcome == "proceed"
        assert verdict.approved_duration_hours == 4

    def test_a_denied_reevaluation_becomes_a_cancellation(self, harness):
        """Denied is TERMINAL (design section 6). Without the cancellation a
        retried worker could re-run against restored policy and proceed --
        the denial would have been advisory."""
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs())
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(ruleset=_ruleset([], default_action="deny")),
            now=NOW,
        )
        assert verdict.outcome == "deny"
        with pytest.raises(IntentCancelled):
            harness.store.claim_intent_for_execution(record.intent.intent_id, worker_id="w1", now=NOW)

    def test_a_grown_ceiling_NEVER_extends_the_approved_limit(self, harness):
        """THE REQUIREMENT, stated as its own test: "NEVER extend the original
        approved limit". An administrator raising the catalog ceiling after
        approval must not silently lengthen a grant a human approved at four
        hours."""
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs(), hours=4)
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=harness.inputs(
                duration_catalog=SimpleNamespace(value=_catalog(write_default=4, write_maximum=720), version=1)
            ),
            now=NOW,
        )
        assert verdict.outcome == "proceed"
        assert verdict.approved_duration_hours == 4

    def test_a_mapping_removed_since_approval_denies(self, harness):
        from src.github_jit.authority import reevaluate_before_execution

        record = self._approved(harness, harness.inputs())
        verdict = reevaluate_before_execution(
            store=harness.store,
            intent=record.intent,
            approved_duration_hours=4,
            stored_evaluation=record.evaluation,
            inputs=_Inputs(duration_catalog=None),
            now=NOW,
        )
        assert verdict.outcome == "deny"
        assert verdict.reason == "duration_catalog_unconfigured"


# ---------------------------------------------------------------------------
# 5. Cancellation intents are append-only and STOP the worker
# ---------------------------------------------------------------------------


class TestCancellationIntents:
    def _stored(self, harness):
        harness.store.save_intent(_intent(), now=NOW)
        return _intent()

    def test_a_denial_records_an_immutable_cancellation(self, harness):
        from src.github_jit.authority import CANCELLATION_EVIDENCE_ID, record_cancellation

        self._stored(harness)
        record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="denied", actor_id=APPROVER, now=NOW)

        row = harness.store.read_evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID)
        assert row["reason"] == "denied"
        assert row["actor_id"] == APPROVER

    def test_a_second_cancellation_keeps_the_first_one(self, harness):
        """One-way and idempotent: the audit must continue to say WHEN
        authority was actually withdrawn, not when the last duplicate came."""
        from src.github_jit.authority import CANCELLATION_EVIDENCE_ID, record_cancellation

        self._stored(harness)
        record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="denied", actor_id=APPROVER, now=NOW)
        record_cancellation(
            store=harness.store,
            intent_id=INTENT_ID,
            reason="withdrawn",
            actor_id=ACTOR,
            now=NOW + timedelta(hours=1),
        )
        row = harness.store.read_evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID)
        assert row["reason"] == "denied", "the FIRST cancellation stands"

    def test_withdraw_and_manual_revoke_are_cancellations_too(self, harness):
        from src.github_jit.authority import CANCELLATION_EVIDENCE_ID, record_cancellation

        for reason, intent_id in (("withdrawn", "gh_a"), ("manual_revoke", "gh_b")):
            harness.store.save_intent(_intent(intent_id=intent_id), now=NOW)
            record_cancellation(store=harness.store, intent_id=intent_id, reason=reason, actor_id=ACTOR, now=NOW)
            assert harness.store.read_evidence(intent_id, CANCELLATION_EVIDENCE_ID)["reason"] == reason

    def test_a_cancelled_intent_cannot_be_claimed_for_execution(self, harness):
        """THE POINT OF THE WHOLE MECHANISM. A boundary-written Put row must
        stop the worker, exactly as ``cancel_intent``'s UpdateItem did -- and
        it must do so ATOMICALLY, so a cancellation landing between the
        worker's read and its claim still loses."""
        from src.github_jit.authority import record_cancellation

        self._stored(harness)
        record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="denied", actor_id=APPROVER, now=NOW)

        with pytest.raises(IntentCancelled):
            harness.store.claim_intent_for_execution(INTENT_ID, worker_id="w1", now=NOW)

    def test_an_uncancelled_intent_still_claims(self, harness):
        """The guard above is only meaningful if the normal path works."""
        self._stored(harness)
        claimed = harness.store.claim_intent_for_execution(INTENT_ID, worker_id="w1", now=NOW)
        assert claimed.intent.intent_id == INTENT_ID

    def test_the_legacy_update_based_cancellation_still_stops_a_claim(self, harness):
        """Task 8's ``cancel_intent`` path is unchanged and must keep working
        -- the Put-based row is an ADDITIONAL cancellation channel for the
        Put-only boundary, not a replacement that silently disabled the
        original."""
        self._stored(harness)
        harness.store.cancel_intent(INTENT_ID, reason="denied", now=NOW)
        with pytest.raises(IntentCancelled):
            harness.store.claim_intent_for_execution(INTENT_ID, worker_id="w1", now=NOW)


NEW_CANCELLATION_REASONS = (
    "ineligible_request",
    "requester_inactive",
    "duration_invalid",
    "confirmation_expired",
    "approval_expired",
    "dispatch_expired",
    "dispatch_exhausted",
    "granting_paused",
    "cleanup_behind",
    "grant_failed",
)


def test_the_cancellation_reason_set_is_exactly_the_spec_set():
    """Spec 4.3a. An EXACT set, so a reason added without a spec change fails
    here instead of widening what may cancel an intent."""
    from src.github_jit.authority import CANCELLATION_REASONS

    assert CANCELLATION_REASONS == frozenset(
        {"denied", "withdrawn", "manual_revoke", "reevaluation_denied", "routing_tightened", *NEW_CANCELLATION_REASONS}
    )


@pytest.mark.parametrize("reason", NEW_CANCELLATION_REASONS)
def test_every_new_reason_is_accepted_by_record_cancellation(harness, reason):
    from src.github_jit.authority import record_cancellation

    harness.store.save_intent(_intent(), now=NOW)
    record_cancellation(store=harness.store, intent_id=INTENT_ID, reason=reason, actor_id="authority", now=NOW)

    assert harness.store.read_evidence(INTENT_ID, "cancellation")["reason"] == reason


@pytest.mark.parametrize("reason", NEW_CANCELLATION_REASONS)
def test_every_new_reason_is_accepted_by_the_boundary_helper(reason):
    from src.github_jit.authority import cancellation_payload

    assert cancellation_payload(reason, actor_id="U0APPROVER") == {"reason": reason, "actor_id": "U0APPROVER"}


def test_an_unknown_reason_is_refused_by_both_paths(harness):
    from src.github_jit.authority import AuthorityRefused, cancellation_payload, record_cancellation

    with pytest.raises(AuthorityRefused) as helper:
        cancellation_payload("because", actor_id="x")
    assert helper.value.reason == "unknown_cancellation_reason"

    harness.store.save_intent(_intent(), now=NOW)
    with pytest.raises(AuthorityRefused):
        record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="because", actor_id="x", now=NOW)
    assert harness.store.read_evidence(INTENT_ID, "cancellation") is None


# ---------------------------------------------------------------------------
# resolve_installation: per-org document and allow-list (no bare-document fallback)
# ---------------------------------------------------------------------------

_PRIMARY = "10000001"
_SECOND = "100000002"


class _KeyedPolicyStore:
    """Returns a document only for the exact key asked, unlike a fake that
    answers every key with one value (which cannot tell a per-org read from a
    legacy one)."""

    def __init__(self, documents):
        self._documents = documents
        self.reads = []

    def read(self, key):
        from src.security.policy_authority import BaselineMissing, ProtectedDocument

        self.reads.append(key)
        if key not in self._documents:
            raise BaselineMissing(f"no document {key}")
        return ProtectedDocument(key=key, value=self._documents[key], version=1, updated_at=None, updated_by="admin")


def test_the_installation_document_key_is_per_org():
    from src.github_jit.authority import INSTALLATION_DOCUMENT_PREFIX, installation_document_key

    assert INSTALLATION_DOCUMENT_PREFIX == "github_installation#"
    assert installation_document_key(_PRIMARY) == "github_installation#10000001"


def test_the_bare_legacy_document_is_never_read():
    from src.github_jit.authority import AuthorityRefused, resolve_installation

    store = _KeyedPolicyStore({"github_installation": {"organization_id": _PRIMARY, "installation_id": "999"}})
    with pytest.raises(AuthorityRefused) as refused:
        resolve_installation(store, organization_id=_PRIMARY, configured_organizations=[_PRIMARY, _SECOND])
    assert refused.value.reason == "installation_unconfigured"
    assert "github_installation" not in store.reads
    assert store.reads == ["github_installation#10000001"]


def test_a_policy_authority_error_reading_the_per_org_document_is_unconfigured():
    from src.github_jit.authority import AuthorityRefused, resolve_installation
    from src.security.policy_authority import PolicyAuthorityError

    class _Broken:
        def read(self, key):
            raise PolicyAuthorityError("boom")

    with pytest.raises(AuthorityRefused) as refused:
        resolve_installation(_Broken(), organization_id=_PRIMARY, configured_organizations=[_PRIMARY])
    assert refused.value.reason == "installation_unconfigured"


def test_resolve_installations_reason_set_is_exactly_the_dispatch_allowlist():
    import ast
    import inspect

    from src.github_jit import authority
    from src.github_jit.reconcile import _DISPATCH_CONFIGURATION_REFUSAL_REASONS

    tree = ast.parse(inspect.getsource(authority.resolve_installation).lstrip())
    reasons = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "AuthorityRefused"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    }
    assert reasons == set(_DISPATCH_CONFIGURATION_REFUSAL_REASONS)


def test_a_per_org_document_naming_another_org_is_a_mismatch():
    from src.github_jit.authority import AuthorityRefused, resolve_installation

    store = _KeyedPolicyStore({"github_installation#10000001": {"organization_id": _SECOND, "installation_id": "111"}})
    with pytest.raises(AuthorityRefused) as refused:
        resolve_installation(store, organization_id=_PRIMARY, configured_organizations=[_PRIMARY, _SECOND])
    assert refused.value.reason == "installation_organization_mismatch"


def test_neither_document_or_an_empty_installation_id_is_unconfigured():
    from src.github_jit.authority import AuthorityRefused, resolve_installation

    for documents in (
        {},
        {"github_installation#10000001": {"organization_id": _PRIMARY, "installation_id": ""}},
    ):
        with pytest.raises(AuthorityRefused) as refused:
            resolve_installation(
                _KeyedPolicyStore(documents), organization_id=_PRIMARY, configured_organizations=[_PRIMARY]
            )
        assert refused.value.reason == "installation_unconfigured"


def test_an_org_outside_the_configured_list_refuses_before_any_read():
    from src.github_jit.authority import AuthorityRefused, resolve_installation

    class _Explodes:
        def read(self, key):
            raise AssertionError("must not read")

    with pytest.raises(AuthorityRefused) as refused:
        resolve_installation(_Explodes(), organization_id=_SECOND, configured_organizations=[_PRIMARY])
    assert refused.value.reason == "organization_not_configured"


class _ReadSpy:
    def __init__(self):
        self.reads = []

    def read(self, key):
        self.reads.append(key)
        raise AssertionError("must not read")


@pytest.mark.parametrize("allow_list", ["10000001", b"10000001"])
def test_a_string_allow_list_is_rejected_not_substring_matched(allow_list):
    from src.github_jit.authority import resolve_installation

    store = _ReadSpy()
    with pytest.raises(TypeError):
        resolve_installation(store, organization_id="6262", configured_organizations=allow_list)
    assert store.reads == []


def test_a_tuple_allow_list_is_unchanged():
    from src.github_jit.authority import resolve_installation

    store = _KeyedPolicyStore({"github_installation#10000001": {"organization_id": _PRIMARY, "installation_id": "111"}})
    assert resolve_installation(store, organization_id=_PRIMARY, configured_organizations=(_PRIMARY,)) == "111"


def test_an_empty_organization_id_is_not_configured():
    from src.github_jit.authority import AuthorityRefused, resolve_installation

    store = _ReadSpy()
    with pytest.raises(AuthorityRefused) as refused:
        resolve_installation(store, organization_id="", configured_organizations=(_PRIMARY,))
    assert refused.value.reason == "organization_not_configured"
    assert store.reads == []
