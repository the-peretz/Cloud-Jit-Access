"""GitHub policy parity: the EXISTING AWS semantics, applied to repositories.

WHAT THIS MODULE IS NOT. It is not a second policy engine. Every eligibility
answer here comes from ``src.core.policies.evaluate_ruleset`` and every
routing answer from ``src.core.workflows.evaluate`` -- the same functions the
AWS path calls, called with a GitHub-shaped request. The tests below
deliberately feed REAL ruleset documents (including Task 2's live v8 export)
and REAL workflow rows to those real functions; nothing here patches an
evaluator, because a test that patches the thing under test proves only that
the patch works.

THE REPOSITORY -> ACCOUNT DIMENSION. The ruleset's four selectors are
providers / accounts / permissions / principal. A GitHub rule selects on
``provider="github"``, ``account_id=<immutable repository node id>``,
``permission=<one of the five github roles>``. The account dimension is the
engine's "target container within a provider", and a repository is exactly
that for GitHub. The repository's immutable ID is used, never its name: a
repository rename must not silently move it out from under a deny rule.
Design section 2 forbids pretending repositories are AWS accounts in
USER-FACING LABELS; it explicitly requires "explicit GitHub selectors with
equivalent approved semantics" in the rules themselves, which is what this
is.

THE DURATION CEILING NOW COMES FROM THE PROTECTED PROVIDER CATALOG. Each
GitHub role's ceiling is read from the protected ``duration_catalog#github``
row through ``src.core.duration_catalog``, which owns the schema and the
resolution. ``TestDurationPolicyFromTheCatalog`` below pins only the contract
``resolve_duration_policy`` promises callers -- every refusal arrives as
``PolicyBlocked`` with the core's stable reason; the schema itself (missing
roles, bad hours, decimal ceilings, and so on) is covered exhaustively in
``tests/core/test_duration_catalog.py``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws
from src.github_jit.policy import DurationPolicy, PolicyBlocked, resolve_duration_policy
from src.security.policy_authority import PolicyAuthorityStore

AUTHORITY_TABLE = "test-policy-authority"
REPO_ID = "R_kgDOAbCdEf"
ORG_ID = "O_kgDOAcmeSec"

LIVE_INVENTORY_PATH = (
    Path(__file__).resolve().parents[2]
    / ".superpowers"
    / "sdd"
    / "2026-09-05-github-jit-access"
    / "task-2-live-inventory.json"
)


@pytest.fixture(scope="session")
def live_inventory():
    """Task 2's reviewed live-state artifact, loaded lazily on demand.

    Produced by Task 2's live export and gitignored (``.gitignore:23``), so
    it exists only where that export was run -- not by default in a fresh
    checkout or in CI. This is NOT a fixture in the input-data sense -- it
    is the real exported document, and the three tests that consume it are
    live-state pins, not input-style tests. We do not commit it or an
    excerpt: doing so would convert those pins into a checked-in literal
    asserting itself (starkly, ``[] == []`` -- a test that can never fail).
    Skip visibly instead of faking presence.
    """
    if not LIVE_INVENTORY_PATH.exists():
        pytest.skip("live inventory artifact not present (gitignored, Task 2)")
    return json.loads(LIVE_INVENTORY_PATH.read_text())


@pytest.fixture
def protected_store():
    """A protected store seeded EXACTLY as production is after Task 8.

    Two documents, ``admin_users`` and ``admin_emails``. Used by the tests
    below that exercise ``load_policy_inputs`` end to end (the live-group-set
    and offboarding classes), which need a real ``PolicyAuthorityStore`` to
    seed a ruleset/workflows/auto_approve document into.
    """
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")
        store.put("admin_users", ["U0EXAMPLE01"], expected_version=None, updated_by="seed", now=datetime.now(UTC))
        store.put(
            "admin_emails",
            ["alice@example.test"],
            expected_version=None,
            updated_by="seed",
            now=datetime.now(UTC),
        )
        yield store


def _seed_github_inputs(store, *, ruleset, workflows=None, auto_approve=False):
    """Seed the PROTECTED documents ``load_policy_inputs`` now reads.

    BLOCKER 1 MOVED THE SOURCE, NOT THE SEMANTICS. These tests used to patch
    ``core.policies.get_ruleset`` -- the PUBLIC reader -- because that is where
    the GitHub loader read from. It now reads ``PolicyAuthorityStore``, so the
    document has to be seeded there instead of patched into the public seam.

    The AWS half of the parity tests below still patches the public reader, and
    that asymmetry is CORRECT rather than an oversight: the AWS path genuinely
    still reads the public table, and the point of those tests is that the two
    paths agree on the same DOCUMENT, not that they share a table.

    ``put`` with an explicit expected_version so a test can re-seed.
    """
    from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY

    now = datetime.now(UTC)
    for key, value in (
        (RULESET_KEY, ruleset),
        (WORKFLOWS_KEY, list(workflows or [])),
        (AUTO_APPROVE_KEY, bool(auto_approve)),
    ):
        existing = store.read_optional(key)
        store.put(
            key, value, expected_version=None if existing is None else existing.version, updated_by="seed", now=now
        )


def _ruleset(rules, *, default_action="deny", version=8):
    return {"policy_id": "ruleset", "version": version, "default_action": default_action, "rules": rules}


def _rule(rule_id, *, action, providers, accounts, permissions, principal=None, enabled=True):
    return {
        "rule_id": rule_id,
        "action": action,
        "enabled": enabled,
        "providers": providers,
        "accounts": accounts,
        "permissions": permissions,
        "principal": principal or {"everyone": True},
    }


# ---------------------------------------------------------------------------
# 1. The role mapping -- missing, mismatched, ambiguous, indefinite
# ---------------------------------------------------------------------------


class TestDurationPolicyFromTheCatalog:
    """``resolve_duration_policy`` is a thin wrapper: the schema lives in
    ``src.core.duration_catalog``. What is pinned HERE is the contract callers
    rely on -- every refusal arrives as ``PolicyBlocked`` with the core reason."""

    def _catalog(self, version=5):
        return SimpleNamespace(
            value={
                "read": {"maximum_hours": 12, "default_hours": 8},
                "triage": {"maximum_hours": 12, "default_hours": 8},
                "write": {"maximum_hours": 12, "default_hours": 4},
                "maintain": {"maximum_hours": 8, "default_hours": 2},
                "admin": {"maximum_hours": 4, "default_hours": 1},
            },
            version=version,
        )

    def test_resolves_ceiling_default_provider_and_version(self):
        policy = resolve_duration_policy(role="admin", catalog_document=self._catalog(version=9))
        assert (policy.maximum_hours, policy.default_hours) == (4, 1)
        assert policy.provider == "github"
        assert policy.catalog_version == 9

    def test_an_absent_catalog_blocks_with_a_stable_reason(self):
        with pytest.raises(PolicyBlocked, match="no duration catalog") as raised:
            resolve_duration_policy(role="read", catalog_document=None)
        assert raised.value.reason == "duration_catalog_unconfigured"

    def test_an_unknown_role_blocks(self):
        with pytest.raises(PolicyBlocked) as raised:
            resolve_duration_policy(role="owner", catalog_document=self._catalog())
        assert raised.value.reason == "unknown_role"

    def test_an_invalid_stored_catalog_blocks_rather_than_degrading(self):
        broken = self._catalog()
        broken.value["read"] = {"maximum_hours": 2, "default_hours": 3}
        with pytest.raises(PolicyBlocked) as raised:
            resolve_duration_policy(role="write", catalog_document=broken)
        assert raised.value.reason == "duration_catalog_invalid"

    def test_the_policy_type_is_the_core_dataclass(self):
        from src.core.duration_catalog import DurationPolicy as CoreDurationPolicy

        assert DurationPolicy is CoreDurationPolicy

    def test_the_old_mapping_key_is_gone(self):
        from src.github_jit import policy

        assert not hasattr(policy, "GITHUB_ROLE_MAPPING_KEY")


# ---------------------------------------------------------------------------
# 2. Requested duration -- rejected above the ceiling, at REQUEST time
# ---------------------------------------------------------------------------


class TestRequestedDurationParity:
    """AWS is two-stage: ``revocation.effective_duration_hours`` REJECTS a
    request above the catalog maximum at submission, and the ladder's
    ``min()`` CLAMPS at approval. GitHub mirrors both, in that order."""

    def test_a_request_above_the_ceiling_is_rejected_not_silently_clamped(self):
        from src.github_jit.policy import validate_requested_duration

        policy = DurationPolicy(
            maximum_hours=12,
            default_hours=12,
            provider="github",
            catalog_version=3,
        )
        with pytest.raises(PolicyBlocked) as excinfo:
            validate_requested_duration(13, policy)
        assert excinfo.value.reason == "duration_above_maximum"
        assert "12" in excinfo.value.message, "the message must name the maximum, as the AWS path's does"

    def test_a_request_at_the_ceiling_is_accepted(self):
        from src.github_jit.policy import validate_requested_duration

        policy = DurationPolicy(maximum_hours=12, default_hours=12, provider="github", catalog_version=3)
        assert validate_requested_duration(12, policy) == 12

    def test_a_zero_or_negative_duration_is_refused(self):
        from src.github_jit.policy import validate_requested_duration

        policy = DurationPolicy(maximum_hours=12, default_hours=12, provider="github", catalog_version=3)
        for bad in (0, -1):
            with pytest.raises(PolicyBlocked) as excinfo:
                validate_requested_duration(bad, policy)
            assert excinfo.value.reason == "invalid_duration"

    def test_an_absent_duration_takes_the_default(self):
        from src.github_jit.policy import validate_requested_duration

        policy = DurationPolicy(maximum_hours=12, default_hours=8, provider="github", catalog_version=3)
        assert validate_requested_duration(None, policy) == 8

    def test_the_approved_duration_is_the_minimum_of_every_ceiling(self):
        """The ladder's rule verbatim: every candidate is a CEILING, so the
        answer is the smallest present one. Never the largest -- a workflow
        naming 48 on a role capped at 8 grants 8."""
        from src.github_jit.policy import approved_duration_hours

        policy = DurationPolicy(maximum_hours=12, default_hours=12, provider="github", catalog_version=3)
        assert approved_duration_hours(requested=4, workflow_hours=8, policy=policy) == 4
        assert approved_duration_hours(requested=8, workflow_hours=4, policy=policy) == 4
        assert approved_duration_hours(requested=48, workflow_hours=48, policy=policy) == 12
        assert approved_duration_hours(requested=None, workflow_hours=None, policy=policy) == 12


# ---------------------------------------------------------------------------
# 3. Ordered eligibility -- the REAL evaluator, on GitHub-shaped requests
# ---------------------------------------------------------------------------


class TestOrderedEligibilityParity:
    def test_the_live_v8_ruleset_denies_every_github_role_by_default(self, live_inventory):
        """Task 2's finding, reproduced against the REAL exported document
        through the REAL evaluator: zero rules reach github, so every role
        lands on ``default_action: deny`` with ``rule_id: None``."""
        from src.github_jit.models import ROLE_ORDER
        from src.github_jit.policy import evaluate_github_eligibility

        live = live_inventory["ruleset_export"]
        assert live["version"] == 8
        assert live["default_action"] == "deny"

        for role in ROLE_ORDER:
            decision = evaluate_github_eligibility(
                ruleset=live,
                email="dana@acme.example",
                group_ids=set(),
                live_group_ids=set(),
                repository_id=REPO_ID,
                role=role,
            )
            assert decision.action == "deny", role
            assert decision.rule_id is None, role

    def test_a_github_rule_selecting_the_repository_wins(self):
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset(
            [_rule("r_gh", action="allow", providers=["github"], accounts=[REPO_ID], permissions=["write"])]
        )
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="write",
        )
        assert (decision.action, decision.rule_id) == ("allow", "r_gh")

    def test_a_rule_for_a_different_repository_does_not_match(self):
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset(
            [_rule("r_gh", action="allow", providers=["github"], accounts=["R_other"], permissions=["write"])]
        )
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="write",
        )
        assert (decision.action, decision.rule_id) == ("deny", None)

    def test_an_aws_rule_never_reaches_a_github_request(self):
        """The parity risk in the other direction: a broad AWS allow must not
        become a GitHub allow just because the account dimension is reused."""
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset(
            [_rule("r_aws", action="allow", providers=["aws"], accounts=["*"], permissions=["*"])],
            default_action="deny",
        )
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="admin",
        )
        assert decision.action == "deny"

    def test_document_order_decides_deny_above_allow(self):
        """FIRST match wins outright -- no most-specific-wins tiebreak. The
        example ruleset genuinely uses deny-above-wildcard-allow."""
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset(
            [
                _rule("r_deny", action="deny", providers=["github"], accounts=[REPO_ID], permissions=["*"]),
                _rule("r_allow", action="allow", providers=["github"], accounts=["*"], permissions=["*"]),
            ]
        )
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="admin",
        )
        assert (decision.action, decision.rule_id) == ("deny", "r_deny")

    def test_the_same_two_rules_reversed_allow(self):
        """The order test above is only meaningful if the reverse differs."""
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset(
            [
                _rule("r_allow", action="allow", providers=["github"], accounts=["*"], permissions=["*"]),
                _rule("r_deny", action="deny", providers=["github"], accounts=[REPO_ID], permissions=["*"]),
            ]
        )
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="admin",
        )
        assert (decision.action, decision.rule_id) == ("allow", "r_allow")

    def test_an_unresolvable_requester_matches_no_allow_rule(self):
        """``group_ids is None`` means the directory could not resolve this
        person. ``everyone: True`` must not rescue them."""
        from src.github_jit.policy import evaluate_github_eligibility

        ruleset = _ruleset([_rule("r_gh", action="allow", providers=["github"], accounts=["*"], permissions=["*"])])
        decision = evaluate_github_eligibility(
            ruleset=ruleset,
            email="ghost@acme.example",
            group_ids=None,
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="read",
        )
        assert decision.action == "deny"

    def test_a_group_scoped_github_rule_matches_only_its_group(self):
        from src.github_jit.policy import evaluate_github_eligibility

        group = "b18263f8-6794-435e-8751-83d6bf663ec8"
        ruleset = _ruleset(
            [
                _rule(
                    "r_gh_sre",
                    action="allow",
                    providers=["github"],
                    accounts=[REPO_ID],
                    permissions=["write"],
                    principal={"groups": [group], "users": []},
                )
            ]
        )
        member = evaluate_github_eligibility(
            ruleset=ruleset,
            email="dana@acme.example",
            group_ids={group},
            live_group_ids={group},
            repository_id=REPO_ID,
            role="write",
        )
        outsider = evaluate_github_eligibility(
            ruleset=ruleset,
            email="mal@acme.example",
            group_ids=set(),
            live_group_ids={group},
            repository_id=REPO_ID,
            role="write",
        )
        assert member.action == "allow"
        assert outsider.action == "deny"

    def test_a_github_request_is_never_agent_initiated(self):
        """Spec excludes agent credentials for GitHub. A rule scoped
        ``agent_initiated: true`` must therefore never match a GitHub
        request, and -- more importantly -- a DENY so scoped must not be
        relied upon to block one."""
        from src.github_jit.policy import evaluate_github_eligibility

        rule = _rule("r_agent", action="allow", providers=["github"], accounts=["*"], permissions=["*"])
        rule["agent_initiated"] = True
        decision = evaluate_github_eligibility(
            ruleset=_ruleset([rule]),
            email="dana@acme.example",
            group_ids=set(),
            live_group_ids=set(),
            repository_id=REPO_ID,
            role="read",
        )
        assert decision.action == "deny"


# ---------------------------------------------------------------------------
# 4. Approval routing parity -- the ladder's truth table, not a new one
# ---------------------------------------------------------------------------


class TestApprovalRoutingParity:
    """The AWS ladder, in precedence order:
    require_approval rule (the RULE FLOOR) -> manual, whatever else says
    matching workflow                      -> workflow:<id>
    global auto_approve toggle             -> global / manual
    nothing                                -> manual
    """

    def test_an_allow_rule_with_no_workflow_and_the_toggle_off_is_manual(self):
        from src.github_jit.policy import resolve_approval_mode

        mode = resolve_approval_mode(
            rule_action="allow", workflow_decision=None, auto_approve_enabled=False, manual_floor=False
        )
        assert mode.approval_mode == "manual"
        assert mode.requires_human is True

    def test_an_allow_rule_with_the_toggle_on_is_global(self):
        from src.github_jit.policy import resolve_approval_mode

        mode = resolve_approval_mode(
            rule_action="allow", workflow_decision=None, auto_approve_enabled=True, manual_floor=False
        )
        assert mode.approval_mode == "global"
        assert mode.requires_human is False

    def test_a_matching_workflow_beats_the_global_toggle(self):
        from src.github_jit.policy import resolve_approval_mode

        from src.core.workflows import WorkflowDecision

        decision = WorkflowDecision(workflow_id="wf_1", name="gh", duration_hours=4)
        mode = resolve_approval_mode(
            rule_action="allow", workflow_decision=decision, auto_approve_enabled=False, manual_floor=False
        )
        assert mode.approval_mode == "workflow:wf_1"
        assert mode.requires_human is False

    def test_a_require_approval_rule_beats_an_auto_approve_workflow(self):
        """THE RULE FLOOR. An admin who demanded a human for this shape gets
        one, whatever any workflow or toggle says. This is the two-gate
        regression the AWS path already carries."""
        from src.github_jit.policy import resolve_approval_mode

        from src.core.workflows import WorkflowDecision

        decision = WorkflowDecision(workflow_id="wf_1", name="gh", duration_hours=4)
        mode = resolve_approval_mode(
            rule_action="require_approval", workflow_decision=decision, auto_approve_enabled=True, manual_floor=False
        )
        assert mode.approval_mode == "manual"
        assert mode.requires_human is True

    def test_a_deny_that_raced_in_is_never_auto_approved(self):
        """``action != "allow"`` rather than ``== "require_approval"``: a deny
        landing after the eligibility check must not be auto-approved."""
        from src.github_jit.policy import resolve_approval_mode

        mode = resolve_approval_mode(
            rule_action="deny", workflow_decision=None, auto_approve_enabled=True, manual_floor=False
        )
        assert mode.approval_mode == "manual"
        assert mode.requires_human is True

    def test_the_manual_floor_beats_a_matching_workflow(self):
        from src.core.workflows import WorkflowDecision
        from src.github_jit.policy import ApprovalMode, resolve_approval_mode

        decision = WorkflowDecision(workflow_id="wf_1", name="gh", duration_hours=4)
        mode = resolve_approval_mode(
            rule_action="allow", workflow_decision=decision, auto_approve_enabled=True, manual_floor=True
        )
        assert mode == ApprovalMode(approval_mode="manual", requires_human=True)

    def test_the_manual_floor_beats_auto_approve(self):
        from src.github_jit.policy import resolve_approval_mode

        mode = resolve_approval_mode(
            rule_action="allow", workflow_decision=None, auto_approve_enabled=True, manual_floor=True
        )
        assert (mode.approval_mode, mode.requires_human) == ("manual", True)

    def test_the_rule_floor_still_wins(self):
        from src.github_jit.policy import resolve_approval_mode

        mode = resolve_approval_mode(
            rule_action="require_approval", workflow_decision=None, auto_approve_enabled=True, manual_floor=False
        )
        assert (mode.approval_mode, mode.requires_human) == ("manual", True)

    def test_manual_floor_is_keyword_required(self):
        from src.github_jit.policy import resolve_approval_mode

        with pytest.raises(TypeError):
            resolve_approval_mode(rule_action="allow", workflow_decision=None, auto_approve_enabled=True)

    def test_routing_uses_the_real_workflow_evaluator_on_a_github_context(self):
        """End to end through ``core.workflows.evaluate`` with real rows: a
        workflow scoped ``providers_in: ["github"]`` matches, one scoped to
        aws does not."""
        from src.github_jit.policy import github_workflow_decision

        rows = [
            {
                "workflow_id": "wf_aws",
                "name": "aws only",
                "enabled": True,
                "priority": 10,
                "conditions": {"providers_in": ["aws"]},
                "action": {"auto_approve": True},
            },
            {
                "workflow_id": "wf_gh",
                "name": "github",
                "enabled": True,
                "priority": 20,
                "conditions": {"providers_in": ["github"]},
                "action": {"auto_approve": True, "duration_hours": 4},
            },
        ]
        decision = github_workflow_decision(
            workflows=rows,
            requester_email="dana@acme.example",
            group_ids=set(),
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=8,
        )
        assert decision is not None
        assert decision.workflow_id == "wf_gh"
        assert decision.duration_hours == 4

    def test_a_workflow_scoped_to_another_repository_does_not_match(self):
        from src.github_jit.policy import github_workflow_decision

        rows = [
            {
                "workflow_id": "wf_other",
                "name": "other repo",
                "enabled": True,
                "priority": 10,
                "conditions": {"providers_in": ["github"], "account_ids_in": ["R_other"]},
                "action": {"auto_approve": True},
            }
        ]
        assert (
            github_workflow_decision(
                workflows=rows,
                requester_email="dana@acme.example",
                group_ids=set(),
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=None,
            )
            is None
        )

    def test_the_live_inventory_has_no_workflow_reaching_any_provider(self, live_inventory):
        assert live_inventory["workflows_reaching_any_provider"] == []


# ---------------------------------------------------------------------------
# 5. The evaluators are the CORE ones -- proven by construction
# ---------------------------------------------------------------------------


class TestNoSecondEngine:
    def test_github_eligibility_delegates_to_core_evaluate_ruleset(self):
        """Not a patch of the function under test: this patches
        ``core.policies.evaluate_ruleset`` -- a DIFFERENT function, the
        collaborator -- and asserts the GitHub wrapper actually calls it with
        the GitHub-shaped arguments. A wrapper that re-implemented the walk
        would still return the right answers on the tests above and would
        fail here.
        """
        from unittest.mock import patch

        from src.github_jit import policy as gh_policy

        from src.core.policies import RuleDecision

        sentinel = RuleDecision(action="allow", rule_id="r_sentinel")
        with patch.object(gh_policy, "evaluate_ruleset", return_value=sentinel) as evaluate:
            decision = gh_policy.evaluate_github_eligibility(
                ruleset=_ruleset([]),
                email="dana@acme.example",
                group_ids=set(),
                live_group_ids=set(),
                repository_id=REPO_ID,
                role="write",
            )

        assert decision is sentinel
        kwargs = evaluate.call_args.kwargs
        assert kwargs["provider"] == "github"
        assert kwargs["account_id"] == REPO_ID
        assert kwargs["permission"] == "write"
        assert kwargs["agent_initiated"] is False

    def test_the_wrapper_imports_the_core_symbol_rather_than_copying_it(self):
        from src.github_jit import policy as gh_policy

        from src.core.policies import evaluate_ruleset

        assert gh_policy.evaluate_ruleset is evaluate_ruleset

    def test_github_workflow_decision_delegates_to_core_evaluate(self):
        from src.github_jit import policy as gh_policy

        from src.core.workflows import evaluate as core_evaluate

        assert gh_policy.evaluate_workflows is core_evaluate


# ---------------------------------------------------------------------------
# 6. load_policy_inputs -- the LIVE GROUP SET, through the real loader
# ---------------------------------------------------------------------------


class TestTheLiveGroupSet:
    """``_principal_matches`` intersects a rule's groups with
    ``live_group_ids``. An empty set therefore makes EVERY group-scoped rule
    inert -- fail-closed, but silently: the live ruleset is overwhelmingly
    group-scoped and GitHub rules will be too, so it presents as "my rule does
    nothing" rather than as an error.

    Every OTHER test in this feature either uses ``everyone: True`` or hands
    the pure evaluator a ``live_group_ids`` of its own, so none of them can
    see this. This one drives the REAL ``load_policy_inputs`` and asserts on
    what it actually produced.
    """

    GROUP = "b18263f8-6794-435e-8751-83d6bf663ec8"

    def _ruleset_with_a_group_rule(self):
        return {
            "policy_id": "ruleset",
            "version": 8,
            "default_action": "deny",
            "rules": [
                {
                    "rule_id": "r_gh_sre",
                    "action": "allow",
                    "enabled": True,
                    "providers": ["github"],
                    "accounts": [REPO_ID],
                    "permissions": ["write"],
                    "principal": {"groups": [self.GROUP], "users": []},
                }
            ],
        }

    def test_the_loader_resolves_the_live_group_set(self, protected_store, monkeypatch):
        from unittest.mock import patch

        from src.github_jit import inputs as inputs_module

        # BLOCKER 1: the ruleset is SEEDED into protected storage rather than
        # patched into the public reader, because that is where the loader
        # reads it from now. Everything below it is unchanged.
        _seed_github_inputs(protected_store, ruleset=self._ruleset_with_a_group_rule())

        with (
            # Same binding argument, and it also overrides conftest's autouse
            # stub (which pins group_ids=[]) -- without that override the
            # requester resolves to NO groups and "the group rule matched"
            # would be unprovable.
            patch(
                "src.core.policies.get_scim_user_by_email",
                return_value={"active": True, "group_ids": [self.GROUP]},
            ),
            # AT THE BINDING SITE. core/policies.py does `from
            # src.core.policy_store import get_scim_group_ids` at module load,
            # so RulesetSnapshot.live_group_ids resolves the name in
            # core.policies -- patching policy_store leaves the real function
            # bound and the live set empty. Found by this test failing for
            # exactly that reason, which is the "patched one import path while
            # the code binds another" mechanism this feature has logged.
            patch("src.core.policies.get_scim_group_ids", return_value={self.GROUP}),
            patch("src.core.workflow_store.list_workflow_records", return_value=[]),
            patch("src.core.config.auto_approve_enabled", return_value=False),
            patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
        ):
            resolved = inputs_module.load_policy_inputs(role="write", requester_email="dana@acme.example")

        assert resolved.live_group_ids == {self.GROUP}, (
            "an empty live set silently makes every group-scoped GitHub rule inert"
        )
        assert resolved.group_ids == {self.GROUP}

        # AND THE CONSEQUENCE, which is what actually matters: the group rule
        # must MATCH. Asserting only on the set would pass against a loader
        # that produced the right value and a walk that ignored it.
        from src.github_jit.policy import evaluate_github_eligibility

        decision = evaluate_github_eligibility(
            ruleset=resolved.ruleset,
            email="dana@acme.example",
            group_ids=resolved.group_ids,
            live_group_ids=resolved.live_group_ids,
            repository_id=REPO_ID,
            role="write",
        )
        assert (decision.action, decision.rule_id) == ("allow", "r_gh_sre")

    def test_a_group_that_no_longer_exists_does_not_match(self, protected_store):
        """The live set is a real constraint, not decoration: a rule naming a
        deleted group must not allow, even for a requester whose stale SCIM
        row still lists it."""
        from unittest.mock import patch

        from src.github_jit import inputs as inputs_module
        from src.github_jit.policy import evaluate_github_eligibility

        _seed_github_inputs(protected_store, ruleset=self._ruleset_with_a_group_rule())

        with (
            # Same binding argument, and it also overrides conftest's autouse
            # stub (which pins group_ids=[]) -- without that override the
            # requester resolves to NO groups and "the group rule matched"
            # would be unprovable.
            patch(
                "src.core.policies.get_scim_user_by_email",
                return_value={"active": True, "group_ids": [self.GROUP]},
            ),
            patch("src.core.policies.get_scim_group_ids", return_value=set()),
            patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
        ):
            resolved = inputs_module.load_policy_inputs(role="write", requester_email="dana@acme.example")

        assert resolved.live_group_ids == set()
        decision = evaluate_github_eligibility(
            ruleset=resolved.ruleset,
            email="dana@acme.example",
            group_ids=resolved.group_ids,
            live_group_ids=resolved.live_group_ids,
            repository_id=REPO_ID,
            role="write",
        )
        assert decision.action == "deny"


# ---------------------------------------------------------------------------
# 7. THE OFFBOARDED REQUESTER -- GitHub must refuse exactly where AWS does
# ---------------------------------------------------------------------------


class TestOffboardedIdentitiesAreRefusedOnBothPaths:
    """BLOCKER 3. ``src/core/policies`` ships TWO group resolvers, and the
    difference is the whole bug: ``_user_group_ids_strict`` (the evaluation
    path's) folds ONLY "clean read, no active SCIM row" into ``None`` and
    RAISES on a read failure, while ``user_group_ids`` additionally folds the
    read failure in. GitHub imported the second, and
    ``evaluate_github_eligibility`` passed the resulting ``None`` straight
    into the rule walk with no active-identity check -- so under a
    ``default_action: "allow"`` ruleset an offboarded person was ALLOWED,
    while ``evaluate_request`` denied the identical case before the walk
    (``core/policies.py`` ``evaluate_request``, the ``group_ids is None``
    return).

    THE RULESET HERE DEFAULTS TO ``allow`` ON PURPOSE. Under a default-deny
    document both paths refuse regardless of any guard, and the test would
    assert a value that is correct anyway -- the most recurrent vacuity shape
    on this branch. ``allow`` is the only default under which the guard is
    load-bearing.

    Every case drives the REAL loaders (``load_policy_inputs`` for GitHub,
    ``evaluate_request`` for AWS) and patches only the SCIM store seam
    ``core.policies.get_scim_user_by_email`` at its binding site, so the
    refusal is produced by production code rather than constructed here.
    """

    AWS_ACCOUNT = "123456789012"

    def _default_allow_ruleset(self):
        return {
            "policy_id": "ruleset",
            "version": 9,
            # THE LOAD-BEARING LINE. See the class docstring.
            "default_action": "allow",
            "rules": [],
        }

    def _github_decision(self, store, *, scim_user):
        """The real GitHub path: ``load_policy_inputs`` then the evaluator.

        Takes the protected store because BLOCKER 1 moved the ruleset there:
        the document has to be SEEDED, and seeding needs the store the fixture
        built. The AWS sibling below still patches the public reader, which is
        the correct asymmetry -- see ``_seed_github_inputs``.
        """
        from unittest.mock import patch

        from src.github_jit import inputs as inputs_module
        from src.github_jit.policy import evaluate_github_eligibility

        _seed_github_inputs(store, ruleset=self._default_allow_ruleset())

        with (
            patch("src.core.policies.get_scim_user_by_email", return_value=scim_user),
            patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
        ):
            resolved = inputs_module.load_policy_inputs(role="write", requester_email="gone@acme.example")
            return evaluate_github_eligibility(
                ruleset=resolved.ruleset,
                email="gone@acme.example",
                group_ids=resolved.group_ids,
                live_group_ids=resolved.live_group_ids,
                repository_id=REPO_ID,
                role="write",
            )

    def _aws_decision(self, *, scim_user):
        """The real AWS path, on the SAME document and the SAME SCIM row."""
        from unittest.mock import patch

        from src.core.policies import evaluate_request

        with (
            patch("src.core.policies.get_ruleset", return_value=self._default_allow_ruleset()),
            patch("src.core.policies.get_scim_user_by_email", return_value=scim_user),
        ):
            return evaluate_request(
                "gone@acme.example",
                "aws",
                self.AWS_ACCOUNT,
                "AdministratorAccess",
            )

    def test_an_active_requester_is_allowed_on_both_paths(self, protected_store):
        """THE CONTROL. Without it the three refusal cases below would pass
        against a guard that denied EVERYONE, which is not the fix."""
        active = {"active": True, "group_ids": []}
        assert self._aws_decision(scim_user=active).action == "allow"
        assert self._github_decision(protected_store, scim_user=active).action == "allow"

    def test_an_inactive_scim_row_is_denied_on_both_paths(self, protected_store):
        """The reproduced defect: a deprovisioned person under a
        default-allow ruleset."""
        offboarded = {"active": False, "group_ids": []}

        aws = self._aws_decision(scim_user=offboarded)
        github = self._github_decision(protected_store, scim_user=offboarded)

        assert aws.action == "deny", "the AWS path's own behaviour changed -- the comparison has no baseline"
        assert github.action == "deny", (
            "an offboarded person was ALLOWED on the GitHub path while AWS denied the identical case"
        )

    def test_a_missing_scim_row_is_denied_on_both_paths(self, protected_store):
        """Never provisioned, or the row is gone entirely."""
        assert self._aws_decision(scim_user=None).action == "deny"
        assert self._github_decision(protected_store, scim_user=None).action == "deny"

    def test_a_scim_read_failure_raises_on_both_paths_and_never_denies(self, protected_store):
        """THE TRI-STATE HALF, and it is NOT a deny.

        A read failure must propagate as a fault. Folding it into the same
        ``None`` an inactive row produces would make a transient DynamoDB blip
        indistinguishable from a policy answer -- and the folding resolver did
        exactly that, so under this default-allow document the blip resolved
        to ALLOW.
        """
        from unittest.mock import patch

        from src.github_jit import inputs as inputs_module

        from src.core.policies import evaluate_request

        boom = RuntimeError("dynamodb unavailable")

        with (
            patch("src.core.policies.get_ruleset", return_value=self._default_allow_ruleset()),
            patch("src.core.policies.get_scim_user_by_email", side_effect=boom),
            pytest.raises(RuntimeError),
        ):
            evaluate_request("gone@acme.example", "aws", self.AWS_ACCOUNT, "AdministratorAccess")

        _seed_github_inputs(protected_store, ruleset=self._default_allow_ruleset())

        with (
            patch("src.core.policies.get_scim_user_by_email", side_effect=boom),
            patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
            pytest.raises(RuntimeError),
        ):
            inputs_module.load_policy_inputs(role="write", requester_email="gone@acme.example")


def test_provider_roles_drift_pin():
    """Core's PROVIDER_ROLES is the source of truth; config.py reads it and this pins they never drift.

    The two tuples are identical today; this test makes regression of one against the
    other a test failure rather than a silent authorization gap.
    """
    from src.core.duration_catalog import PROVIDER_ROLES
    from src.github_jit.models import ROLE_ORDER

    assert tuple(ROLE_ORDER) == PROVIDER_ROLES["github"]
