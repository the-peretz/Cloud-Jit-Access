"""The one approval evaluation, applied to team requests.

``_evaluate_target`` and ``TEAM_ROLE`` are imported inside the tests so that the
repository pin below runs on a tree that does not have them.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit.authority import _evaluate
from src.github_jit.inputs import PolicyInputs, load_policy_inputs
from src.github_jit.policy import PolicyBlocked
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, PolicyAuthorityStore

EMAIL = "dana@example.com"
SLACK_ID = "U1"
TEAM_ID = "16000001"
REPO_ID = "R_1"
AUTHORITY_TABLE = "test-policy-authority"

ACTORS = {"slack": SLACK_ID, "web": web_actor_id(EMAIL), "mcp": mcp_actor_id(EMAIL)}

TEAM_CATALOG = {"member": {"maximum_hours": 168, "default_hours": 9}}
REPO_CATALOG = {
    role: {"maximum_hours": 12, "default_hours": 4} for role in ("read", "triage", "write", "maintain", "admin")
}


def _rule(*, action="allow", providers=(GITHUB_TEAM_RULE_PROVIDER,), accounts=(TEAM_ID,), permissions=("member",)):
    return {
        "rule_id": f"r_{action}",
        "action": action,
        "enabled": True,
        "providers": list(providers),
        "accounts": list(accounts),
        "permissions": list(permissions),
        "principal": {"everyone": True},
    }


def _workflow(permission):
    """No provider condition, and no duration condition, so it matches a request without hours."""
    return {
        "workflow_id": "wf1",
        "enabled": True,
        "priority": 10,
        "updated_at": "u1",
        "conditions": {"permissions_in": [permission]},
        "action": {"auto_approve": True, "duration_hours": 2},
    }


def _inputs(*, rules=None, workflows=(), auto_approve=False, catalog=TEAM_CATALOG, approvers=(), group_ids=()):
    return PolicyInputs(
        ruleset={
            "policy_id": "ruleset",
            "version": 8,
            "default_action": "deny",
            "rules": rules if rules is not None else [_rule()],
        },
        workflows=list(workflows),
        auto_approve_enabled=auto_approve,
        duration_catalog=None if catalog is None else SimpleNamespace(value=catalog, version=6),
        group_ids=None if group_ids is None else set(group_ids),
        live_group_ids=set(),
        approver_slack_ids=frozenset(approvers),
    )


def _team(inputs, *, surface="slack", hours=None, permanent=False, account_id=TEAM_ID):
    from src.github_jit.authority import _evaluate_target
    from src.github_jit.policy import TEAM_ROLE

    return _evaluate_target(
        inputs,
        actor_id=ACTORS[surface],
        requester_slack_user_id=SLACK_ID,
        email=EMAIL,
        provider=GITHUB_TEAM_RULE_PROVIDER,
        account_id=account_id,
        permission=TEAM_ROLE,
        requested_duration_hours=hours,
        permanent=permanent,
    )


@pytest.mark.parametrize("is_approver", [True, False], ids=["approver", "not_approver"])
@pytest.mark.parametrize("surface", ["slack", "web", "mcp"])
@pytest.mark.parametrize(
    ("auto_approve", "with_workflow"), [(True, False), (False, True), (True, True)], ids=["auto", "workflow", "both"]
)
def test_permanent_always_needs_a_human(auto_approve, with_workflow, surface, is_approver):
    inputs = _inputs(
        auto_approve=auto_approve,
        workflows=[_workflow("member")] if with_workflow else [],
        approvers=[SLACK_ID] if is_approver else [],
    )

    evaluation = _team(inputs, surface=surface, permanent=True)

    assert evaluation["rule_action"] == "allow"
    assert evaluation["requires_human"] is True
    assert evaluation["approval_mode"] == "manual"
    assert evaluation["approval_floor"] == "permanent"
    assert evaluation["workflow_id"] is None
    assert evaluation["validated_duration_hours"] is None
    assert evaluation["approved_duration_hours"] is None
    assert evaluation["duration_provider"] == GITHUB_TEAM_RULE_PROVIDER


def test_permanent_under_require_approval_records_the_permanent_floor():
    evaluation = _team(_inputs(rules=[_rule(action="require_approval")]), permanent=True)

    assert evaluation["requires_human"] is True
    assert evaluation["approval_floor"] == "permanent"
    assert evaluation["approved_duration_hours"] is None


def test_a_denied_permanent_request_stays_denied():
    evaluation = _team(_inputs(rules=[_rule(action="deny")], auto_approve=True), permanent=True)

    assert evaluation["rule_action"] == "deny"
    assert evaluation["requires_human"] is True
    assert "approval_floor" not in evaluation
    assert evaluation["approved_duration_hours"] is None


@pytest.mark.parametrize("hours", [1, 9, 0])
def test_permanent_with_a_duration_is_refused(hours):
    with pytest.raises(PolicyBlocked) as raised:
        _team(_inputs(), hours=hours, permanent=True)
    assert raised.value.reason == "invalid_duration"


@pytest.mark.parametrize("permanent", [True, False])
def test_an_inactive_requester_is_refused_in_both_modes(permanent):
    with pytest.raises(PolicyBlocked) as raised:
        _team(_inputs(group_ids=None), permanent=permanent)
    assert raised.value.reason == "requester_inactive"


def test_temporary_follows_the_repository_rules():
    automatic = _team(_inputs(auto_approve=True))
    assert automatic["requires_human"] is False
    assert automatic["approval_mode"] == "global"
    assert "approval_floor" not in automatic

    over_mcp = _team(_inputs(auto_approve=True), surface="mcp")
    assert over_mcp["requires_human"] is True
    assert over_mcp["approval_floor"] == "mcp"

    approver = _team(_inputs(auto_approve=True, approvers=[SLACK_ID]), surface="mcp")
    assert approver["requires_human"] is True
    assert approver["approval_floor"] == "mcp"


@pytest.mark.parametrize(
    ("auto_approve", "with_workflow"), [(True, False), (False, True), (True, True)], ids=["auto", "workflow", "both"]
)
def test_a_listed_approver_skips_no_approval_of_a_team_request_over_mcp(auto_approve, with_workflow):
    inputs = _inputs(
        auto_approve=auto_approve,
        workflows=[_workflow("member")] if with_workflow else [],
        approvers=[SLACK_ID],
    )

    over_mcp = _team(inputs, surface="mcp")
    assert over_mcp["rule_action"] == "allow"
    assert over_mcp["requires_human"] is True
    assert over_mcp["approval_mode"] == "manual"
    assert over_mcp["approval_floor"] == "mcp"

    for surface in ("slack", "web"):
        direct = _team(inputs, surface=surface)
        assert direct["requires_human"] is False
        assert "approval_floor" not in direct


def test_wildcard_providers_never_open_a_team():
    wildcard = {"providers": ["*"], "accounts": ["*"], "permissions": ["*"]}

    assert _team(_inputs(rules=[_rule(**wildcard)], auto_approve=True))["rule_action"] == "deny"
    assert _team(_inputs(rules=[_rule()]))["rule_action"] == "allow"
    blocked = _team(_inputs(rules=[_rule(action="deny", **wildcard), _rule()]))
    assert blocked["rule_action"] == "deny"


def test_a_named_rule_with_all_accounts_matches():
    assert _team(_inputs(rules=[_rule(accounts=["*"])]))["rule_action"] == "allow"


def test_a_workflow_without_a_provider_condition_applies_to_teams():
    inputs = _inputs(workflows=[_workflow("member")])

    temporary = _team(inputs)
    assert temporary["approval_mode"] == "workflow:wf1"
    assert temporary["requires_human"] is False
    assert temporary["approved_duration_hours"] == 2

    permanent = _team(inputs, permanent=True)
    assert permanent["approval_mode"] == "manual"
    assert permanent["requires_human"] is True


@pytest.mark.parametrize("permanent", [True, False])
@pytest.mark.parametrize(
    ("catalog", "reason"),
    [
        (None, "duration_catalog_unconfigured"),
        (REPO_CATALOG, "duration_catalog_invalid"),
        ({}, "duration_catalog_invalid"),
    ],
    ids=["missing", "repository_document", "empty"],
)
def test_a_missing_team_catalog_blocks_both_modes(catalog, reason, permanent):
    with pytest.raises(PolicyBlocked) as raised:
        _team(_inputs(catalog=catalog), permanent=permanent)
    assert raised.value.reason == reason


def test_the_team_ceiling():
    assert _team(_inputs(), hours=168)["approved_duration_hours"] == 168
    assert _team(_inputs())["approved_duration_hours"] == 9
    with pytest.raises(PolicyBlocked) as raised:
        _team(_inputs(), hours=169)
    assert raised.value.reason == "duration_above_maximum"


@pytest.mark.parametrize(
    "account_id",
    [16, "", "016", " 16", "16\n", "abc", "\uff11\uff16", None],
    ids=["int", "empty", "leading_zero", "padded", "newline", "letters", "full_width", "none"],
)
@pytest.mark.parametrize("permanent", [True, False])
def test_a_team_id_in_the_wrong_form_cannot_slip_past_a_deny(account_id, permanent):
    inputs = _inputs(rules=[_rule(action="deny", accounts=["16"]), _rule(accounts=["*"])], auto_approve=True)
    assert _team(inputs, account_id="16", permanent=permanent)["rule_action"] == "deny"

    with pytest.raises(PolicyBlocked) as raised:
        _team(inputs, account_id=account_id, permanent=permanent)
    assert raised.value.reason == "invalid_target"


@pytest.mark.parametrize("permanent", [None, 0, 1, "false", ""])
@pytest.mark.parametrize("provider", ["github", GITHUB_TEAM_RULE_PROVIDER])
def test_only_a_real_bool_says_whether_a_request_is_permanent(provider, permanent):
    from src.github_jit.authority import _evaluate_target

    team = provider == GITHUB_TEAM_RULE_PROVIDER
    with pytest.raises(PolicyBlocked) as raised:
        _evaluate_target(
            _inputs(auto_approve=True, catalog=TEAM_CATALOG if team else REPO_CATALOG),
            actor_id=SLACK_ID,
            requester_slack_user_id=SLACK_ID,
            email=EMAIL,
            provider=provider,
            account_id=TEAM_ID if team else REPO_ID,
            permission="member" if team else "write",
            requested_duration_hours=None,
            permanent=permanent,
        )
    assert raised.value.reason == "invalid_target"


def test_an_invalid_target_never_cancels_a_request():
    from src.github_jit.authority import KNOWN_CONFIGURATION_REASONS, TERMINAL_SUBMIT_REASONS

    assert "invalid_target" in KNOWN_CONFIGURATION_REASONS
    assert "invalid_target" not in TERMINAL_SUBMIT_REASONS


def test_a_workflow_limited_to_repositories_does_not_approve_a_team():
    workflow = _workflow("member")
    workflow["conditions"]["providers_in"] = ["github"]

    evaluation = _team(_inputs(workflows=[workflow]))

    assert evaluation["approval_mode"] == "manual"
    assert evaluation["requires_human"] is True
    assert evaluation["workflow_id"] is None


# ---------------------------------------------------------------------------
# The real loader reads the document of the provider it is asked for
# ---------------------------------------------------------------------------


@pytest.fixture
def protected_store():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        yield PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")


def _seed(store, documents):
    base = {RULESET_KEY: _inputs().ruleset, AUTO_APPROVE_KEY: False}
    for key, value in {**base, **documents}.items():
        store.put(key, value, expected_version=None, updated_by="seed", now=datetime.now(UTC))


def _load(store, **kwargs):
    with patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}):
        return load_policy_inputs(requester_email=EMAIL, store=store, **kwargs)


def test_the_loader_reads_the_document_of_the_requested_provider(protected_store):
    _seed(protected_store, {"duration_catalog#github": REPO_CATALOG, "duration_catalog#github-team": TEAM_CATALOG})

    assert _load(protected_store, role="member", provider=GITHUB_TEAM_RULE_PROVIDER).duration_catalog.value == (
        TEAM_CATALOG
    )
    assert _load(protected_store, role="write").duration_catalog.value == REPO_CATALOG


def test_the_loader_never_falls_back_to_the_repository_document(protected_store):
    _seed(protected_store, {"duration_catalog#github": REPO_CATALOG})

    assert _load(protected_store, role="member", provider=GITHUB_TEAM_RULE_PROVIDER).duration_catalog is None


def test_the_loader_blocks_on_an_invalid_team_document(protected_store):
    _seed(protected_store, {"duration_catalog#github-team": REPO_CATALOG})

    with pytest.raises(PolicyBlocked) as raised:
        _load(protected_store, role="member", provider=GITHUB_TEAM_RULE_PROVIDER)
    assert raised.value.reason == "duration_catalog_invalid"


# ---------------------------------------------------------------------------
# Repository evaluation: literals captured from the tree before this change
# ---------------------------------------------------------------------------


def _expected(**changes):
    base = {
        "requester_email": EMAIL,
        "requester_slack_user_id": SLACK_ID,
        "rule_action": "allow",
        "rule_id": "r_allow",
        "approval_mode": "global",
        "requires_human": False,
        "workflow_id": None,
        "validated_duration_hours": 6,
        "approved_duration_hours": 6,
        "maximum_hours": 12,
        "default_hours": 4,
        "duration_provider": "github",
        "duration_catalog_version": 6,
        "policy_versions": {"ruleset": "8", "duration_catalog": "6", "workflows": "", "auto_approve": "True"},
    }
    return {**base, **changes}


_MANUAL = {"approval_mode": "manual", "requires_human": True}
_NO_TOGGLE = {"ruleset": "8", "duration_catalog": "6", "workflows": "", "auto_approve": "False"}


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ({}, _expected()),
        (
            {"action": "require_approval"},
            _expected(rule_action="require_approval", rule_id="r_require_approval", **_MANUAL),
        ),
        ({"surface": "mcp"}, _expected(approval_floor="mcp", **_MANUAL)),
        ({"surface": "mcp", "approvers": [SLACK_ID]}, _expected(approval_floor="skipped_approver")),
        ({"repository_id": "R_2"}, _expected(rule_action="deny", rule_id=None, **_MANUAL)),
        (
            {"auto_approve": False, "workflows": [_workflow("write")]},
            _expected(
                approval_mode="workflow:wf1",
                workflow_id="wf1",
                approved_duration_hours=2,
                policy_versions={**_NO_TOGGLE, "workflows": "wf1@u1"},
            ),
        ),
        (
            {"auto_approve": False, "surface": "web", "slack_id": None, "hours": None},
            _expected(
                requester_slack_user_id=None,
                validated_duration_hours=4,
                approved_duration_hours=4,
                policy_versions=_NO_TOGGLE,
                **_MANUAL,
            ),
        ),
    ],
    ids=["auto_approved", "needs_a_human", "mcp", "mcp_approver", "denied", "workflow", "omitted_duration"],
)
def test_the_repository_evaluation_is_unchanged(case, expected):
    case = {"action": "allow", "auto_approve": True, "surface": "slack", **case}
    inputs = _inputs(
        rules=[_rule(action=case["action"], providers=["github"], accounts=[REPO_ID], permissions=["*"])],
        workflows=case.get("workflows", []),
        auto_approve=case["auto_approve"],
        catalog=REPO_CATALOG,
        approvers=case.get("approvers", []),
    )

    evaluation = _evaluate(
        inputs,
        actor_id=ACTORS[case["surface"]],
        requester_slack_user_id=case.get("slack_id", SLACK_ID),
        email=EMAIL,
        repository_id=case.get("repository_id", REPO_ID),
        role="write",
        requested_duration_hours=case.get("hours", 6),
    )

    assert evaluation == expected
