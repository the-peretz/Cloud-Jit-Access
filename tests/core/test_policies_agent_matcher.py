"""``agent_initiated`` rule matcher (Task 5, 2026-08-26 agent-access plan).

Covers the fifth matching dimension :func:`evaluate_ruleset` gained: an
optional ``agent_initiated: bool`` rule field, absent means "matches both
human and agent-context requests", present means "matches only when it
equals this call's ``agent_initiated`` kwarg" -- and the fail-closed
requirement that a rule carrying a PRESENT but non-bool value RAISES at
evaluation, the same treatment ``_clean_dimension_or_raise`` gives a
malformed providers/accounts/permissions list, never a silent skip (a skip
would let an agent-only deny rule fall through to whatever sits below it in
document order). ``validate_ruleset`` gets the matching writer-side check.

NOTE: the brief's fixture rules omit ``enabled`` -- ``evaluate_ruleset``
raises on any rule whose ``enabled`` is not a literal bool, so every rule
below carries ``"enabled": True`` explicitly (a validated document always
would).

Also covers the fix-round finding (review, 2026-08-26): the ``agent_initiated``
KWARG itself must be shape-checked at the entry of both
:func:`evaluate_ruleset` and :func:`evaluate_request`. Without that check, the
matcher's identity/equality comparison against a truthy non-bool caller value
(an int ``1``, a boto3 ``Decimal("1")``, a JSON ``"true"`` string) makes every
``agent_initiated``-marked rule silently MISMATCH -- including a deny rule --
which is fail-OPEN, the exact bypass the deny-rule ordering test elsewhere in
this file exists to rule out.
"""

from decimal import Decimal

import pytest

from src.core import policies
from src.core.policies import evaluate_ruleset, validate_ruleset

RULESET = {
    "policy_id": "ruleset",
    "default_action": "deny",
    "rules": [
        {
            "rule_id": "r-agent-admin-deny",
            "action": "deny",
            "enabled": True,
            "agent_initiated": True,
            "providers": ["aws"],
            "accounts": ["*"],
            "permissions": ["DevAdministratorAccess"],
            "principal": {"everyone": True},
        },
        {
            "rule_id": "r-human-admin",
            "action": "require_approval",
            "enabled": True,
            "providers": ["aws"],
            "accounts": ["*"],
            "permissions": ["DevAdministratorAccess"],
            "principal": {"everyone": True},
        },
        {
            "rule_id": "r-agent-scopes",
            "action": "allow",
            "enabled": True,
            "agent_initiated": True,
            "providers": ["aws"],
            "accounts": ["*"],
            "permissions": ["s3-read"],
            "principal": {"everyone": True},
        },
    ],
}
COMMON = dict(
    email="dev@acme.example",
    group_ids={"g"},
    live_group_ids=set(),
    provider="aws",
    account_id="123456789012",
)


def test_agent_rule_skipped_for_human_request():
    decision = evaluate_ruleset(RULESET, permission="DevAdministratorAccess", agent_initiated=False, **COMMON)
    assert decision.rule_id == "r-human-admin"


def test_agent_request_hits_agent_deny_first():
    decision = evaluate_ruleset(RULESET, permission="DevAdministratorAccess", agent_initiated=True, **COMMON)
    assert decision.action == "deny" and decision.rule_id == "r-agent-admin-deny"


def test_unmarked_rules_match_both():
    human = evaluate_ruleset(RULESET, permission="s3-read", agent_initiated=False, **COMMON)
    assert human.rule_id is None and human.action == "deny"  # agent-only allow skipped -> default
    agent = evaluate_ruleset(RULESET, permission="s3-read", agent_initiated=True, **COMMON)
    assert agent.action == "allow" and agent.rule_id == "r-agent-scopes"


def test_evaluate_ruleset_default_agent_initiated_is_false():
    """The kwarg default preserves every existing call site: omitting it
    entirely must behave identically to explicit ``agent_initiated=False``."""
    decision = evaluate_ruleset(RULESET, permission="DevAdministratorAccess", **COMMON)
    assert decision.rule_id == "r-human-admin"


def test_explicit_false_matches_only_non_agent_requests():
    """An explicit ``agent_initiated: False`` on a rule is not merely an
    "agent-only marker" -- it is a real equality match against the call's
    flag, so it must be skipped for an agent-context request too."""
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-human-only-allow",
                "action": "allow",
                "enabled": True,
                "agent_initiated": False,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["s3-read"],
                "principal": {"everyone": True},
            },
        ],
    }
    human = evaluate_ruleset(ruleset, permission="s3-read", agent_initiated=False, **COMMON)
    assert human.action == "allow" and human.rule_id == "r-human-only-allow"
    agent = evaluate_ruleset(ruleset, permission="s3-read", agent_initiated=True, **COMMON)
    assert agent.rule_id is None and agent.action == "deny"  # falls through to default, not matched


@pytest.mark.parametrize("bad_value", ["yes", 1, 0, "true", 1.0])
def test_non_bool_agent_initiated_raises_at_evaluation(bad_value):
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-bad-shape",
                "action": "deny",
                "enabled": True,
                "agent_initiated": bad_value,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["DevAdministratorAccess"],
                "principal": {"everyone": True},
            },
        ],
    }
    with pytest.raises(ValueError, match="agent_initiated"):
        evaluate_ruleset(ruleset, permission="DevAdministratorAccess", agent_initiated=False, **COMMON)


def test_none_agent_initiated_raises_at_evaluation():
    """An explicit ``None`` is a PRESENT non-bool value -- ``"key" in rule``
    must catch it, not ``rule.get("key")`` (which would treat None the same
    as an absent field and silently match both)."""
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-none-shape",
                "action": "deny",
                "enabled": True,
                "agent_initiated": None,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["DevAdministratorAccess"],
                "principal": {"everyone": True},
            },
        ],
    }
    with pytest.raises(ValueError, match="agent_initiated"):
        evaluate_ruleset(ruleset, permission="DevAdministratorAccess", agent_initiated=False, **COMMON)


def test_malformed_agent_rule_raises_not_skipped_fail_closed_ordering():
    """The critical fail-closed ordering: a malformed agent-only rule must
    RAISE, not be silently skipped like a disabled rule -- skipping it would
    let the deny above fall through to the allow below, exactly the
    fail-open hole ``_clean_dimension_or_raise`` already guards against for
    providers/accounts/permissions. Proven here by putting the bad rule
    FIRST, with a permissive wildcard allow beneath it: if the bad rule were
    silently skipped, this call would return "allow" instead of raising."""
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-bad-agent-deny",
                "action": "deny",
                "enabled": True,
                "agent_initiated": "not-a-bool",
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["DevAdministratorAccess"],
                "principal": {"everyone": True},
            },
            {
                "rule_id": "r-wildcard-allow",
                "action": "allow",
                "enabled": True,
                "providers": ["*"],
                "accounts": ["*"],
                "permissions": ["*"],
                "principal": {"everyone": True},
            },
        ],
    }
    with pytest.raises(ValueError, match="agent_initiated"):
        evaluate_ruleset(ruleset, permission="DevAdministratorAccess", agent_initiated=False, **COMMON)


def _valid_rule(**overrides):
    rule = {
        "rule_id": "r1",
        "action": "allow",
        "enabled": True,
        "providers": ["aws"],
        "accounts": ["*"],
        "permissions": ["s3-read"],
        "principal": {"everyone": True},
    }
    rule.update(overrides)
    return rule


def test_validate_ruleset_accepts_absent_agent_initiated():
    validate_ruleset("deny", [_valid_rule()])


def test_validate_ruleset_accepts_true_and_false():
    validate_ruleset("deny", [_valid_rule(rule_id="r1", agent_initiated=True)])
    validate_ruleset("deny", [_valid_rule(rule_id="r1", agent_initiated=False)])


@pytest.mark.parametrize("bad_value", ["yes", 1, 0, None, "true"])
def test_validate_ruleset_rejects_non_bool_agent_initiated(bad_value):
    with pytest.raises(ValueError, match="agent_initiated"):
        validate_ruleset("deny", [_valid_rule(agent_initiated=bad_value)])


def test_evaluate_request_threads_agent_initiated_kwarg(monkeypatch):
    """evaluate_request(..., agent_initiated=True) must reach the walk --
    verified through the public wrapper via a real snapshot, not just the
    pure evaluate_ruleset function the other tests exercise directly."""
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-agent-allow",
                "action": "allow",
                "enabled": True,
                "agent_initiated": True,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["s3-read"],
                "principal": {"everyone": True},
            },
        ],
    }
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda email: {"active": True, "group_ids": ["g"]},
    )
    snapshot = policies.RulesetSnapshot(ruleset)

    human = policies.evaluate_request("dev@acme.example", "aws", "123456789012", "s3-read", snapshot=snapshot)
    assert human.action == "deny" and human.rule_id is None

    agent = policies.evaluate_request(
        "dev@acme.example",
        "aws",
        "123456789012",
        "s3-read",
        snapshot=snapshot,
        agent_initiated=True,
    )
    assert agent.action == "allow" and agent.rule_id == "r-agent-allow"


@pytest.mark.parametrize("bad_kwarg", [1, Decimal("1"), "true", None])
def test_evaluate_ruleset_raises_on_non_bool_agent_initiated_kwarg(bad_kwarg):
    """The caller-side kwarg, not just the rule-side field, must be
    shape-checked. Without this, a truthy non-bool (a boto3 Decimal, a JSON
    "true" string, a plain int) fails the identity/equality comparison
    against every agent-marked rule's literal True/False, so EVERY such rule
    -- including a deny -- silently mismatches. That is fail-OPEN: the deny
    rule that should have stopped an agent-initiated admin request is
    bypassed instead of enforced."""
    with pytest.raises(ValueError, match="agent_initiated"):
        evaluate_ruleset(RULESET, permission="DevAdministratorAccess", agent_initiated=bad_kwarg, **COMMON)


@pytest.mark.parametrize("bad_kwarg", [1, Decimal("1"), "true", None])
def test_evaluate_request_raises_on_non_bool_agent_initiated_kwarg(bad_kwarg, monkeypatch):
    """Same fail-closed requirement through the public wrapper, and BEFORE
    any SCIM read -- a bad kwarg is a caller bug, not a data problem."""
    ruleset = {
        "policy_id": "ruleset",
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r-agent-deny",
                "action": "deny",
                "enabled": True,
                "agent_initiated": True,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["DevAdministratorAccess"],
                "principal": {"everyone": True},
            },
        ],
    }

    def _boom(email):
        raise AssertionError("SCIM read must not happen before the kwarg shape check")

    monkeypatch.setattr(policies, "get_scim_user_by_email", _boom)
    snapshot = policies.RulesetSnapshot(ruleset)
    with pytest.raises(ValueError, match="agent_initiated"):
        policies.evaluate_request(
            "dev@acme.example",
            "aws",
            "123456789012",
            "DevAdministratorAccess",
            snapshot=snapshot,
            agent_initiated=bad_kwarg,
        )
