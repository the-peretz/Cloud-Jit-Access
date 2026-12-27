"""The console-body -> core-shape contract, as pure assertions.

WHERE THESE CAME FROM, AND WHY THEY MOVED. They were twelve HTTP tests in
``tests/api/test_rules_router.py`` asserting what ``PUT /v1/rules`` forwarded to
``save_ruleset``. Blocker 1's write side moved ruleset authoring to the trusted
boundary, so that route no longer writes -- but the CONTRACT those tests pinned
did not move, it acquired a SECOND caller. Both
``src/api/routers/rules.py`` and ``src/security/admin_authoring.py`` now depend
on it.

Kept as pure calls on ``normalise_console_rules`` rather than as HTTP requests
because that is what they always actually asserted: every one of them reached
into ``save_ruleset.call_args`` to inspect the normalised rule dict. Driving
them through a router that no longer writes would have meant either testing a
retained-dead function or asserting something untrue about the route.

THE DEFECT THIS CONTRACT PREVENTS, verified against the real validator rather
than assumed: the console sends ``agent_initiated: null`` for a rule that never
named it, and ``validate_ruleset`` REJECTS a non-boolean. A writer that skipped
this normalisation would 400 on the first real console save of such a rule. The
boundary's first implementation did exactly that.
"""

from __future__ import annotations

import pytest
from src.core.policies import validate_ruleset
from src.core.ruleset_authoring import normalise_console_rules

GROUP_SEC = "11111111-1111-4111-8111-111111111111"


def _console_rule(**overrides) -> dict:
    """One rule in the shape the CONSOLE sends -- nulls and everyone:false and
    all. Deliberately not the core shape: that is what is under test."""
    rule = {
        "rule_id": None,
        "description": "SRE admin access",
        "providers": ["tencent"],
        "accounts": ["*"],
        "permissions": ["AdminPermissions"],
        "principal": {"everyone": False, "groups": [GROUP_SEC], "users": []},
        "action": "allow",
        "enabled": True,
        "agent_initiated": None,
    }
    rule.update(overrides)
    return rule


def test_the_normalised_rule_is_exactly_what_core_stores():
    """The whole contract in one assertion, as an EQUALITY.

    An equality rather than a series of ``in``/``not in`` checks: a key this
    function starts emitting that core does not expect would slip past
    membership assertions, and the tri-state readers downstream are sensitive
    to exactly that.
    """
    assert normalise_console_rules([_console_rule()])[0] == {
        "description": "SRE admin access",
        "providers": ["tencent"],
        "accounts": ["*"],
        "permissions": ["AdminPermissions"],
        "principal": {"groups": [GROUP_SEC], "users": []},
        "action": "allow",
        "enabled": True,
    }


def test_a_null_agent_initiated_is_DROPPED_and_the_result_actually_validates():
    """The defect that made this module necessary, pinned in both halves.

    The drop alone is a claim about a dict. The second assertion is what makes
    it a claim about the SYSTEM: the un-normalised rule is REJECTED by the real
    validator, so a writer that skipped normalisation would 400. Asserting the
    rejection too means this test fails if either half regresses.
    """
    raw = _console_rule()
    with pytest.raises(ValueError, match="agent_initiated"):
        validate_ruleset("deny", [dict(raw, rule_id="r_1")])

    normalised = normalise_console_rules([raw])
    assert "agent_initiated" not in normalised[0]
    validate_ruleset("deny", [dict(normalised[0], rule_id="r_1")])


def test_an_explicit_agent_initiated_false_SURVIVES():
    """``is None``, never a truthiness test.

    ``False`` is a real value -- "human-initiated requests only" -- and
    dropping it would silently widen the rule to match agents too. This is the
    assertion a ``if not rule["agent_initiated"]`` implementation fails.
    """
    assert normalise_console_rules([_console_rule(agent_initiated=False)])[0]["agent_initiated"] is False


def test_an_agent_initiated_true_rule_round_trips_byte_for_byte():
    """Task 10's flag must not be laundered away by a console save."""
    assert normalise_console_rules([_console_rule(agent_initiated=True)])[0]["agent_initiated"] is True


def test_everyone_false_is_dropped_but_everyone_true_is_kept():
    """BOTH directions. Dropping unconditionally would delete a real
    everyone-scoped rule's only principal, which core then rejects -- or worse,
    a deny rule stops matching."""
    dropped = normalise_console_rules([_console_rule()])[0]["principal"]
    assert "everyone" not in dropped

    kept = _console_rule(principal={"everyone": True, "groups": [], "users": []})
    assert normalise_console_rules([kept])[0]["principal"]["everyone"] is True


def test_user_emails_are_stripped_and_lowercased():
    """``_principal_matches`` compares lowercased emails, so a rule storing
    mixed case matches NOBODY -- silent, and the operator sees their rule
    listed."""
    rule = _console_rule(principal={"everyone": False, "groups": [], "users": ["  Alice@Acme.Example "]})
    assert normalise_console_rules([rule])[0]["principal"]["users"] == ["alice@acme.example"]


def test_an_empty_rule_id_is_dropped_so_the_writer_assigns_one():
    """``build_ruleset_document`` stamps a fresh id only when the key is
    ABSENT; a present-but-empty one would be stored as-is and then fail
    validation."""
    assert "rule_id" not in normalise_console_rules([_console_rule()])[0]
    assert "rule_id" not in normalise_console_rules([_console_rule(rule_id="")])[0]


def test_an_existing_rule_id_is_PRESERVED():
    """The control for the test above. Dropping every rule_id would make each
    save re-mint ids, detaching created_at history on every edit."""
    assert normalise_console_rules([_console_rule(rule_id="r_abc123def456")])[0]["rule_id"] == "r_abc123def456"


def test_a_null_description_is_dropped_but_a_real_one_is_kept():
    assert "description" not in normalise_console_rules([_console_rule(description=None)])[0]
    assert normalise_console_rules([_console_rule()])[0]["description"] == "SRE admin access"


def test_an_unknown_key_is_PASSED_THROUGH_for_the_validator_to_reject():
    """Filtering unknown keys here would hide a rejection the writer should
    see -- a typo'd field silently ignored is how a rule that appears to
    restrict something restricts nothing."""
    assert normalise_console_rules([_console_rule(tyop_action="deny")])[0]["tyop_action"] == "deny"


def test_the_input_is_not_MUTATED():
    """The caller's parsed body is reused (the boundary logs it, the router
    validated it); normalising in place would edit it under them."""
    rule = _console_rule()
    normalise_console_rules([rule])
    assert rule["rule_id"] is None
    assert rule["principal"]["everyone"] is False


def test_a_non_list_and_a_non_dict_rule_are_handled_without_crashing():
    """A malformed rule is PASSED ON to validate_ruleset, not skipped: a
    silently dropped rule would be a partial save reported as success."""
    assert normalise_console_rules("not a list") == []
    assert normalise_console_rules(["not a dict"]) == ["not a dict"]
