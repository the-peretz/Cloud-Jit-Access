"""One group-id normaliser shared by the evaluator, the validator, the lookup and authoring.

The evaluator strips each id it matches, so the keyed lookup must ask for the same stripped ids: a padded
id in a DENY rule that is looked up unstripped is never "live", the deny stops applying, and a broader
allow below it takes over.
"""

import pytest

from src.core import policies
from src.core.policies import normalise_group_id, named_group_ids, validate_ruleset

G = "11111111-1111-1111-1111-111111111111"
LIVE = {G}


def _rule(action, groups, rule_id):
    return {
        "rule_id": rule_id,
        "providers": ["aws"],
        "accounts": ["*"],
        "permissions": ["*"],
        "principal": {"groups": groups, "users": []},
        "action": action,
        "enabled": True,
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [(" 11111111-1111-1111-1111-111111111111 ", G), (G, G), ("", None), ("   ", None), (None, None), (5, None)],
)
def test_normalise_group_id(value, expected):
    assert normalise_group_id(value) == expected


def test_named_group_ids_returns_stripped_ids():
    assert named_group_ids([_rule("deny", [f"  {G}\t", "  "], "r")]) == {G}


def test_a_deny_rule_with_a_padded_group_id_still_denies(monkeypatch):
    rules = [
        _rule("deny", [f" {G} "], "r_deny"),
        {**_rule("allow", [G], "r_allow"), "principal": {"everyone": True}},
    ]
    document = {"policy_id": "ruleset", "version": 1, "default_action": "deny", "rules": rules}
    monkeypatch.setattr(policies, "get_ruleset", lambda: document)
    monkeypatch.setattr(
        policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": [G]}
    )
    # A faithful keyed lookup: it returns only the ids it was asked for that exist.
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda candidates: set(candidates) & LIVE)

    decision = policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")
    assert (decision.action, decision.rule_id) == ("deny", "r_deny")


def test_the_validator_accepts_a_padded_id_of_an_existing_group():
    validate_ruleset("deny", [_rule("allow", [f" {G} "], "r")], live_group_ids=LIVE)


@pytest.mark.parametrize("bad", [{"a": 1}, G, 5, [G, 5], [G, None]])
@pytest.mark.parametrize("enabled", [True, False])
def test_a_malformed_groups_field_is_refused_at_authoring_even_when_disabled(bad, enabled):
    rule = _rule("allow", bad, "r")
    rule["enabled"] = enabled
    with pytest.raises(ValueError):
        validate_ruleset("deny", [rule], live_group_ids=LIVE)


def test_a_well_formed_padded_list_is_accepted_and_stays_readable_as_stripped_ids():
    rule = _rule("allow", [f" {G} "], "r")
    validate_ruleset("deny", [rule], live_group_ids=LIVE)
    assert policies.rule_group_ids(rule["principal"]) == {G}
