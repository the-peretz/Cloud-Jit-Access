"""Eligibility resolves the live set for the groups the rules NAME, not the whole directory."""

import pytest

from src.core import policies, policy_store
from src.core.policies import RulesetSnapshot, named_group_ids

G1, G2, G_GONE = (
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "33333333-3333-3333-3333-333333333333",
)


def _rule(groups, **extra):
    return {
        "rule_id": extra.pop("rule_id", "r1"),
        "providers": ["aws"],
        "accounts": ["*"],
        "permissions": ["*"],
        "principal": {"groups": groups, "users": []},
        "action": "allow",
        "enabled": True,
        **extra,
    }


def _ruleset(rules):
    return {"policy_id": "ruleset", "version": 1, "default_action": "deny", "rules": rules}


class TestNamedGroupIds:
    def test_collects_every_named_group_across_rules(self):
        rules = [_rule([G1], rule_id="a"), _rule([G2, G1], rule_id="b", enabled=False)]
        assert named_group_ids(rules) == {G1, G2}

    @pytest.mark.parametrize(
        "bad",
        [
            None,
            "x",
            5,
            [None, 3, "s"],
            [{"principal": None}],
            {"principal": {"groups": ["g-1"]}},
        ],
    )
    def test_a_non_list_document_or_non_dict_rule_is_left_to_the_evaluator(self, bad):
        assert named_group_ids(bad) == set()

    def test_blank_entries_are_dropped_but_a_non_string_member_refuses(self):
        assert named_group_ids([{"principal": {"groups": [G1, "", "  "]}}]) == {G1}
        with pytest.raises(ValueError):
            named_group_ids([{"principal": {"groups": [G1, None, 7]}}])
        with pytest.raises(ValueError):
            named_group_ids([{"principal": {"groups": "g-1"}}])


def test_the_snapshot_reads_only_named_groups(monkeypatch):
    seen = []
    monkeypatch.setattr(
        policies, "get_scim_group_ids", lambda candidates: seen.append(set(candidates)) or set(candidates)
    )
    snapshot = RulesetSnapshot(_ruleset([_rule([G1]), _rule([G2], rule_id="r2")]))

    assert snapshot.live_group_ids() == {G1, G2}
    snapshot.live_group_ids()
    assert seen == [{G1, G2}]


def test_a_deleted_named_group_never_matches(monkeypatch):
    rs = _ruleset([_rule([G_GONE])])
    monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
    monkeypatch.setattr(
        policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": [G_GONE]}
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda candidates: set(candidates) - {G_GONE})

    assert policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly").action == "deny"


def test_a_lookup_failure_still_raises(monkeypatch):
    def fail(candidates):
        raise RuntimeError("scim group lookup incomplete")

    monkeypatch.setattr(policies, "get_scim_group_ids", fail)
    snapshot = RulesetSnapshot(_ruleset([_rule([G1])]))
    for _ in range(2):
        with pytest.raises(RuntimeError, match="incomplete"):
            snapshot.live_group_ids()


def test_policy_store_delegates_to_the_keyed_wrapper(monkeypatch):
    seen = []
    monkeypatch.setattr(
        policy_store.scim_store, "existing_group_ids", lambda candidates: seen.append(set(candidates)) or {G1}
    )
    assert policy_store.get_scim_group_ids({G1, G2}) == {G1}
    assert seen == [{G1, G2}]


def test_admin_validation_still_refuses_a_missing_group():
    with pytest.raises(ValueError, match="exist"):
        policies.build_ruleset_document(
            "deny",
            [_rule([G_GONE])],
            expected_version=1,
            updated_by="a@acme.example",
            live_group_ids=set(),
            current=None,
        )
