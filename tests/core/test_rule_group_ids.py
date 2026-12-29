"""One reader of a rule's ``principal.groups``, shared by the evaluator, the gate and the keyed lookup.

DynamoDB hands a String Set back as a ``set``; the evaluator accepts any iterable, so a lookup that only
reads lists would ask for nothing, the group would never be "live", and a stored DENY would be skipped.
List-like containers must behave identically; any other shape must refuse (fail closed), never skip a deny
and never allow.
"""

import pytest

from src.core import policies
from src.core.policies import named_group_ids, rule_group_ids

G = "11111111-1111-1111-1111-111111111111"
LIVE = {G}

LIST_LIKE = [
    pytest.param(lambda ids: list(ids), id="list"),
    pytest.param(lambda ids: tuple(ids), id="tuple"),
    pytest.param(lambda ids: set(ids), id="set"),
    pytest.param(lambda ids: frozenset(ids), id="frozenset"),
]
BAD_SHAPES = [
    pytest.param(lambda ids: {i: True for i in ids}, id="dict"),
    pytest.param(lambda ids: " ".join(ids), id="str"),
    pytest.param(lambda ids: 7, id="number"),
    pytest.param(lambda ids: [*ids, 5], id="non-string-member"),
]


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


def _install(monkeypatch, rules, default="deny"):
    document = {"policy_id": "ruleset", "version": 1, "default_action": default, "rules": rules}
    monkeypatch.setattr(policies, "get_ruleset", lambda: document)
    monkeypatch.setattr(
        policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": [G]}
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda candidates: set(candidates) & LIVE)


def _decide():
    return policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")


@pytest.mark.parametrize("shape", LIST_LIKE)
def test_a_deny_rule_denies_whatever_list_like_container_holds_its_groups(shape, monkeypatch):
    rules = [
        _rule("deny", shape([f" {G} "]), "r_deny"),
        {**_rule("allow", [G], "r_all"), "principal": {"everyone": True}},
    ]
    _install(monkeypatch, rules)
    decision = _decide()
    assert (decision.action, decision.rule_id) == ("deny", "r_deny")


@pytest.mark.parametrize("shape", LIST_LIKE)
def test_an_allow_rule_allows_whatever_list_like_container_holds_its_groups(shape, monkeypatch):
    _install(monkeypatch, [_rule("allow", shape([G]), "r_allow")])
    decision = _decide()
    assert (decision.action, decision.rule_id) == ("allow", "r_allow")


@pytest.mark.parametrize("shape", BAD_SHAPES)
@pytest.mark.parametrize("action", ["deny", "allow"])
def test_any_other_shape_refuses_instead_of_skipping_or_allowing(shape, action, monkeypatch):
    rules = [_rule(action, shape([G]), "r_bad"), {**_rule("allow", [G], "r_all"), "principal": {"everyone": True}}]
    _install(monkeypatch, rules, default="allow")
    with pytest.raises(ValueError):
        _decide()


def test_the_refusal_reaches_eligible_permissions_as_an_empty_list(monkeypatch):
    _install(monkeypatch, [_rule("deny", {G: True}, "r_bad")], default="allow")
    assert policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly"]) == []
    with pytest.raises(ValueError):
        policies.check_eligibility("dana@acme.example", "aws", "111", "ReadOnly")


@pytest.mark.parametrize("shape", LIST_LIKE)
def test_named_group_ids_reads_every_list_like_container(shape):
    assert named_group_ids([_rule("deny", shape([f" {G} ", ""]), "r")]) == {G}


@pytest.mark.parametrize("value", [None])
def test_absent_groups_are_the_empty_set(value):
    assert rule_group_ids({"principal_without": 1}) == set()
    assert rule_group_ids({"groups": value}) == set()
    assert rule_group_ids(None) == set()


@pytest.mark.parametrize("shape", BAD_SHAPES)
def test_rule_group_ids_raises_on_any_other_shape(shape):
    with pytest.raises(ValueError):
        rule_group_ids({"groups": shape([G])})
    with pytest.raises(ValueError):
        named_group_ids([_rule("deny", shape([G]), "r")])


def test_a_disabled_rule_with_malformed_groups_does_not_refuse(monkeypatch):
    bad = {**_rule("deny", {G: True}, "r_off"), "enabled": False}
    _install(monkeypatch, [bad, _rule("allow", [G], "r_allow")])
    decision = _decide()
    assert (decision.action, decision.rule_id) == ("allow", "r_allow")


def test_a_disabled_rule_with_malformed_groups_is_skipped_by_the_lookup():
    bad = {**_rule("deny", {G: True}, "r_off"), "enabled": False}
    assert named_group_ids([bad, _rule("allow", [G], "r_ok")]) == {G}


def test_an_enabled_malformed_rule_refuses_and_logs_only_its_id(monkeypatch, caplog):
    _install(monkeypatch, [_rule("deny", {G: True}, "r_bad")], default="allow")
    with caplog.at_level("ERROR", logger="src.core.policies"):
        with pytest.raises(ValueError):
            _decide()
    messages = [r.getMessage() for r in caplog.records]
    assert "cloud_access.ruleset.malformed_rule rule_id=r_bad" in messages
    assert not any(G in m for m in messages)
