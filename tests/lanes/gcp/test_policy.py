import copy
import json
from pathlib import Path

import pytest

from src.core.gcp import binding_title, expiry_expression
from src.lanes.gcp.policy import (
    GuardRefused,
    check_one_binding_change,
    check_prune_one_leftover,
    entries,
    expired_leftover_indexes,
    expiry_epoch,
    held,
    matches,
    tagged_indexes,
    with_binding,
    without_binding,
)

RID = "22222222-2222-4222-8222-222222222222"
TITLE = binding_title(RID)
M = "user:new@acme.example"
E = 1_900_000_000


@pytest.fixture
def rich():
    return json.loads((Path(__file__).parent / "fixtures" / "policy_rich.json").read_text())


def binding(*, role="roles/writer", members=(M,), title=TITLE, expression=None):
    return {
        "role": role,
        "members": list(members),
        "condition": {"title": title, "expression": expression or expiry_expression(E)},
    }


def added(rich):
    return with_binding(rich, role="roles/writer", member=M, request_id=RID, expires_epoch=E)


def test_tag_match_is_exact(rich):
    for title in [TITLE + " ", TITLE + "x", TITLE.upper(), "cab-jit ", " " + TITLE]:
        rich["bindings"].append(binding(title=title))
    assert tagged_indexes(rich, RID) == []


def test_tagged_indexes_finds_the_binding(rich):
    assert tagged_indexes(added(rich), RID) == [3]


def test_add_then_remove_round_trips_to_the_original(rich):
    after = added(rich)
    check_one_binding_change(rich, after, request_id=RID)
    assert without_binding(after, tagged_indexes(after, RID)[0]) == rich


def test_functions_do_not_mutate_their_argument(rich):
    snapshot = copy.deepcopy(rich)
    after = added(rich)
    without_binding(after, 3)
    entries(rich)
    assert rich == snapshot
    after["bindings"][0]["members"].append("user:z@acme.example")
    assert rich == snapshot


def test_with_binding_appends_last_and_sets_version_3(rich):
    rich["version"] = 1
    after = added(rich)
    assert after["version"] == 3
    assert after["bindings"][-1] == binding()
    assert after["etag"] == rich["etag"]


def test_guard_refuses_a_second_change(rich):
    after = added(rich)
    after["bindings"][0]["members"].append("user:x@acme.example")
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_a_write_that_drops_a_condition(rich):
    after = copy.deepcopy(rich)
    del after["bindings"][1]["condition"]
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_a_version_below_3(rich):
    after = {**added(rich), "version": 1}
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_a_change_to_audit_settings(rich):
    after = added(rich)
    after["auditConfigs"] = []
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_a_changed_etag(rich):
    after = added(rich)
    after["etag"] = "other"
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_an_added_binding_with_another_title(rich):
    after = copy.deepcopy(rich)
    after["bindings"].append(binding(title=TITLE + "x"))
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_removing_an_untagged_binding(rich):
    after = copy.deepcopy(rich)
    del after["bindings"][1]
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_removing_another_requests_tagged_binding(rich):
    after = copy.deepcopy(rich)
    del after["bindings"][2]
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_adding_two_bindings(rich):
    after = added(rich)
    after["bindings"].append(binding())
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_reordering_other_bindings(rich):
    after = added(rich)
    after["bindings"][0], after["bindings"][1] = after["bindings"][1], after["bindings"][0]
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, after, request_id=RID)


def test_guard_refuses_swapping_the_tagged_binding_for_a_different_one(rich):
    before = added(rich)
    after = copy.deepcopy(before)
    after["bindings"][-1]["members"] = ["user:other@acme.example"]
    with pytest.raises(GuardRefused):
        check_one_binding_change(before, after, request_id=RID)


def test_guard_allows_removing_the_tagged_binding(rich):
    before = added(rich)
    after = without_binding(before, 3)
    check_one_binding_change(before, after, request_id=RID)


def test_guard_allows_no_change_at_all(rich):
    check_one_binding_change(rich, copy.deepcopy(rich), request_id=RID)


def test_guard_refuses_no_change_when_version_is_below_3(rich):
    rich["version"] = 1
    with pytest.raises(GuardRefused):
        check_one_binding_change(rich, copy.deepcopy(rich), request_id=RID)


def test_without_binding_rejects_a_bad_index(rich):
    with pytest.raises(GuardRefused):
        without_binding(rich, 99)


def test_entries_cover_every_member_type(rich):
    got = entries(rich)
    assert {e["member"].split(":")[0] for e in got} >= {"user", "group", "serviceAccount", "deleted"}
    assert got[0] == {"role": "roles/viewer", "member": "user:a@acme.example", "title": "", "expression": ""}
    assert any(e["title"] == "business hours" for e in got)


def test_matches_needs_role_expression_and_a_single_member():
    b = binding(role="roles/writer", members=[M], title=TITLE, expression=expiry_expression(E))
    assert matches(b, role="roles/writer", expires_epoch=E) is True
    assert matches({**b, "members": [M, "user:x@acme.example"]}, role="roles/writer", expires_epoch=E) is False
    assert matches(b, role="roles/admin", expires_epoch=E) is False
    assert matches(b, role="roles/writer", expires_epoch=E + 60) is False


def test_held_returns_role_members_and_expression(rich):
    assert held(rich["bindings"][0]) == {
        "role": "roles/viewer",
        "members": rich["bindings"][0]["members"],
        "expression": "",
    }
    assert held(binding())["expression"] == expiry_expression(E)


NOW = 1_900_000_000
DAY = 86400
OLD = "33333333-3333-4333-8333-333333333333"
OLD2 = "44444444-4444-4444-8444-444444444444"
ROLE = "roles/writer"


def leftover(rid=OLD, *, age=2 * DAY, **kw):
    return binding(title=binding_title(rid), expression=expiry_expression(NOW - age), **kw)


def indexes(policy, **kw):
    return expired_leftover_indexes(policy, role=ROLE, member=M, now_epoch=NOW, min_age_seconds=DAY, **kw)


def test_expiry_epoch_parses_only_the_bot_format():
    for epoch in (0, E, NOW):
        assert expiry_epoch(expiry_expression(epoch)) == epoch
    assert expiry_epoch(expiry_expression(E) + " && x") is None
    assert expiry_epoch('request.time < timestamp("2030-01-01T00:00:00Z") && x') is None
    assert expiry_epoch('request.time < timestamp("2030-01-01T00:00:00.5Z")') is None
    assert expiry_epoch('request.time < timestamp("2030-13-01T00:00:00Z")') is None
    assert expiry_epoch('request.time <  timestamp("2030-01-01T00:00:00Z")') is None
    assert expiry_epoch("") is None
    assert expiry_epoch(None) is None


def test_only_single_member_expired_tagged_bindings_are_leftovers():
    good = leftover()
    policy = {
        "bindings": [
            good,
            leftover(OLD2, members=(M, "user:other@acme.example")),
            leftover(OLD2, role="roles/reader"),
            leftover(OLD2, members=("user:other@acme.example",)),
            binding(title="", expression=expiry_expression(NOW - 2 * DAY)),
            binding(title="cab-jit not-a-uuid", expression=expiry_expression(NOW - 2 * DAY)),
            binding(title="human " + OLD2, expression=expiry_expression(NOW - 2 * DAY)),
            leftover(OLD2, age=23 * 3600),
            leftover(OLD2, age=-3600),
            binding(title=binding_title(OLD2), expression=expiry_expression(NOW - 2 * DAY) + " && true"),
            {"role": ROLE, "members": [M]},
            leftover(OLD2, age=DAY),
        ]
    }
    assert indexes(policy) == [0, 11]


def test_leftover_member_is_compared_lower_case():
    policy = {"bindings": [leftover(members=("user:New@Acme.example",))]}
    assert indexes(policy) == [0]


def prune_args(**kw):
    return dict(role=ROLE, member=M, now_epoch=NOW, min_age_seconds=DAY, **kw)


def prune_policy():
    return {
        "version": 3,
        "etag": "e",
        "bindings": [
            {"role": "roles/owner", "members": ["user:boss@acme.example"]},
            leftover(OLD),
            leftover(OLD2),
            binding(),
        ],
    }


def test_prune_guard_refuses_anything_but_one_leftover():
    before = prune_policy()
    two = copy.deepcopy(before)
    del two["bindings"][1:3]
    live = copy.deepcopy(before)
    del live["bindings"][3]
    owner = copy.deepcopy(before)
    del owner["bindings"][0]
    etag = without_binding(before, 1)
    etag["etag"] = "other"
    extra = without_binding(before, 1)
    extra["auditConfigs"] = [{"service": "allServices"}]
    low = without_binding(before, 1)
    low["version"] = 1
    reorder = without_binding(before, 1)
    reorder["bindings"].reverse()
    added_one = copy.deepcopy(before)
    added_one["bindings"].append(binding(title=binding_title(OLD)))
    unchanged = copy.deepcopy(before)
    unchanged["version"] = 3
    for after in (two, live, owner, etag, extra, low, reorder, added_one, unchanged):
        with pytest.raises(GuardRefused):
            check_prune_one_leftover(before, after, **prune_args())
    unexpired = {**before, "bindings": [leftover(OLD, age=3600)]}
    with pytest.raises(GuardRefused):
        check_prune_one_leftover(unexpired, without_binding(unexpired, 0), **prune_args())
    with pytest.raises(GuardRefused):
        check_prune_one_leftover(
            before, without_binding(before, 1), **{**prune_args(), "member": "user:x@acme.example"}
        )


def test_prune_guard_accepts_exactly_one_leftover_removed():
    before = prune_policy()
    for i in (1, 2):
        check_prune_one_leftover(before, without_binding(before, i), **prune_args())


def test_a_null_or_missing_condition_title_is_not_a_bot_binding():
    policy = {
        "bindings": [
            {"role": ROLE, "members": [M], "condition": {"title": None, "expression": expiry_expression(1)}},
            {"role": ROLE, "members": [M], "condition": None},
            {"role": ROLE, "members": [M], "condition": {"expression": expiry_expression(1)}},
            leftover(),
        ]
    }
    assert indexes(policy) == [3]
    assert tagged_indexes(policy, RID) == []
