import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.github_jit.team_policy import PINNED_TEAM_IDS, TeamFacts, block_reason


def team(team_id, name, *, slug=None, privacy="closed", team_type="organization", parent=None):
    return TeamFacts(team_id, name, slug or name.strip().lower().replace(" ", "-"), privacy, team_type, parent)


def reason(target, *others):
    return block_reason(target.team_id, {t.team_id: t for t in (target, *others)})


def test_an_ordinary_team_is_requestable():
    assert reason(team(1, "FinOps")) is None


@pytest.mark.parametrize(
    ("name", "slug"),
    [
        ("Team-SRE", "team-sre"),
        ("team-sre", "team-sre"),
        ("  TEAM-SRE", "team-sre"),
        ("Team\u2013SRE", "team-sre"),
        ("Team SRE", "team-sre"),
        ("Team-SRE", "renamed"),
    ],
)
def test_the_team_prefix_blocks_by_name_or_slug(name, slug):
    assert reason(team(1, name, slug=slug)) == "name_prefix"


@pytest.mark.parametrize("name", ["example group 12-team", "Research Team", "Teamwork", "DevOps"])
def test_team_elsewhere_in_the_name_is_not_blocked(name):
    assert reason(team(1, name)) is None


@pytest.mark.parametrize("name", ["GH-Admins", "gh-admins", "Managed Teams"])
def test_pinned_names_block_under_any_id(name):
    assert reason(team(1, name)) == "pinned_team"


@pytest.mark.parametrize("team_id", sorted(PINNED_TEAM_IDS))
def test_every_pinned_id_blocks_after_a_rename_and_a_move(team_id):
    assert reason(team(team_id, "Renamed")) == "pinned_team"


def test_the_pin_list_is_the_owners_33_plus_the_two_roots():
    assert len(PINNED_TEAM_IDS) == 35
    assert {"example group 01", "org-owner", "example group 02", "example group 03"} <= set(PINNED_TEAM_IDS.values())
    assert PINNED_TEAM_IDS[80000035] == "GH-Admins"
    assert PINNED_TEAM_IDS[80000004] == "Managed Teams"


@pytest.mark.parametrize("privacy", ["secret", "", "something-new"])
def test_only_a_closed_team_is_requestable(privacy):
    assert reason(team(1, "FinOps", privacy=privacy)) == "secret"


@pytest.mark.parametrize("team_type", ["enterprise", "", "something-new"])
def test_only_an_organization_team_is_requestable(team_type):
    assert reason(team(1, "FinOps", team_type=team_type)) == "enterprise_managed"


def test_a_descendant_of_a_blocked_team_is_blocked_at_any_depth():
    root, middle, leaf = team(1, "Team-Root"), team(2, "Middle", parent=1), team(3, "Leaf", parent=2)
    assert reason(leaf, middle, root) == "ancestor_blocked"


@pytest.mark.parametrize(
    "parent",
    [
        team(80000035, "Renamed"),
        team(1, "Managed Teams"),
        team(1, "FinOps", privacy="secret"),
        team(1, "FinOps", team_type="enterprise"),
    ],
    ids=["pinned_id", "pinned_name", "secret", "enterprise"],
)
def test_a_parent_blocked_for_any_reason_blocks_the_child(parent):
    assert reason(team(2, "New Team", parent=parent.team_id), parent) == "ancestor_blocked"


def test_a_child_of_an_ordinary_team_is_requestable():
    assert reason(team(2, "sdet", parent=1), team(1, "example group 12_detection")) is None


def test_a_missing_parent_and_a_cycle_are_blocked():
    assert reason(team(2, "Orphan", parent=99)) == "ancestors_unresolved"
    assert reason(team(1, "A", parent=2), team(2, "B", parent=1)) == "ancestors_unresolved"
    assert reason(team(1, "Self", parent=1)) == "ancestors_unresolved"


def test_a_cycle_that_never_returns_to_the_requested_team_is_blocked():
    class BoundedTeams(dict):
        lookups = 0

        def get(self, key, default=None):
            # Without the loop guard the walk never ends; fail instead of hanging.
            self.lookups += 1
            if self.lookups > 10:
                raise AssertionError("parent walk did not stop at the cycle")
            return super().get(key, default)

    a, b, c = team(1, "A", parent=2), team(2, "B", parent=3), team(3, "C", parent=2)
    assert block_reason(1, BoundedTeams({t.team_id: t for t in (a, b, c)})) == "ancestors_unresolved"


def test_a_team_not_in_the_list_is_blocked():
    assert block_reason(5, {}) == "unknown_team"


@pytest.mark.parametrize("slug", ["gh-admins", "managed-teams"])
def test_a_pinned_slug_alone_blocks(slug):
    assert reason(team(1, "Renamed", slug=slug)) == "pinned_team"


def test_the_prefix_ignores_case_and_surrounding_spaces_in_the_name():
    assert reason(team(1, "  Team-X ", slug="renamed")) == "name_prefix"


def test_the_pinned_ids_cannot_be_changed_at_run_time():
    with pytest.raises(TypeError):
        PINNED_TEAM_IDS[1] = "FinOps"


def test_without_name_rules_only_ids_block_by_name(monkeypatch):
    from src.github_jit import team_policy

    monkeypatch.setattr(team_policy, "NAME_RULES", team_policy._name_rules("{}"))

    for name in ("team-payments", "GH-Admins", "Managed Teams"):
        assert reason(team(1, name)) is None
    assert reason(team(2, "payments-oncall", parent=1), team(1, "team-payments")) is None
    assert reason(team(min(PINNED_TEAM_IDS), "Renamed")) == "pinned_team"


@pytest.mark.parametrize(
    "raw", ["", "[]", '{"names": "x"}', '{"prefixes": [""]}', '{"slugs": [1]}', '{"prefix": ["x"]}']
)
def test_unreadable_name_rules_block_all_grants(monkeypatch, raw):
    from src.github_jit import team_policy

    monkeypatch.setattr(team_policy, "NAME_RULES", team_policy._name_rules(raw))

    assert reason(team(1, "Ordinary")) == "unconfigured"


@pytest.mark.parametrize(("rules", "configured"), [(None, "False"), ("{}", "True")])
def test_unset_name_rules_block_all_grants(rules, configured):
    env = {**os.environ}
    env.pop("GITHUB_BLOCKED_TEAM_NAME_RULES", None)
    if rules is not None:
        env["GITHUB_BLOCKED_TEAM_NAME_RULES"] = rules
    done = subprocess.run(
        [sys.executable, "-c", "from src.github_jit import team_policy as p; print(p.team_policy_configured())"],
        cwd=Path(__file__).resolve().parents[2],
        env={**env, "GITHUB_TEAM_ORGANIZATION_ID": "10000001", "GITHUB_BLOCKED_TEAM_IDS": "1"},
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert done.stdout.strip() == configured, done.stderr


def test_invalid_team_policy_blocks_all_grants(monkeypatch):
    from src.github_jit import team_policy

    for raw in ("", "0", "-1", "3,", "1,02", "3,4.5", "2,bad"):
        monkeypatch.setattr(team_policy, "PINNED_TEAM_IDS", team_policy._blocked_teams(raw, "{}"))
        assert reason(team(1, "Ordinary")) == "unconfigured"
    monkeypatch.setattr(team_policy, "PINNED_TEAM_IDS", team_policy._blocked_teams("2, 3", "invalid"))
    assert reason(team(1, "Ordinary")) is None
    assert reason(team(2, "Ordinary")) == "pinned_team"
    monkeypatch.setattr(team_policy, "TEAM_ORGANIZATION_ID", "")
    assert reason(team(1, "Ordinary")) == "unconfigured"
