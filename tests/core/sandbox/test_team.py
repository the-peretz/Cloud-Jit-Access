"""Team resolution for an AWS sandbox lease (Plan 2, Task 4).

A person's team is their directory's ``Team-*`` group display names, prefix
stripped. The reads here are strict: a directory read failure is a retryable
``Transient``, never an empty team list (which would read as the "ask IT to
add you to a team" refusal and send a person to the wrong place).
"""

import pytest

from src.core.errors import Transient
from src.core.sandbox import team

GROUPS = {
    "g-platform": {"scim_id": "g-platform", "display_name": "Team-Platform"},
    "g-sales": {"scim_id": "g-sales", "display_name": "Team-Sales-Engineer"},
    "g-presales": {"scim_id": "g-presales", "display_name": "Team-PreSalesEngineer"},
    "g-all": {"scim_id": "g-all", "display_name": "Everyone"},
    "g-lower": {"scim_id": "g-lower", "display_name": "team-lowercase"},
    "g-bare": {"scim_id": "g-bare", "display_name": "Team-"},
    "g-blank": {"scim_id": "g-blank", "display_name": None},
}


@pytest.fixture
def directory(monkeypatch):
    """A fake SCIM directory behind ``core.scim_store``'s two readers."""
    state = {"users": {}, "reads": []}

    def user_by_email(email):
        state["reads"].append(email)
        return state["users"].get(email)

    monkeypatch.setattr(team.scim_store, "get_user_record_by_email", user_by_email)
    monkeypatch.setattr(team.scim_store, "get_group_record", lambda scim_id: GROUPS.get(scim_id))
    return state


def _user(group_ids, *, active=True):
    return {"scim_id": "u1", "active": active, "group_ids": group_ids}


def test_one_team_group_is_returned_with_the_prefix_stripped(directory):
    directory["users"]["alice@example.com"] = _user(["g-platform"])

    assert team.teams_for("alice@example.com") == ["Platform"]


def test_several_teams_come_back_sorted(directory):
    directory["users"]["alice@example.com"] = _user(["g-sales", "g-platform", "g-presales"])

    assert team.teams_for("alice@example.com") == ["Platform", "PreSalesEngineer", "Sales-Engineer"]


def test_non_team_groups_are_ignored_and_the_prefix_is_case_sensitive(directory):
    directory["users"]["alice@example.com"] = _user(["g-all", "g-lower", "g-platform"])

    assert team.teams_for("alice@example.com") == ["Platform"]


def test_a_group_named_only_the_prefix_or_without_a_name_is_not_a_team(directory):
    directory["users"]["alice@example.com"] = _user(["g-bare", "g-blank"])

    assert team.teams_for("alice@example.com") == []


def test_a_user_in_no_team_group_gets_an_empty_list(directory):
    directory["users"]["alice@example.com"] = _user(["g-all"])

    assert team.teams_for("alice@example.com") == []


def test_an_unknown_user_gets_an_empty_list(directory):
    assert team.teams_for("ghost@example.com") == []


def test_an_inactive_user_gets_an_empty_list(directory):
    directory["users"]["alice@example.com"] = _user(["g-platform"], active=False)

    assert team.teams_for("alice@example.com") == []


def test_a_dangling_group_id_is_skipped(directory):
    directory["users"]["alice@example.com"] = _user(["g-gone", "g-platform"])

    assert team.teams_for("alice@example.com") == ["Platform"]


def test_the_email_is_lowercased_and_stripped_before_the_index_read(directory):
    directory["users"]["alice@example.com"] = _user(["g-platform"])

    assert team.teams_for("  Alice@Example.COM ") == ["Platform"]
    assert directory["reads"] == ["alice@example.com"]


def test_a_user_read_failure_is_transient_directory_unavailable(monkeypatch):
    def boom(email):
        raise RuntimeError("dynamodb throttled")

    monkeypatch.setattr(team.scim_store, "get_user_record_by_email", boom)

    with pytest.raises(Transient) as raised:
        team.teams_for("alice@example.com")

    assert raised.value.reason_code == "directory_unavailable"


def test_a_group_read_failure_is_transient_directory_unavailable(directory, monkeypatch):
    directory["users"]["alice@example.com"] = _user(["g-platform"])

    def boom(scim_id):
        raise RuntimeError("dynamodb throttled")

    monkeypatch.setattr(team.scim_store, "get_group_record", boom)

    with pytest.raises(Transient) as raised:
        team.teams_for("alice@example.com")

    assert raised.value.reason_code == "directory_unavailable"


def test_a_blank_email_has_no_team_and_reads_nothing(directory):
    assert team.teams_for("   ") == []
    assert directory["reads"] == []
