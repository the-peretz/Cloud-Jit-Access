"""The team form's words, views, parsing and picker list."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

import pytest
from src.core.duration_catalog import DurationPolicy
from src.github_jit.config import GitHubJitConfig
from src.github_jit.policy import validate_requested_duration
from src.github_jit.policy_messages import policy_blocked_message
from src.github_jit.team_catalog import CatalogTeam, TeamSnapshot
from src.github_jit.team_policy import TeamFacts
from src.handlers import github_team

from tests.github_jit.test_team_policy_evaluation import EMAIL, _inputs, _rule

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
CONFIG = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)

POLICY = DurationPolicy(maximum_hours=168, default_hours=9, provider="github-team", catalog_version=1)
DURATIONS = [
    ("1", "1 hour"),
    ("2", "2 hours"),
    ("4", "4 hours"),
    ("8", "8 hours"),
    ("9", "9 hours (default)"),
    ("12", "12 hours"),
    ("24", "1 day"),
    ("48", "2 days"),
    ("72", "3 days"),
    ("168", "7 days"),
    ("permanent", "Permanent (always needs approval)"),
]


class _Identity:
    github_user_id = "42"
    github_login = "octo"


def _blocks(view) -> dict:
    return {block["block_id"]: block for block in view["blocks"] if "block_id" in block}


def test_the_kind_view():
    view = github_team.build_kind_view("meta")

    assert view["callback_id"] == "github_kind_select_modal"
    assert view["private_metadata"] == "meta"
    assert view["submit"]["text"] == "Next"
    block = _blocks(view)["github_kind_block"]
    element = block["element"]
    assert (element["type"], element["action_id"]) == ("radio_buttons", "github_kind_select")
    assert [option["value"] for option in element["options"]] == ["repository", "team"]
    assert element["initial_option"] == element["options"][0]
    assert block["label"]["text"] == "What do you need?"


def test_the_team_view():
    view = github_team.build_team_view(identity=_Identity(), private_metadata="meta", policy=POLICY)

    assert view["callback_id"] == "github_team_details_modal"
    assert len(view["title"]["text"]) <= 24
    blocks = _blocks(view)
    assert list(blocks) == ["team_block", "team_duration_block", "justification_block"]
    assert "delete forks of private repositories" in json.dumps(view)
    team = blocks["team_block"]["element"]
    assert (team["type"], team["action_id"], team["min_query_length"]) == ("external_select", "github_team_select", 0)
    duration = blocks["team_duration_block"]["element"]
    assert duration["action_id"] == "team_duration_select"
    assert [(option["value"], option["text"]["text"]) for option in duration["options"]] == DURATIONS
    assert duration["initial_option"]["value"] == "9"
    assert not any(block.get("optional") for block in view["blocks"])
    assert "github_jit_" not in json.dumps(view)
    assert github_team.TEAM_ERROR_BLOCK_ID == "team_block"


@pytest.mark.parametrize(
    ("maximum", "default", "offered", "initial"),
    [
        # What Terraform seeds by default.
        (1, 1, ["1", "permanent"], "1"),
        (6, 1, ["1", "2", "4", "6", "permanent"], "1"),
        (24, 1, ["1", "2", "4", "8", "12", "24", "permanent"], "1"),
        (400, 200, ["policy", "1", "2", "4", "8", "12", "24", "48", "72", "168", "permanent"], "policy"),
    ],
)
def test_the_choices_stay_within_the_policy(maximum, default, offered, initial):
    policy = DurationPolicy(maximum_hours=maximum, default_hours=default, provider="github-team", catalog_version=1)

    choices, preselected = github_team.duration_choices(policy)

    assert [value for value, _label in choices] == offered
    assert preselected == initial
    for value in offered:
        fields = github_team.parse_team_submission(_document(value))
        if fields["grant_mode"] == "temporary":
            validate_requested_duration(fields["requested_duration_hours"], policy)


def test_without_a_policy_the_role_default_is_offered():
    choices, initial = github_team.duration_choices(None)

    assert [value for value, _label in choices] == ["policy", "permanent"]
    assert initial == "policy"
    fields = github_team.parse_team_submission(_document("policy"))
    assert (fields["grant_mode"], fields["requested_duration_hours"]) == ("temporary", None)


@pytest.mark.parametrize(
    ("kind", "target"), [("team", "team"), ("repository", "role")]
)
def test_an_over_limit_refusal_names_the_limit(kind, target):
    message = policy_blocked_message("duration_above_maximum", target_kind=kind, maximum_hours=1)

    assert f"for this {target}" in message
    assert "is 1 hour." in message


def _document(duration="9", *, drop=None) -> dict:
    values = {
        "team_block": {"github_team_select": {"selected_option": {"value": "7"}}},
        "team_duration_block": {"team_duration_select": {"selected_option": {"value": duration}}},
        "justification_block": {"justification_input": {"value": "  on call  "}},
    }
    if drop:
        del values[drop]
    return {"view": {"private_metadata": json.dumps({"mac": "x"}), "state": {"values": values}}}


@pytest.mark.parametrize(("value", "_label"), DURATIONS)
def test_every_offered_duration_parses(value, _label):
    fields = github_team.parse_team_submission(_document(value))

    permanent = value == "permanent"
    assert fields == {
        "team_id": "7",
        "grant_mode": "permanent" if permanent else "temporary",
        "requested_duration_hours": None if permanent else int(value),
        "justification": "on call",
        "metadata": {"mac": "x"},
    }


@pytest.mark.parametrize("value", ["default", "169", "Permanent", "09", " 9", "", None, 9])
def test_an_unknown_duration_is_refused(value):
    with pytest.raises(ValueError, match="duration"):
        github_team.parse_team_submission(_document(value))


@pytest.mark.parametrize("block", ["team_block", "team_duration_block", "justification_block"])
def test_a_missing_field_is_refused(block):
    with pytest.raises(ValueError, match="Slack"):
        github_team.parse_team_submission(_document(drop=block))


def _snapshot(*teams, members_write=True, published_at=NOW) -> TeamSnapshot:
    """``(team_id, name, member_ids)`` triples; every team requestable by its facts."""
    entries = {
        team_id: CatalogTeam(
            TeamFacts(team_id, name, f"slug{team_id}", "closed", "organization", None),
            None,
            None if members is None else frozenset(members),
        )
        for team_id, name, members in teams
    }
    return TeamSnapshot(MappingProxyType(entries), members_write, published_at)


def _options(snapshot, *, held=(), query="", user="42", opened=lambda _team_id: True):
    options = github_team.team_options(
        snapshot, github_user_id=user, held_team_ids=set(held), opened=opened, query=query, now=NOW, config=CONFIG
    )
    return [(option["value"], option["text"]["text"]) for option in options]


def test_the_picker_lists_only_what_can_be_requested():
    snapshot = _snapshot((7, "Zeta", []), (8, "alpha", []), (9, "mine", ["42"]), (10, "unknown", None))

    assert _options(snapshot) == [("8", "alpha"), ("10", "unknown"), ("7", "Zeta")]
    assert _options(snapshot, held={"9"}) == [("8", "alpha"), ("9", "mine"), ("10", "unknown"), ("7", "Zeta")]
    assert _options(snapshot, query=" ZE ") == [("7", "Zeta")]


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot((7, "Zeta", []), members_write=False),
        _snapshot((7, "Zeta", []), published_at=NOW - timedelta(days=1)),
    ],
)
def test_a_list_that_cannot_be_used_offers_nothing(snapshot):
    assert _options(snapshot, held={"7"}) == []


def test_option_limits_and_untrusted_names():
    teams = [(1000 + n, f"team {n:03d}", []) for n in range(130)]
    teams += [(1, "x" * 76, []), (2, "   ", []), (3, "<!channel> *a*", [])]

    options = github_team.team_options(
        _snapshot(*teams),
        github_user_id="42",
        held_team_ids=set(),
        opened=lambda _team_id: True,
        query="",
        now=NOW,
        config=CONFIG,
    )

    assert len(options) == 100
    assert {option["text"]["type"] for option in options} == {"plain_text"}
    values = {option["value"] for option in options}
    assert not values & {"1", "2"}
    assert options[0]["text"]["text"] == "<!channel> *a*"


def test_long_names_are_logged_once_by_id(caplog):
    snapshot = _snapshot((1, "x" * 76, []), (2, "y" * 80, []), (3, "ok", []), (4, "z" * 76, ["42"]))

    assert _options(snapshot) == [("3", "ok")]

    (line,) = [r.getMessage() for r in caplog.records]
    assert line == "github_jit.team_picker.names_too_long team_ids=1,2"
    assert "xxx" not in line


def test_no_long_name_logs_nothing(caplog):
    _options(_snapshot((3, "ok", [])), query="zzz")

    assert caplog.records == []


@pytest.mark.parametrize(
    "reason",
    [
        "requester_inactive",
        "ineligible_request",
        "duration_catalog_unconfigured",
        "duration_catalog_invalid",
        "unknown_role",
        "invalid_duration",
        "duration_above_maximum",
        "invalid_target",
        "something_new",
    ],
)
def test_no_policy_text_speaks_of_repositories_or_shows_a_code(reason):
    text = github_team.policy_message(reason)

    assert text
    assert "repositor" not in text.lower()
    assert reason not in text


def test_read_usable_teams():
    from botocore.exceptions import ClientError
    from src.github_jit.team_catalog import TeamListUnavailable

    fresh = _snapshot((7, "Zeta", []))
    assert github_team.read_usable_teams(lambda: fresh, now=NOW) is fresh

    def raising(error):
        def read():
            raise error

        return read

    for read, cause in (
        (raising(KeyError("X")), "configuration"),
        (lambda: _snapshot((7, "Zeta", []), members_write=False), "members_write_missing"),
        (lambda: _snapshot((7, "Zeta", []), published_at=NOW - timedelta(days=1)), "stale"),
    ):
        with pytest.raises(TeamListUnavailable) as caught:
            github_team.read_usable_teams(read, now=NOW)
        assert caught.value.cause == cause

    with pytest.raises(ClientError):
        github_team.read_usable_teams(raising(ClientError({"Error": {"Code": "Throttling"}}, "Query")), now=NOW)


# -- what the access rules open --------------------------------------------------


@pytest.mark.parametrize(
    ("team_id", "opened"),
    [("7", True), ("8", True), ("901", False), ("902", False)],
    ids=["allow", "require_approval", "deny", "no_rule"],
)
def test_opened_by_rules(team_id, opened):
    rules = [
        _rule(accounts=["7"]),
        _rule(action="require_approval", accounts=["8"]),
        _rule(action="deny", accounts=["901"]),
    ]

    assert github_team.opened_by_rules(_inputs(rules=rules), email=EMAIL)(team_id) is opened


def test_an_inactive_person_has_nothing_opened():
    inputs = _inputs(rules=[_rule(accounts=["*"])], group_ids=None)

    assert github_team.opened_by_rules(inputs, email=EMAIL)("7") is False


def test_offered_teams_applies_the_rules_to_held_teams_too():
    snapshot = _snapshot((7, "free", []), (8, "closed", []), (9, "mine", ["42"]), (10, "other", ["42"]))

    offered = github_team.offered_teams(
        snapshot, github_user_id="42", held={"9"}, opened={"7", "10"}.__contains__, now=NOW, config=CONFIG
    )

    assert [team.facts.team_id for team in offered] == [7]
