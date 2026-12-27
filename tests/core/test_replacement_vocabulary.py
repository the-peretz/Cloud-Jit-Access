"""The replace-direction vocabulary and its rollout flag (2026-10-01 port of c28b0d6).

Exact sets, never negations: a negation ("not web") would admit scim and an
absent/blank source. Distinct from MANUAL_APPROVAL_SOURCES on purpose -- equal
in value today, but one is an approval FLOOR and the other a replace
DIRECTION, and the two must be free to diverge.
"""

import pytest

from src.core import flags
from src.core.sources import REPLACEABLE_SOURCES, REPLACING_SOURCES, SOURCES


def test_only_automated_sources_are_replaceable():
    assert REPLACEABLE_SOURCES == frozenset({"mcp", "api"})


def test_only_human_interactive_sources_replace():
    assert REPLACING_SOURCES == frozenset({"web", "slack"})


def test_the_two_sets_are_disjoint_and_inside_the_source_vocabulary():
    assert not (REPLACEABLE_SOURCES & REPLACING_SOURCES)
    assert REPLACEABLE_SOURCES | REPLACING_SOURCES <= SOURCES
    assert "scim" not in REPLACEABLE_SOURCES | REPLACING_SOURCES


def test_the_flag_is_a_dark_rollout_flag():
    flag = flags.FLAGS["requests.replace_automated_pending"]
    assert flag.tier == "rollout"
    assert flag.default is False
    assert flags.env_var_name(flag.name) == "FLAG_REQUESTS_REPLACE_AUTOMATED_PENDING"


def test_the_flag_reads_off_when_its_variable_is_absent(monkeypatch):
    monkeypatch.delenv("FLAG_REQUESTS_REPLACE_AUTOMATED_PENDING", raising=False)
    assert flags.is_enabled("requests.replace_automated_pending") is False


@pytest.mark.parametrize(
    ("replace_flag_state", "expected"),
    [("on", True), ("never_enabled", False), ("killed", False)],
    indirect=["replace_flag_state"],
)
def test_the_flag_reads_correctly_in_every_state(replace_flag_state, expected):
    assert flags.is_enabled("requests.replace_automated_pending") is expected
