import pytest
from src.github_jit.target_kinds import INVALID, REPOSITORY, TEAM, target_kind_of


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        ({}, REPOSITORY),
        ({"target_kind": "repository"}, REPOSITORY),
        ({"target_kind": "team"}, TEAM),
        ({"target_kind": "future"}, "future"),
        ({"target_kind": None}, INVALID),
        ({"target_kind": ""}, INVALID),
        ({"target_kind": 1}, INVALID),
    ],
)
def test_only_an_absent_kind_defaults_to_repository(item, expected):
    assert target_kind_of(item) == expected
