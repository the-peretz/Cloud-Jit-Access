import dataclasses
from datetime import UTC, datetime

import pytest

from src.github_jit import team_models
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.target_kinds import REPOSITORY, TEAM
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, kind_of_intent, team_grant_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.security.evidence import intent_digest

AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:golden")
PERMANENT_INTENT = TeamIntent(
    intent_id="gh_golden",
    identity=IDENTITY,
    actor_id="U1",
    organization_id="10000001",
    team_id="123",
    grant_mode=PERMANENT,
    requested_duration_hours=None,
    justification="golden",
    requested_at=AT,
)
TEMPORARY_INTENT = dataclasses.replace(PERMANENT_INTENT, grant_mode=TEMPORARY, requested_duration_hours=4)


def test_the_permanent_digest():
    assert intent_digest(PERMANENT_INTENT) == "e0b1d5b2e10c9b3daa8c5f9802e5b73bdfcdcceb7147b05d81afd4f2c054f010"


def test_the_temporary_digest():
    assert intent_digest(TEMPORARY_INTENT) == "eb47f2629b006affbb7dff60d1ca7a8832819184fc8054e19d5b7e4269202a1b"


@pytest.mark.parametrize(
    ("mode", "hours"),
    [(PERMANENT, 4), (TEMPORARY, None), (TEMPORARY, 0), (TEMPORARY, True), ("forever", None), ("forever", 4)],
)
def test_mode_and_hours_must_agree(mode, hours):
    with pytest.raises(ValueError):
        dataclasses.replace(PERMANENT_INTENT, grant_mode=mode, requested_duration_hours=hours)


def test_a_team_request_is_self_only_in_one_organization():
    with pytest.raises(ValueError, match="self-only"):
        dataclasses.replace(PERMANENT_INTENT, actor_id="U2")
    with pytest.raises(ValueError, match="organization"):
        dataclasses.replace(PERMANENT_INTENT, organization_id="1")
    assert TEAM_ORGANIZATION_ID == "10000001"


@pytest.mark.parametrize("team_id", ["", "0", "-1", "abc", "1/2", "0123", "\u0661", "123\n", None, 123])
def test_team_id_is_a_positive_number(team_id):
    with pytest.raises(ValueError, match="team_id"):
        dataclasses.replace(PERMANENT_INTENT, team_id=team_id)


@pytest.mark.parametrize(
    "change", [{"intent_id": ""}, {"justification": ""}, {"requested_at": AT.replace(tzinfo=None)}]
)
def test_the_other_fields_are_checked_as_for_a_repository_request(change):
    with pytest.raises(ValueError):
        dataclasses.replace(PERMANENT_INTENT, **change)


def test_the_key_has_four_parts():
    assert PERMANENT_INTENT.entitlement_key() == "team/10000001/123/42"


def test_a_team_request_has_no_repository_or_role():
    assert not {"repository_id", "role"} & {field.name for field in dataclasses.fields(team_models.TeamIntent)}


def test_the_kind_of_an_intent():
    repository = GrantIntent(
        intent_id="gh_golden",
        identity=IDENTITY,
        actor_id="U1",
        organization_id="10000001",
        repository_id="123",
        role="write",
        requested_duration_hours=4,
        justification="golden",
        requested_at=AT,
    )
    assert kind_of_intent(PERMANENT_INTENT) == TEAM
    assert kind_of_intent(repository) == REPOSITORY


def test_the_team_grant_id():
    assert team_grant_id("gh_golden") == "g-gh_golden"
