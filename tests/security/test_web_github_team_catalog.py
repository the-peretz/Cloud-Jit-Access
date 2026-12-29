# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""``GET /v1/github/team-catalog``: every published team the organization can see, for whoever writes the access rules.

The real route, permission check and team list run on moto. The signed-in person is a real web assertion.
"""

from __future__ import annotations

import json
from datetime import timedelta

import boto3
import pytest
from src.core.policies import _TEAM_ACCOUNT_ID
from src.github_jit.team_models import is_team_id
from src.github_jit.team_policy import PINNED_TEAM_IDS

from tests.github_jit.test_app_authority_teams import TEAM
from tests.github_jit.test_team_catalog import run, standard_teams, team_row
from tests.security.test_team_email_submit import (  # noqa: F401 -- fixtures
    _real_kill_switch_seam,
    assert_no_ordinary_team_clients,
    web,
)
from tests.security.test_web_github_boundary import ASSERTED_EMAIL, _web_event, asserted_human  # noqa: F401

PATH = "/v1/github/team-catalog"
SECRET_TEAM = 901
BLOCKED_CHILD = 902
PINNED_TEAM = next(iter(PINNED_TEAM_IDS))


@pytest.fixture
def signed_in(web, asserted_human, monkeypatch):
    """Sign in as a given kind of person. An administrator unless a test says otherwise."""
    from src.security import web_ingress

    def sign_in(**identity):
        identity.setdefault("email", ASSERTED_EMAIL)
        monkeypatch.setattr(web_ingress, "authenticate_human", lambda _: asserted_human.identity(**identity))

    sign_in(is_admin=True)
    return sign_in


def _get(*, bearer: str = "Bearer mat_abc_def") -> dict:
    from src import app_identity_boundary as boundary

    return boundary.handle_web_request(_web_event(method="GET", path=PATH, body=b"", bearer=bearer))


def _json(response: dict) -> dict:
    return json.loads(response["body"])


def _teams(response: dict) -> dict:
    assert response["statusCode"] == 200, response
    return {team["team_id"]: team for team in _json(response)["teams"]}


def test_the_catalog_needs_the_rules_permission(signed_in):
    signed_in()
    member = _get()
    assert (member["statusCode"], _json(member).get("teams")) == (403, None)

    # A console role for every area but rules is not enough.
    signed_in(console_scopes=("console:workflows:edit", "console:audit:read", "console:requests:read"))
    assert _get()["statusCode"] == 403

    for allowed in (
        {"is_admin": True},
        {"console_scopes": ("console:rules:read",)},
        {"console_scopes": ("console:rules:edit",)},
    ):
        signed_in(**allowed)
        assert TEAM in _teams(_get()), allowed


@pytest.mark.parametrize(
    "identity",
    [{"is_admin": True, "agent_context": True}, {"is_admin": True, "first_party": False}],
)
def test_an_agent_cannot_read_the_catalog(signed_in, identity):
    signed_in(**identity)

    response = _get()

    assert (response["statusCode"], _json(response)["code"]) == (403, "github_requires_human")


def test_an_api_key_cannot_read_the_catalog(signed_in):
    response = _get(bearer="Bearer cab_abc_def")

    assert (response["statusCode"], _json(response)["code"]) == (403, "github_requires_human")


def test_a_refused_caller_does_not_read_the_list(signed_in, monkeypatch):
    from src import app_identity_boundary as boundary

    monkeypatch.setattr(boundary, "_read_email_surface_teams", lambda: pytest.fail("the list was read"))
    signed_in()

    assert _get()["statusCode"] == 403


@pytest.mark.parametrize("value", ["16", "016", "0", "", "+7", "1_2", "\u0667", "7.0", "7\n", " 7"])
def test_a_team_id_means_the_same_everywhere(value):
    assert bool(_TEAM_ACCOUNT_ID.fullmatch(value)) == is_team_id(value) == (value == "16")


def test_visible_teams_are_listed_with_whether_they_are_blocked(web, signed_in):
    web.publish(
        *standard_teams(),
        team_row(SECRET_TEAM, "quiet-team", privacy="secret"),
        team_row(BLOCKED_CHILD, "child", parent=PINNED_TEAM),
        at=web.now + timedelta(seconds=1),
    )

    teams = _teams(_get())

    assert teams[TEAM] == {"team_id": TEAM, "name": f"team{TEAM}", "slug": f"team{TEAM}", "blocked": False}
    for blocked in (BLOCKED_CHILD, PINNED_TEAM):
        assert teams[str(blocked)]["blocked"] is True, blocked
    # A secret team is not the whole organization's to see: not even its name leaves.
    assert str(SECRET_TEAM) not in teams
    assert "quiet-team" not in _get()["body"]
    names = [team["name"].casefold() for team in _json(_get())["teams"]]
    assert names == sorted(names)
    assert_no_ordinary_team_clients()


def test_no_team_members_are_returned(signed_in):
    body = _json(_get())

    assert set(body) == {"teams", "published_at"}
    assert body["teams"]
    for team in body["teams"]:
        assert set(team) == {"team_id", "name", "slug", "blocked"}


@pytest.mark.parametrize("how", ["on", "never_enabled", "killed"])
def test_the_catalog_ignores_the_flag(web, signed_in, how):
    if how != "on":
        web.turn_off(how)

    assert TEAM in _teams(_get())


def test_the_catalog_ignores_paused_intake_and_web_requests(web, signed_in, monkeypatch):
    for name in ("github_jit.accept_requests", "github_jit.web_requests"):
        web.kill(name)

    assert TEAM in _teams(_get())


@pytest.mark.parametrize("age_days, members_write", [(30, True), (0, False)])
def test_a_list_no_request_can_use_is_still_shown(web, signed_in, age_days, members_write):
    web.unpublish()
    run(web.catalog, now=web.now - timedelta(days=age_days), members_write=members_write)

    assert TEAM in _teams(_get())


def _unreadable(response: dict) -> None:
    assert (response["statusCode"], _json(response)["code"]) == (503, "github_catalog_unavailable"), response


def test_no_published_list_is_unavailable(web, signed_in):
    web.unpublish()

    _unreadable(_get())


def test_a_damaged_list_is_unavailable(web, signed_in):
    table = boto3.resource("dynamodb", region_name="us-east-1").Table("catalog")
    row = next(item for item in table.scan()["Items"] if item["sk"] == f"TEAM#{TEAM}")
    table.delete_item(Key={"pk": row["pk"], "sk": row["sk"]})

    _unreadable(_get())


def test_a_store_fault_is_unavailable(web, signed_in):
    boto3.client("dynamodb", region_name="us-east-1").delete_table(TableName="catalog")

    _unreadable(_get())


def test_an_unexpected_failure_answers_busy(signed_in, monkeypatch, caplog):
    from src.security import admin_authoring

    def fail(*_args):
        raise RuntimeError("boom-detail")

    monkeypatch.setattr(admin_authoring, "require_authoring_permission", fail)

    response = _get()

    assert (response["statusCode"], _json(response)["code"]) == (503, "github_busy")
    assert "boom-detail" not in response["body"]
    assert "github_jit.web.unexpected_failure route=team_catalog exception_class=RuntimeError" in caplog.text
