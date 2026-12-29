# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""Team requests in "my requests": the list, one request, and who sees what."""

from __future__ import annotations

import dataclasses
import json
from datetime import timedelta

from src.github_jit.team_models import PERMANENT, TEMPORARY
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.security import github_my_requests
from src.security.deadline import Deadline

from tests.security.test_team_boundary_wiring import TEAM
from tests.security.test_team_email_submit import (  # noqa: F401 -- fixtures
    EMAIL,
    USER_ID,
    _real_kill_switch_seam,
    web,
)
from tests.security.test_web_github_boundary import _web_event, asserted_human  # noqa: F401 -- fixture

TEAM_KEYS = {
    "target_kind",
    "request_id",
    "organization_id",
    "organization_login",
    "team_id",
    "team_name",
    "grant_mode",
    "status",
    "status_reason",
    "source",
    "requested_at",
    "requested_duration_hours",
    "approved_duration_hours",
    "expires_at",
}


def _collaborators(web, **changes):
    deps = web.services().deps
    followup = web.boundary._followup_deps(email_surface_deps=deps)
    from src.security.github_followup import read_snapshot

    arguments = {
        "read_state": lambda intent_id: read_snapshot(intent_id, followup),
        "login_for": deps.organizations.login_for,
        "repository_name": lambda organization_id, repository_id: "acmesecurity/repo-one",
        "team_name": followup.team_name,
    }
    arguments.update(changes)
    return deps, arguments


def _list(web, email=EMAIL, **changes):
    deps, arguments = _collaborators(web, **changes)
    store = web.boundary._get_email_surface_stores()["authority_store"]
    return github_my_requests.list_my_requests(
        email,
        limit=20,
        deadline=Deadline.start(budget_seconds=12.0),
        organizations=deps.organizations,
        resolve_subject=lambda _email, _organization_id: USER_ID,
        query_subject=lambda subject, limit: store.query_subject_intent_ids(subject, limit=limit),
        **arguments,
    )


def _one(web, intent_id, email=EMAIL, **changes):
    _deps, arguments = _collaborators(web, **changes)
    return github_my_requests.get_my_request(email, intent_id, **arguments)


def _later(web, minutes):
    web.now = web.now + timedelta(minutes=minutes)


def _submit_repository(web):
    """A stored repository request of the same person."""
    intent = web.repository_request()
    web.submit(intent)
    return intent


def test_a_team_row(web):
    created = web.send()

    (row,) = _list(web).requests

    assert set(row.as_dict()) == TEAM_KEYS
    assert (row.target_kind, row.request_id, row.team_id) == ("team", created.intent_id, TEAM)
    assert (row.organization_id, row.organization_login) == (TEAM_ORGANIZATION_ID, "acmesecurity")
    assert (row.team_name, row.grant_mode) == (f"team{TEAM}", TEMPORARY)
    assert (row.status, row.status_reason, row.source) == ("awaiting_approval", None, "web")
    assert (row.requested_duration_hours, row.approved_duration_hours, row.expires_at) == (4, 4, None)
    assert _one(web, created.intent_id) == row


def test_mixed_list_order_and_ownership(web):
    repository = _submit_repository(web)
    _later(web, 1)
    permanent = web.send(grant_mode=PERMANENT, requested_duration_hours=None)

    page = _list(web)

    assert [row.request_id for row in page.requests] == [permanent.intent_id, repository.intent_id]
    team, repo = page.requests
    assert (team.grant_mode, team.expires_at) == (PERMANENT, None)
    assert (team.requested_duration_hours, team.approved_duration_hours) == (None, None)
    assert "target_kind" not in repo.as_dict()
    assert _list(web, email="mallory@corp.example").requests == []
    assert _one(web, permanent.intent_id, email="mallory@corp.example") is None


def test_expiry_shows_only_while_the_membership_is_active(web):
    grant = web.hold_temporary()
    held = web.store.read_intent_for_action("gh_one").intent
    web.store.save_intent(dataclasses.replace(held, intent_id="gh_held"), now=web.now)

    row = _one(web, "gh_held")

    assert (row.status, row.expires_at) == ("granted", grant.expires_at.isoformat())

    web.world.real_store.begin_removal(grant.entitlement_key, grant.grant_id, reason="user", early=True, now=web.now)

    assert _one(web, "gh_held").expires_at is None


def test_without_a_team_name_reader_team_rows_are_left_out(web):
    """MCP until it can show teams."""
    repository = _submit_repository(web)
    _later(web, 1)
    created = web.send()

    page = _list(web, team_name=None)

    assert [row.request_id for row in page.requests] == [repository.intent_id]
    assert page.truncated is False
    assert _one(web, created.intent_id, team_name=None) is None


def test_the_route_lists_both_kinds(web, asserted_human, monkeypatch):
    from tests.security.test_web_github_boundary import ASSERTED_EMAIL

    from src import app_identity_boundary as boundary

    monkeypatch.setattr("tests.security.test_team_email_submit.EMAIL", ASSERTED_EMAIL)
    created = web.send()

    response = boundary.handle_web_request(_web_event(method="GET", body=b""))

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    assert (body["count"], body["truncated"]) == (1, False)
    (row,) = body["requests"]
    assert set(row) == TEAM_KEYS
    assert row["request_id"] == created.intent_id
