"""``workflows: edit`` writes workflows through the boundary dispatch; nothing below it does."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from src.security.console_permissions import AREAS, scopes_for_levels
from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY
from tests.github_jit.test_admin_workflow_write_boundary import _workflow, _write_body
from tests.security.test_console_roles_authoring import (
    DANA,
    _holder,
    _protected,  # noqa: F401  # fixture "protected"
    _ruleset_body,
    _serve,
    _versions,
)

NOW = datetime(2026, 12, 23, tzinfo=UTC)

WRITES = {
    "create": ("POST", "/v1/workflows", 201, "workflow.created"),
    "replace": ("PUT", "/v1/workflows/w1", 200, "workflow.updated"),
    "reorder": ("PUT", "/v1/workflows/order", 200, "workflow.updated"),
    "delete": ("DELETE", "/v1/workflows/w1", 204, "workflow.deleted"),
}


def _body(kind):
    return {
        "create": _write_body("w3", priority=30),
        "replace": _write_body("w1", priority=30, name="renamed"),
        "reorder": {"workflow_ids": ["w2", "w1"]},
        "delete": None,
    }[kind]


@pytest.fixture
def seeded(protected):
    current = protected.read(WORKFLOWS_KEY).version
    rows = [_workflow("w1", priority=10), _workflow("w2", priority=20)]
    protected.put(WORKFLOWS_KEY, rows, expected_version=current, updated_by="seed", now=NOW)
    return protected


def _levels(levels, **identity):
    return _holder(tuple(sorted(scopes_for_levels(levels))), **identity)


@pytest.mark.parametrize("kind", list(WRITES))
def test_workflows_edit_writes_and_is_audited_as_the_person(seeded, kind):
    method, path, status, event = WRITES[kind]
    before = seeded.read(WORKFLOWS_KEY).version
    with patch("src.core.audit.emit") as emit:
        response = _serve(_levels({"workflows": "edit"}), method, path, _body(kind))
    assert response["statusCode"] == status, response
    assert seeded.read(WORKFLOWS_KEY).version != before
    assert {(c.args[0], c.args[1]) for c in emit.mock_calls} == {(event, DANA)}


REFUSED_HOLDERS = {
    "no_role": {},
    "workflows_read": {"workflows": "read"},
    "requests_edit": {"requests": "edit"},
    "rules_edit": {"rules": "edit"},
    "edit_everywhere_else": {**{a: "edit" for a in AREAS if a != "workflows"}, "workflows": "read"},
}


@pytest.mark.parametrize("who", list(REFUSED_HOLDERS))
@pytest.mark.parametrize("kind", list(WRITES))
def test_anything_below_workflows_edit_is_refused_and_writes_nothing(seeded, who, kind):
    method, path, _status, _event = WRITES[kind]
    before = _versions(seeded)
    response = _serve(_levels(REFUSED_HOLDERS[who]), method, path, _body(kind))
    assert response["statusCode"] == 403, response
    assert _versions(seeded) == before


@pytest.mark.parametrize(
    "identity",
    [
        dict(actor_type="api_key"),
        dict(actor_type="mcp"),
        dict(first_party=False),
        dict(agent_context=True),
        dict(email=""),
    ],
)
@pytest.mark.parametrize("kind", list(WRITES))
def test_only_a_first_party_console_person_can_use_the_edit_scope(seeded, identity, kind):
    method, path, _status, _event = WRITES[kind]
    before = _versions(seeded)
    response = _serve(_levels({"workflows": "edit"}, **identity), method, path, _body(kind))
    assert response["statusCode"] == 403, response
    assert _versions(seeded) == before


def test_workflows_edit_does_not_write_rules_or_auto_approve(seeded):
    before = _versions(seeded)
    holder = _levels({"workflows": "edit"})
    assert _serve(holder, "PUT", "/v1/rules", _ruleset_body(seeded))["statusCode"] == 403
    assert _serve(holder, "PUT", "/v1/config/auto-approve", {"enabled": True})["statusCode"] == 403
    after = _versions(seeded)
    assert (after[RULESET_KEY], after[AUTO_APPROVE_KEY]) == (before[RULESET_KEY], before[AUTO_APPROVE_KEY])


@pytest.mark.parametrize("console_roles_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_a_stored_workflows_edit_role_writes_only_while_the_flag_is_on(seeded, console_roles_flag_state):
    """The stored shape through the boundary's role resolution: the identity arrives with no console scopes."""
    role = {
        "id": "workflow-editor",
        "name": "Workflow editor",
        "description": "",
        "permissions": {},
        "view_permissions": {"workflows": "read"},
        "edit_areas": ["workflows"],
        "members": [DANA],
    }
    seeded.put("console_roles", {"roles": [role]}, expected_version=None, updated_by="admin@example.com", now=NOW)
    before = seeded.read(WORKFLOWS_KEY).version

    response = _serve(_holder(()), "POST", "/v1/workflows", _body("create"))

    on = console_roles_flag_state == "on"
    assert response["statusCode"] == (201 if on else 403), response
    assert (seeded.read(WORKFLOWS_KEY).version != before) is on
