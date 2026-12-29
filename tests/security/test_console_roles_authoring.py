"""Ruleset and auto-approve writes accept a ``rules: edit`` console role; workflows need their own area."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src import app_identity_boundary as boundary
from src.security.admin_gate import AdminWriteRefused, require_admin
from src.security.console_permissions import AREAS, scope_for
from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY
from src.security.web_ingress import WebIdentity
from tests.github_jit.test_admin_workflow_write_boundary import (
    _env,
    _event,
    _ruleset_document,
    _write_body,
)
from tests.github_jit.test_admin_workflow_write_boundary import protected as _sibling_protected

DANA = "dana@example.com"


@pytest.fixture(name="protected")
def _protected(monkeypatch):
    generator = _sibling_protected.__wrapped__(monkeypatch)
    store = next(generator)
    try:
        yield store
    finally:
        next(generator, None)


def _scopes(area, level):
    if level == "none":
        return ()
    return (scope_for(area, "read"),) + ((scope_for(area, "edit"),) if level == "edit" else ())


def _holder(scopes, **overrides):
    fields = dict(
        email=DANA,
        session_id="sess_test",
        client_id="console",
        actor_type="oauth_user",
        is_admin=False,
        first_party=True,
        agent_context=False,
        scopes=tuple(scopes),
    )
    fields.update(overrides)
    return WebIdentity(**fields)


def _serve(identity, method, path, body=None):
    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("an admin write was FORWARDED")),
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=identity),
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
        patch("src.api.routers.rules._live_group_names", return_value={}),
        _env(),
    ):
        return boundary.handle_web_request(_event(method, path, body))


def _ruleset_body(protected, action="deny"):
    inner = int((protected.read(RULESET_KEY).value or {}).get("version") or 0)
    return {**_ruleset_document(action), "version": inner}


def _versions(protected):
    return {k: protected.read(k).version for k in (RULESET_KEY, WORKFLOWS_KEY, AUTO_APPROVE_KEY)}


@pytest.mark.parametrize("level,status", [("none", 403), ("read", 403), ("edit", 200)])
def test_ruleset_put_follows_rules_level(protected, level, status):
    before = _versions(protected)
    response = _serve(_holder(_scopes("rules", level)), "PUT", "/v1/rules", _ruleset_body(protected))
    assert response["statusCode"] == status, response
    after = _versions(protected)
    if status == 200:
        assert after[RULESET_KEY] != before[RULESET_KEY]
    else:
        assert after == before, "a refused write still moved a document"


@pytest.mark.parametrize("level,status", [("none", 403), ("read", 403), ("edit", 200)])
def test_auto_approve_put_follows_rules_level(protected, level, status):
    before = _versions(protected)
    response = _serve(_holder(_scopes("rules", level)), "PUT", "/v1/config/auto-approve", {"enabled": True})
    assert response["statusCode"] == status, response
    assert (protected.read(AUTO_APPROVE_KEY).value is True) is (status == 200)
    if status != 200:
        assert _versions(protected) == before


@pytest.mark.parametrize("area", [a for a in AREAS if a != "rules"])
def test_edit_on_another_area_cannot_write_rules_or_auto_approve(protected, area):
    before = _versions(protected)
    holder = _holder(_scopes(area, "edit"))
    assert _serve(holder, "PUT", "/v1/rules", _ruleset_body(protected))["statusCode"] == 403
    assert _serve(holder, "PUT", "/v1/config/auto-approve", {"enabled": True})["statusCode"] == 403
    assert _versions(protected) == before


@pytest.mark.parametrize("actor_type", ["api_key", "mcp", "agent"])
def test_a_non_console_credential_carrying_rules_edit_cannot_write(protected, actor_type):
    before = _versions(protected)
    identity = _holder(_scopes("rules", "edit"), actor_type=actor_type)
    assert _serve(identity, "PUT", "/v1/rules", _ruleset_body(protected))["statusCode"] == 403
    assert _serve(identity, "PUT", "/v1/config/auto-approve", {"enabled": True})["statusCode"] == 403
    agent = _holder(_scopes("rules", "edit"), agent_context=True)
    assert _serve(agent, "PUT", "/v1/rules", _ruleset_body(protected))["statusCode"] == 403
    assert _versions(protected) == before


def test_role_holder_write_is_audited_with_the_holder_as_actor(protected):
    holder = _holder(_scopes("rules", "edit"))
    with patch("src.core.audit.emit") as emit:
        assert _serve(holder, "PUT", "/v1/rules", _ruleset_body(protected))["statusCode"] == 200
        assert _serve(holder, "PUT", "/v1/config/auto-approve", {"enabled": True})["statusCode"] == 200
    emitted = [(c.args[0], c.args[1]) for c in emit.mock_calls]
    assert ("ruleset.updated", DANA) in emitted
    assert ("config.auto_approve_changed", DANA) in emitted


def test_role_holder_with_blank_email_is_refused(protected):
    before = _versions(protected)
    response = _serve(_holder(_scopes("rules", "edit"), email=""), "PUT", "/v1/rules", _ruleset_body(protected))
    assert response["statusCode"] == 403
    assert _versions(protected) == before


def test_full_admin_still_writes(protected):
    admin = _holder(("approvals:write",), actor_type="user", is_admin=True)
    assert _serve(admin, "PUT", "/v1/config/auto-approve", {"enabled": True})["statusCode"] == 200
    assert _serve(admin, "PUT", "/v1/rules", _ruleset_body(protected))["statusCode"] == 200


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/v1/workflows"),
        ("PUT", "/v1/workflows/order"),
        ("PUT", "/v1/workflows/w1"),
        ("DELETE", "/v1/workflows/w1"),
    ],
)
def test_workflow_authoring_needs_workflows_edit(protected, method, path):
    """Edit on every other area and workflows at read (edit areas design, 2026-12-23)."""
    before = _versions(protected)
    scopes = tuple(s for area in AREAS for s in _scopes(area, "read" if area == "workflows" else "edit"))
    body = {"workflow_ids": []} if path.endswith("/order") else _write_body("w1", priority=10)
    response = _serve(_holder(scopes), method, path, None if method == "DELETE" else body)
    assert response["statusCode"] == 403, response
    assert _versions(protected) == before
    assert protected.read(WORKFLOWS_KEY).value == []


def test_admin_gate_module_is_unchanged():
    with pytest.raises(AdminWriteRefused):
        require_admin(_holder(_scopes("rules", "edit")))
