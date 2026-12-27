"""The real boundary signs console role scopes into the forwarded assertion."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest
from src.security import web_ingress

from src import app_identity_boundary as boundary
from tests.github_jit.test_admin_workflow_write_boundary import protected as _sibling_protected
from tests.support.web_assertions import minting

NOW = datetime(2026, 12, 1, tzinfo=UTC)
MEMBER = "dana@example.com"
DOC = {
    "roles": [
        {
            "id": "key-manager",
            "name": "Key manager",
            "description": "",
            "permissions": {"api_keys": "edit"},
            "members": [MEMBER],
        }
    ]
}


@pytest.fixture(name="protected")
def _protected(monkeypatch):
    generator = _sibling_protected.__wrapped__(monkeypatch)
    store = next(generator)
    try:
        yield store
    finally:
        next(generator, None)


@pytest.fixture
def drive(monkeypatch, protected):
    """Run the real handle_web_request; returns (call, forwarded events, minter)."""
    forwarded: list[dict] = []
    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(boundary, "_forward_web", lambda event: forwarded.append(event) or {"statusCode": 200})
        monkeypatch.setattr(web_ingress, "_policy_authority", lambda: protected)

        def call(identity, *, path="/v1/requests", query=""):
            monkeypatch.setattr(web_ingress, "authenticate_human", lambda credential: identity)
            event = {
                "version": "2.0",
                "rawPath": path,
                "rawQueryString": query,
                "headers": {"authorization": "Bearer mat_abc_def"},
                "requestContext": {"http": {"method": "GET", "path": path, "sourceIp": "1.2.3.4"}},
                "body": base64.b64encode(b"").decode(),
                "isBase64Encoded": True,
            }
            response = boundary.handle_web_request(event)
            return response, forwarded, event

        yield call, minter


def _verified(minter, forwarded, event):
    token = forwarded[-1]["headers"][web_ingress.WEB_ASSERTION_HEADER]
    return minter.verifier.verify(token, event=event, now=datetime.now(UTC))


def _signed_scopes(token):
    envelope = json.loads(base64.b64decode(token))
    return json.loads(base64.b64decode(envelope["payload"]))["scopes"]


def _seed(protected):
    protected.put("console_roles", DOC, expected_version=None, updated_by="admin@example.com", now=NOW)


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_flag_on_member_assertion_carries_console_scopes(drive, protected, console_roles_flag_state):
    call, minter = drive
    _seed(protected)
    _, forwarded, event = call(minter.identity(email=MEMBER))
    verified = _verified(minter, forwarded, event)
    assert {s for s in verified.scopes if s.startswith("console:")} == {
        "console:api_keys:read",
        "console:api_keys:edit",
    }
    assert verified.is_admin is False


@pytest.mark.parametrize("console_roles_flag_state", ["never_enabled"], indirect=True)
def test_flag_off_member_assertion_is_byte_for_byte_today(drive, protected, console_roles_flag_state):
    call, minter = drive
    _seed(protected)
    identity = minter.identity(email=MEMBER)
    _, forwarded, event = call(identity)
    token = forwarded[-1]["headers"][web_ingress.WEB_ASSERTION_HEADER]
    assert _signed_scopes(token) == list(identity.scopes)
    assert _verified(minter, forwarded, event).scopes == identity.scopes


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_full_admin_assertion_is_unchanged_when_listed_as_member(drive, protected, console_roles_flag_state):
    call, minter = drive
    _seed(protected)
    admin = minter.identity(email=MEMBER, is_admin=True)
    _, forwarded, event = call(admin)
    token = forwarded[-1]["headers"][web_ingress.WEB_ASSERTION_HEADER]
    assert _signed_scopes(token) == list(admin.scopes)
    assert not any(s.startswith("console:") for s in _signed_scopes(token))


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_roles_store_down_still_forwards_with_a_signed_assertion(
    drive, protected, console_roles_flag_state, monkeypatch
):
    call, minter = drive

    class _Down:
        def read_optional(self, key):
            raise RuntimeError("ddb down")

    monkeypatch.setattr(web_ingress, "_policy_authority", lambda: _Down())
    identity = minter.identity(email=MEMBER)
    response, forwarded, event = call(identity)
    assert response["statusCode"] == 200
    assert _verified(minter, forwarded, event).scopes == identity.scopes


@pytest.mark.parametrize("console_roles_flag_state", ["on", "never_enabled"], indirect=True)
def test_v1_roles_is_untouched(drive, protected, console_roles_flag_state):
    call, minter = drive
    identity = minter.identity(email="eve@example.com")
    response, forwarded, event = call(identity, path="/v1/roles", query="provider=aws")
    assert response["statusCode"] == 200 and len(forwarded) == 1
    verified = _verified(minter, forwarded, event)
    assert verified.scopes == identity.scopes
    assert verified.email == identity.email
    assert verified.route == "/v1/roles"


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_role_holder_workflow_post_is_refused_by_the_boundary(protected, console_roles_flag_state):
    from unittest.mock import patch

    from src.security.console_permissions import AREAS
    from src.security.policy_authority import WORKFLOWS_KEY
    from tests.github_jit.test_admin_workflow_write_boundary import _env, _event, _write_body
    from tests.security.test_console_roles_authoring import _holder, _scopes

    doc = {
        "roles": [
            {
                "id": "everything",
                "name": "Everything",
                "description": "",
                "permissions": {a: "edit" for a in AREAS},
                "members": [MEMBER],
            }
        ]
    }
    protected.put("console_roles", doc, expected_version=None, updated_by="admin@example.com", now=NOW)
    before = protected.read(WORKFLOWS_KEY).version
    holder = _holder(tuple(s for a in AREAS for s in _scopes(a, "edit")), email=MEMBER)
    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("an admin write was FORWARDED")),
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=holder),
        _env(),
    ):
        response = boundary.handle_web_request(_event("POST", "/v1/workflows", _write_body("w1", priority=10)))
    assert response["statusCode"] == 403, response
    assert protected.read(WORKFLOWS_KEY).version == before


# ---------------------------------------------------------------------------
# GET/PUT /v1/console-roles, served in the boundary (Task 12)
# ---------------------------------------------------------------------------

from types import SimpleNamespace  # noqa: E402
from unittest.mock import patch  # noqa: E402

from src.security.console_permissions import AREAS  # noqa: E402
from src.security.web_ingress import WebIdentity  # noqa: E402

SEEDED_ADMINS = ["zed@example.com", "admin@example.com"]
ROUTE = "/v1/console-roles"


def _human(email="admin@example.com", **overrides):
    fields = dict(
        email=email,
        session_id="sess_test",
        client_id="console",
        actor_type="oauth_user",
        is_admin=True,
        first_party=True,
        agent_context=False,
        scopes=("approvals:write",),
    )
    fields.update(overrides)
    return WebIdentity(**fields)


def _roles_event(method, body=None, *, path=ROUTE, authorization="Bearer mat_abc_def"):
    headers = {} if authorization is None else {"authorization": authorization}
    raw = body if isinstance(body, (bytes, str)) else (b"" if body is None else json.dumps(body))
    return {
        "rawPath": path,
        "headers": headers,
        "requestContext": {"http": {"method": method, "path": path}},
        "body": base64.b64encode(raw).decode() if isinstance(raw, bytes) else raw,
        "isBase64Encoded": isinstance(raw, bytes),
    }


@pytest.fixture
def serve(monkeypatch, protected):
    protected.put("admin_emails", list(SEEDED_ADMINS), expected_version=None, updated_by="seed", now=NOW)
    monkeypatch.setattr(web_ingress, "_policy_authority", lambda: protected)

    def _serve(method, body=None, identity=None, *, path=ROUTE):
        identity = _human() if identity is None else identity
        with (
            patch.object(boundary, "_forward_web", side_effect=AssertionError("console-roles was FORWARDED")),
            patch("src.security.web_ingress.authenticate_human", return_value=identity),
        ):
            response = boundary.handle_web_request(_roles_event(method, body, path=path))
        return SimpleNamespace(status=response["statusCode"], json=json.loads(response["body"] or "null"))

    return _serve


@pytest.fixture
def flag_on(console_roles_flag_state):
    return console_roles_flag_state


def _role(rid="ops", members=(MEMBER,), perms=None):
    return {
        "id": rid,
        "name": rid.title(),
        "description": "",
        "permissions": {"api_keys": "edit"} if perms is None else perms,
        "members": list(members),
    }


ON = pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)


@ON
def test_get_when_absent_is_version_0_with_areas_and_admins(serve, flag_on):
    result = serve("GET")
    body = result.json
    assert result.status == 200
    assert body["version"] == 0 and body["roles"] == []
    assert [a["key"] for a in body["areas"]] == list(AREAS)
    assert [a["levels"] for a in body["areas"]] == [["none", "read", "edit"]] * len(AREAS)
    assert {a["key"]: a["admin_equivalent_level"] for a in body["areas"]} == {
        "api_keys": None,
        "rules": "edit",
        "scim_tokens": "edit",
        "account_sync": None,
    }
    assert body["full_admins"] == sorted(SEEDED_ADMINS)


@ON
def test_first_save_creates_with_version_0_then_1(serve, flag_on, protected):
    first = serve("PUT", {"roles": [_role()], "version": 0})
    assert first.status == 200, first.json
    assert first.json["version"] == 1 and first.json["roles"][0]["id"] == "ops"
    assert first.json["full_admins"] == sorted(SEEDED_ADMINS)
    assert protected.read("console_roles").updated_by == "admin@example.com"
    again = serve("PUT", {"roles": [_role()], "version": 0})
    assert again.status == 409 and again.json["code"] == "conflict"
    assert serve("GET").json["version"] == 1


@ON
def test_stale_version_is_409_and_changes_nothing(serve, flag_on, protected):
    assert serve("PUT", {"roles": [_role()], "version": 0}).status == 200
    before = protected.read("console_roles")
    stale = serve("PUT", {"roles": [_role("other")], "version": 0})
    assert stale.status == 409 and stale.json["code"] == "conflict"
    after = protected.read("console_roles")
    assert (after.version, after.value) == (before.version, before.value)
    ahead = serve("PUT", {"roles": [_role("other")], "version": 7})
    assert ahead.status == 409
    assert protected.read("console_roles").version == before.version


@ON
def test_concurrent_first_saves_second_gets_409(serve, flag_on, protected):
    # Both handlers read "absent"; the first commits; the second's create-only put conflicts.
    real_read_optional = protected.read_optional
    calls = {"n": 0}

    def racing(key):
        if key == "console_roles":
            calls["n"] += 1
            if calls["n"] == 2:
                return None  # stale view: the document already exists in the table
        return real_read_optional(key)

    assert serve("PUT", {"roles": [_role("first")], "version": 0}).status == 200
    with patch.object(protected, "read_optional", side_effect=racing):
        calls["n"] = 1
        second = serve("PUT", {"roles": [_role("second")], "version": 0})
    assert second.status == 409 and second.json["code"] == "conflict"
    assert [r["id"] for r in protected.read("console_roles").value["roles"]] == ["first"]


@ON
def test_save_is_audited_with_the_diff(serve, flag_on):
    assert serve("PUT", {"roles": [_role(members=())], "version": 0}).status == 200
    with patch("src.core.audit.emit") as emit:
        result = serve("PUT", {"roles": [_role(members=(MEMBER,))], "version": 1})
    assert result.status == 200
    (call,) = emit.mock_calls
    assert call.args[:3] == ("console_roles.updated", "admin@example.com", "oauth_user")
    details = call.kwargs["details"]
    assert details["old_version"] == 1 and details["new_version"] == 2
    assert details["members_added"] == {"ops": [MEMBER]}
    assert details["roles_added"] == [] and details["roles_removed"] == []


@ON
def test_audit_failure_does_not_fail_the_save(serve, flag_on, protected, caplog):
    with patch("src.core.audit.emit", side_effect=RuntimeError("audit down")):
        result = serve("PUT", {"roles": [_role()], "version": 0})
    assert result.status == 200 and result.json["version"] == 1
    assert protected.read("console_roles").version == 1
    assert any(r.levelname == "ERROR" and "audit" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("console_roles_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_is_feature_disabled_for_admins(serve, console_roles_flag_state, protected):
    assert serve("GET").status == 404
    assert serve("GET").json["code"] == "feature_disabled"
    result = serve("PUT", {"roles": [_role()], "version": 0})
    assert result.status == 404 and result.json["code"] == "feature_disabled"
    assert protected.read_optional("console_roles") is None


def _who(who):
    scopes = tuple(s for a in AREAS for s in (f"console:{a}:read", f"console:{a}:edit"))
    return {
        "role_holder_all_edit": _human(is_admin=False, scopes=scopes),
        "plain_user": _human(is_admin=False),
        "mcp_admin": _human(actor_type="mcp"),
        "dcr_admin": _human(first_party=False),
        "agent_admin": _human(agent_context=True),
    }[who]


@ON
@pytest.mark.parametrize("who", ["role_holder_all_edit", "plain_user", "mcp_admin", "dcr_admin", "agent_admin"])
def test_only_a_full_admin_console_human_may_read_or_write(serve, flag_on, protected, who):
    identity = _who(who)
    get = serve("GET", identity=identity)
    put = serve("PUT", {"roles": [_role()], "version": 0}, identity=identity)
    assert (get.status, get.json["code"]) == (403, "not_authorized")
    assert (put.status, put.json["code"]) == (403, "not_authorized")
    assert protected.read_optional("console_roles") is None


@pytest.mark.parametrize("console_roles_flag_state", ["never_enabled"], indirect=True)
def test_non_admin_is_403_even_when_the_flag_is_off(serve, console_roles_flag_state):
    # The admin check runs first: a non-admin cannot probe whether the feature exists.
    assert serve("GET", identity=_human(is_admin=False)).status == 403


@pytest.mark.parametrize(
    "authorization,status,code",
    [
        (None, 401, "unauthorized"),
        ("Bearer cab_abc", 403, "not_authorized"),
        ("Bearer scim_abc", 403, "not_authorized"),
    ],
)
@pytest.mark.parametrize("method", ["GET", "PUT"])
def test_non_human_credentials_are_refused_and_never_forwarded(authorization, status, code, method):
    with patch.object(boundary, "_forward_web", side_effect=AssertionError("FORWARDED")):
        response = boundary.handle_web_request(
            _roles_event(method, {"roles": [], "version": 0}, authorization=authorization)
        )
    assert response["statusCode"] == status
    assert json.loads(response["body"])["code"] == code


def test_an_unauthenticatable_human_bearer_gets_401_not_a_forwarded_404():
    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("FORWARDED")),
        patch("src.security.web_ingress.authenticate_human", return_value=None),
    ):
        response = boundary.handle_web_request(_roles_event("GET"))
    assert response["statusCode"] == 401
    assert json.loads(response["body"])["code"] == "unauthorized"


@ON
@pytest.mark.parametrize("method", ["POST", "DELETE", "PATCH"])
def test_other_methods_are_405(serve, flag_on, method):
    result = serve(method)
    assert result.status == 405 and result.json["code"] == "method_not_allowed"


@ON
def test_other_methods_are_403_for_non_admins_first(serve, flag_on):
    assert serve("DELETE", identity=_human(is_admin=False)).status == 403


def test_v1_roles_is_still_forwarded_unchanged(drive):
    call, _minter = drive
    for path in ("/v1/roles", "/v1/console-roles/x", "/v1/console-roles-evil", "/v1/console-roles/x/y"):
        response, forwarded, _event = call(_human(), path=path)
        assert response["statusCode"] == 200 and forwarded[-1]["rawPath"] == path


def test_path_match_is_exact_after_normalisation():
    from src.security.console_roles import is_console_roles_path

    assert is_console_roles_path("/v1/console-roles")
    assert is_console_roles_path("/v1/console-roles/")
    assert not is_console_roles_path("/v1/console-roles/x")
    assert not is_console_roles_path("/v1/console-roles-evil")
    assert not is_console_roles_path("/v1/roles")
    assert not is_console_roles_path(None)


@ON
def test_a_save_takes_effect_on_the_members_next_request(drive, serve, flag_on):
    call, minter = drive
    # drive installed its own _policy_authority patch pointing at the same store.
    member = minter.identity(email=MEMBER)
    _, forwarded, event = call(member)
    assert not any(s.startswith("console:") for s in _verified(minter, forwarded, event).scopes)
    assert serve("PUT", {"roles": [_role()], "version": 0}).status == 200
    _, forwarded, event = call(member)
    assert "console:api_keys:edit" in _verified(minter, forwarded, event).scopes


@ON
def test_put_stores_the_canonical_output_of_validate_roles_payload(serve, flag_on, protected):
    from src.security.console_roles import validate_roles_payload

    raw = [
        {
            "id": "ops",
            "name": "  Ops ",
            "permissions": {"api_keys": "edit", "rules": "none"},
            "members": ["Dana@Example.com", "dana@example.com"],
        }
    ]
    assert serve("PUT", {"roles": raw, "version": 0}).status == 200
    assert protected.read("console_roles").value == {"roles": validate_roles_payload(raw)}


@ON
@pytest.mark.parametrize(
    "body",
    [
        {"roles": []},
        {"version": 0},
        {"roles": [], "version": 0, "extra": 1},
        {"roles": [], "version": True},
        {"roles": [], "version": -1},
        {"roles": [], "version": "0"},
        {"roles": [], "version": 1.0},
        {"roles": "x", "version": 0},
        {"roles": [{"id": "BAD ID", "name": "x"}], "version": 0},
        {"roles": [_role(members=["a@example.com"] * 1001)], "version": 0},
        {"roles": [_role(members=["x" * 300 + "@example.com"])], "version": 0},
        [],
        "null",
        "not json",
        "{" * 100000,
        b"\xff\xfe",
        b"",
    ],
)
def test_malformed_or_oversized_bodies_are_400_never_500(serve, flag_on, protected, body):
    result = serve("PUT", body)
    assert result.status == 400, result.json
    assert result.json["code"] == "invalid_request"
    assert protected.read_optional("console_roles") is None


# ---------------------------------------------------------------------------
# CORS preflight on /v1/console-roles is forwarded, not refused
# ---------------------------------------------------------------------------


def _preflight(method="OPTIONS", *, path=ROUTE, authorization=None):
    event = _roles_event(method, path=path, authorization=authorization)
    event["headers"].update({"origin": "https://console.example.com", "access-control-request-method": "PUT"})
    return event


@pytest.mark.parametrize(
    "authorization", [None, "Bearer mat_abc_def", "Bearer cab_abc", "Bearer scim_abc", "Basic zzz"]
)
@pytest.mark.parametrize("method", ["OPTIONS", "options", "Options"])
def test_a_preflight_is_forwarded_anonymously_whatever_credential_it_carries(authorization, method):
    forwarded = []
    with (
        patch.object(boundary, "_forward_web", side_effect=lambda e: forwarded.append(e) or {"statusCode": 204}),
        patch("src.security.web_ingress.authenticate_human", side_effect=AssertionError("authenticated a preflight")),
    ):
        response = boundary.handle_web_request(_preflight(method, authorization=authorization))
    assert response == {"statusCode": 204} and len(forwarded) == 1
    assert web_ingress.WEB_ASSERTION_HEADER not in {k.lower() for k in forwarded[0]["headers"]}
    assert "authorization" not in {k.lower() for k in forwarded[0]["headers"]}


@pytest.mark.parametrize("path", ["/v1/console-roles/x", "/v1/console-roles-evil"])
def test_preflight_exact_path_rule_other_paths_take_the_normal_route(path):
    # Not captured by the console-roles branch: they reach the ordinary classifier/forward.
    forwarded = []
    with patch.object(boundary, "_forward_web", side_effect=lambda e: forwarded.append(e) or {"statusCode": 204}):
        boundary.handle_web_request(_preflight(path=path))
    assert len(forwarded) == 1


@pytest.mark.parametrize(
    "authorization,status",
    [(None, 401), ("Bearer cab_abc", 403)],
)
@pytest.mark.parametrize("method", ["GET", "PUT"])
def test_credentialed_methods_are_still_refused_and_never_forwarded(authorization, status, method):
    with patch.object(boundary, "_forward_web", side_effect=AssertionError("FORWARDED")):
        response = boundary.handle_web_request(
            _roles_event(method, {"roles": [], "version": 0}, authorization=authorization)
        )
    assert response["statusCode"] == status
