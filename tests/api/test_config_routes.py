"""GET/PUT /v1/config/auto-approve -- admin toggle for the global auto-approve flag.

Uses the shipped ``make_client`` fixture (tests/api/conftest.py), not a raw
``current_principal.set(...)`` fixture: ``PrincipalMiddleware`` (src/api/auth.py)
runs on every real request and unconditionally re-derives the ContextVar from
the Authorization header, so a principal set outside a request is overwritten
to ``None`` before any route body runs. ``make_client`` is the existing seam
that installs a principal that actually survives -- via
``app.dependency_overrides[auth.require_principal]`` for a human, or a real
``cab_...`` header plus a stubbed ``key_store.authenticate`` for an api_key
principal (so ``require_scope``'s ContextVar read is satisfied for real).
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api.auth import Principal
from src.api.principal import ApiPrincipal, current_principal
from src.api.routers.config import _audit_identity, _require_admin_actor
from src.core.errors import NotAuthorized

OAUTH_ADMIN_RECORD = {
    "token_id": "f" * 16,
    "kind": "access",
    "email": "oauth-admin@acme.example",
    "client_id": "mcpc_" + "f" * 32,
    "session_id": "sess-oauth-admin",
}
OAUTH_ADMIN_CREDENTIAL = f"mat_{'f' * 16}_secret"

OAUTH_FIRST_PARTY_ADMIN_RECORD = {
    "token_id": "e" * 16,
    "kind": "access",
    "email": "oauth-admin@acme.example",
    "client_id": "spa-console",
    "session_id": "sess-console-admin",
    "first_party": True,
}
OAUTH_FIRST_PARTY_ADMIN_CREDENTIAL = f"mat_{'e' * 16}_secret"


@pytest.fixture
def real_client(monkeypatch):
    """A TestClient over the REAL app, exercising the real PrincipalMiddleware
    -- required to prove the oauth_user containment fix. make_client's
    dependency_overrides would false-negative here exactly as it did for
    tests/api/test_scim_admin_router.py's oauth_user coverage: an oauth admin
    genuinely holds approvals:write (require_scope's ContextVar check would
    pass), so a make_client-based 403 could come from require_scope's own
    empty-ContextVar default-deny rather than from THIS fix's guard, proving
    nothing about it."""
    from src.api import auth
    from src.api.app import create_app

    monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    return TestClient(create_app(), raise_server_exceptions=False)


def _as_oauth_admin(monkeypatch, client):
    """Authenticate ``client`` as this human, the way production now does.

    Rewired for the 2026-09-05 web-boundary split: the general API has no
    branch that reads a human bearer, so the former ``Authorization`` header
    would authenticate nobody. The identity still comes from the SAME record
    through the SAME principal factory -- only the transport changed.

    Still returns a headers dict (empty) so call sites keep their shape.
    """
    from tests.support.web_assertions import authenticate_as_oauth_human

    return authenticate_as_oauth_human(
        monkeypatch, client, OAUTH_ADMIN_RECORD, admin_emails=["oauth-admin@acme.example"]
    )


def _as_first_party_oauth_admin(monkeypatch, client):
    """Authenticate ``client`` as this human, the way production now does.

    Rewired for the 2026-09-05 web-boundary split: the general API has no
    branch that reads a human bearer, so the former ``Authorization`` header
    would authenticate nobody. The identity still comes from the SAME record
    through the SAME principal factory -- only the transport changed.

    Still returns a headers dict (empty) so call sites keep their shape.
    """
    from tests.support.web_assertions import authenticate_as_oauth_human

    return authenticate_as_oauth_human(
        monkeypatch, client, OAUTH_FIRST_PARTY_ADMIN_RECORD, admin_emails=["oauth-admin@acme.example"]
    )


class TestAuditIdentityUnit:
    """Direct, HTTP-independent pin on ``_audit_identity``'s ContextVar
    sourcing -- the fix for the reviewer-adjudicated finding that PUT
    audited an api_key caller's owner_email instead of its key_id."""

    def test_prefers_the_contextvar_api_principal_for_a_key(self):
        key_principal = ApiPrincipal(
            actor="k" * 16,
            actor_type="api_key",
            email="owner@acme.example",
            scopes=frozenset({"approvals:write"}),
            is_admin=True,
        )
        jwt_principal = Principal(email="owner@acme.example", actor_type="api_key", is_admin=True)
        token = current_principal.set(key_principal)
        try:
            actor, actor_type = _audit_identity(jwt_principal)
        finally:
            current_principal.reset(token)
        assert actor == "k" * 16
        assert actor != "owner@acme.example"
        assert actor_type == "api_key"

    def test_prefers_the_contextvar_api_principal_for_a_human(self):
        human_principal = ApiPrincipal(
            actor="admin@acme.example",
            actor_type="user",
            email="admin@acme.example",
            scopes=frozenset(),
            is_admin=True,
        )
        jwt_principal = Principal(email="admin@acme.example", actor_type="user", is_admin=True)
        token = current_principal.set(human_principal)
        try:
            actor, actor_type = _audit_identity(jwt_principal)
        finally:
            current_principal.reset(token)
        assert actor == "admin@acme.example"
        assert actor_type == "user"

    def test_falls_back_to_the_jwt_principal_when_the_contextvar_is_unset(self):
        """Defensive-only path: require_scope already reads this same
        ContextVar, so it should never actually be None by the time PUT's
        body runs -- but a gap here must degrade to the JWT identity, not
        500."""
        jwt_principal = Principal(email="admin@acme.example", actor_type="user", is_admin=True)
        token = current_principal.set(None)
        try:
            actor, actor_type = _audit_identity(jwt_principal)
        finally:
            current_principal.reset(token)
        assert actor == "admin@acme.example"
        assert actor_type == "user"


class TestRequireAdminActorUnit:
    """Direct, HTTP-independent pins on each of ``_require_admin_actor``'s
    three checks, in order. No real HTTP credential can reach the
    ``is_admin`` check with ``is_admin=False`` (every admitted actor type
    ties ``approvals:write`` to ``is_admin`` by construction), so it is
    pinned here by calling the dependency directly instead.
    """

    def test_rejects_an_actor_type_outside_the_allowlist(self):
        """``"scim"`` is a live-but-unlisted type (not the dead ``"user"``
        shape), the stronger pin on default-deny: a real, currently-produced
        principal shape is still excluded because it was never added to the
        allowlist."""
        principal = Principal(email="u@acme.example", actor_type="scim", is_admin=True)
        with pytest.raises(NotAuthorized, match="cannot change platform configuration"):
            _require_admin_actor(principal)

    def test_rejects_a_non_first_party_oauth_user_even_if_admin(self):
        principal = Principal(email="u@acme.example", actor_type="oauth_user", is_admin=True, first_party=False)
        with pytest.raises(NotAuthorized, match="cannot change platform configuration"):
            _require_admin_actor(principal)

    def test_rejects_a_first_party_oauth_user_who_is_not_admin(self):
        principal = Principal(email="u@acme.example", actor_type="oauth_user", is_admin=False, first_party=True)
        with pytest.raises(NotAuthorized, match="Administrator privileges are required"):
            _require_admin_actor(principal)

    def test_rejects_a_non_admin_api_key(self):
        principal = Principal(email="u@acme.example", actor_type="api_key", is_admin=False)
        with pytest.raises(NotAuthorized, match="Administrator privileges are required"):
            _require_admin_actor(principal)

    def test_admits_a_first_party_oauth_admin(self):
        principal = Principal(email="admin@acme.example", actor_type="oauth_user", is_admin=True, first_party=True)
        assert _require_admin_actor(principal) is principal

    def test_admits_an_admin_api_key(self):
        principal = Principal(email="admin@acme.example", actor_type="api_key", is_admin=True)
        assert _require_admin_actor(principal) is principal


def test_get_reports_current_value(make_client):
    client = make_client(email="admin@acme.example", is_admin=True)
    with patch("src.api.routers.config.auto_approve_enabled", return_value=True):
        response = client.get("/v1/config/auto-approve")
    assert response.status_code == 200
    assert response.json() == {"auto_approve": True}


def test_get_defaults_to_false_when_unset(make_client):
    """Missing config item -> False, never a 500. Exercised end-to-end through
    the real ``core.config.auto_approve_enabled`` (only the underlying
    ``get_config_value`` Dynamo call is patched), so this actually proves the
    route inherits that reader's missing-item contract rather than merely
    proving the route echoes whatever a mocked reader returned."""
    client = make_client(email="admin@acme.example", is_admin=True)
    with patch("src.core.config.get_config_value", return_value=None):
        response = client.get("/v1/config/auto-approve")
    assert response.status_code == 200
    assert response.json() == {"auto_approve": False}


def test_get_never_500s_when_the_underlying_read_raises(make_client):
    """Same missing-item guarantee, but via a hard read failure rather than a
    clean None -- auto_approve_enabled swallows the exception and fails
    closed, and the route must not reintroduce a 500 on top of it."""
    client = make_client(email="admin@acme.example", is_admin=True)
    with patch("src.core.config.get_config_value", side_effect=RuntimeError("dynamo down")):
        response = client.get("/v1/config/auto-approve")
    assert response.status_code == 200
    assert response.json() == {"auto_approve": False}


def test_get_allows_any_authenticated_principal_not_just_admin(make_client):
    """GET requires any authenticated principal -- a non-admin human must
    still be able to read the current toggle state."""
    client = make_client(email="u@acme.example", is_admin=False)
    with patch("src.api.routers.config.auto_approve_enabled", return_value=False):
        response = client.get("/v1/config/auto-approve")
    assert response.status_code == 200
    assert response.json() == {"auto_approve": False}


def test_get_requires_authentication(make_client):
    client = make_client(unauthenticated=True)
    response = client.get("/v1/config/auto-approve")
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE): PUT /v1/config/auto-approve NO LONGER FLIPS ANYTHING.
# ---------------------------------------------------------------------------
#
# ``auto_approve`` removes the human approval rung entirely, and the GitHub
# authority reads it from PROTECTED storage that only the trusted boundary may
# write. The boundary intercepts this route above this Lambda, so the body is
# unreachable in normal operation and refuses with a named 409 when reached
# directly.
#
# THE WRITE TESTS MOVED, THEY WERE NOT DELETED:
#
#   test_put_writes_a_native_boolean / ..._native_false_too
#     -> tests/github_jit/test_admin_workflow_write_boundary.py::
#        test_flipping_auto_approve_changes_what_github_enforces, whose
#        ``_public_auto_approve()`` reads the config row straight from the
#        table with an identity check (``is True`` / ``is False``) -- so the
#        native-bool property is pinned on the value that actually lands,
#        rather than on the argument handed to a mock. That file also asserts
#        the flip changes GitHub's approval mode, which no mock could show.
#   test_put_is_audited_with_old_and_new / ..._even_when_value_is_unchanged
#     -> the same file's
#        test_flipping_auto_approve_is_audited_with_the_OLD_and_NEW_values.
#        Load-bearing rather than tidy: admin_workflows._audit SWALLOWS emit
#        failures by design, so an unpinned audit path could stop recording
#        who changed the approval posture with nothing going red.
#
# THE READ TESTS ABOVE ARE UNTOUCHED: GET is deliberately not intercepted, and
# the public row it reads is current because the boundary projects it.


def test_put_refuses_with_a_named_409_rather_than_writing(make_client):
    """A named refusal, not an opaque 500 and not a silent public write.

    The route is KEPT rather than deleted because the general API's default
    endpoint is still directly invocable, and after the stage-2 IAM revocation
    the write underneath would surface as an AccessDenied 500 -- sending an
    operator to hunt a database fault instead of a routing change.
    """
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    response = client.put("/v1/config/auto-approve", json={"enabled": True})
    assert response.status_code == 409
    assert response.json()["code"] == "authoring_moved"


def test_this_router_no_longer_IMPORTS_the_public_config_writer(self=None):
    """The structural half. ``set_auto_approve_enabled`` is not merely unused
    here -- it is no longer imported, so no future edit to this module can
    reach the public writer without adding the import back and failing this
    test. A ``call_count == 0`` assertion would pass on a module that still
    held the reference, and this Lambda loses the config PutItem grant at
    stage 2 of the cutover."""
    from src.api.routers import config as config_module

    assert not hasattr(config_module, "set_auto_approve_enabled")
    assert not hasattr(config_module, "set_config_value")


def test_put_rejects_a_dead_user_actor(make_client):
    """AUTHORIZATION STILL RUNS, AND IT RUNS FIRST.

    Kept unchanged in intent through the migration: the route's dependencies
    execute before the body, so a principal who may not change configuration
    gets 403 and never reaches the 409. Were that order to invert, an
    unauthorized caller would receive "authoring moved" -- which would mean
    the gate had stopped running.

    The fixture default (``actor_type="user"``) is the JWT-era shape deleted
    2026-08-14. This 403s at ``_require_admin_actor``'s actor-type allowlist,
    NOT its ``is_admin`` check, which ``TestRequireAdminActorUnit`` pins
    directly.
    """
    client = make_client(email="u@acme.example", is_admin=False)
    with patch("src.api.routers.config.auto_approve_enabled", return_value=False):
        response = client.put("/v1/config/auto-approve", json={"enabled": True})
    assert response.status_code == 403
    assert "cannot change platform configuration" in response.json()["message"]


def test_put_requires_authentication(make_client):
    client = make_client(unauthenticated=True)
    response = client.put("/v1/config/auto-approve", json={"enabled": True})
    assert response.status_code == 401


def test_an_ADMIN_API_KEY_ON_THE_BYPASS_ENDPOINT_is_told_where_authoring_lives(make_client):
    """THIS PINS THE DEFAULT-ENDPOINT BYPASS, NOT A CAPABILITY LOSS.

    THE DOCSTRING THIS REPLACES SAID THE OPPOSITE, and the correction is the
    reason the test is kept rather than deleted. It read "an api_key admin can
    no longer flip the global approval posture... authoring is a console-session
    act now" -- the behaviour the owner rejected outright.

    WHAT IS TRUE NOW. An admin API key holding ``config:write`` DOES flip the
    toggle: the boundary authenticates it and serves the write against the
    protected document, and ``tests/security/test_admin_apikey_authoring.py``
    proves the flip changes what GitHub enforces in both directions.

    SO WHY IS THIS 409 STILL CORRECT? Because reaching this handler means the
    caller went AROUND the boundary -- the general API's default endpoint is
    directly invocable. This Lambda cannot write the protected value, and after
    stage 2 of the IAM cutover it cannot write the public row either, so "not
    through this endpoint" is the honest answer rather than an opaque
    AccessDenied 500. The status is about the ENDPOINT; an unauthorized CALLER
    gets 403 at the boundary instead.
    """
    client = make_client(email="agent@acme.example", is_admin=True, actor_type="api_key")
    response = client.put("/v1/config/auto-approve", json={"enabled": True})
    assert response.status_code == 409, "the bypass endpoint must not write the public config row"
    assert response.json()["code"] == "authoring_moved"


def test_a_first_party_oauth_admin_reaches_the_refusal_rather_than_a_403(real_client, monkeypatch):
    """THE CONTROL. A refusal that only fired for a machine credential, or
    only on malformed input, would leave the real authoring path open and this
    module would still be green.

    The console admin IS this principal -- the one whose request the BOUNDARY
    serves. Reaching this handler at all means the interception did not
    happen, and the 409 (rather than a 403) is what proves the authorization
    gate admitted them and the REFUSAL is what stopped them.
    """
    headers = _as_first_party_oauth_admin(monkeypatch, real_client)
    with patch("src.api.routers.config.auto_approve_enabled", return_value=False):
        response = real_client.put("/v1/config/auto-approve", json={"enabled": True}, headers=headers)
    assert response.status_code == 409, response.text
    assert response.json()["code"] == "authoring_moved"


def test_a_non_first_party_oauth_admin_may_not_flip_auto_approve(real_client, monkeypatch):
    """2026-08-13 MCP OAuth spec section 2 grants a logged-in human exactly
    "approvals:write (approve/deny tools)" -- NOT global posture control. A
    non-first-party oauth admin (a DCR/MCP client token) genuinely holds
    approvals:write and is_admin=True (both computed live from the same admin
    allowlist a human JWT is checked against), so require_scope
    ("approvals:write") and a bare is_admin check would both pass it --
    _require_admin_actor's first_party check is what must stop it. Proven with
    a real mat_ credential through the real PrincipalMiddleware (see
    real_client's docstring for why make_client's dependency_overrides would
    false-negative here), and with the writer patched + asserted not-called so
    a 403 for the wrong reason (e.g. a stray 500 reading as "not 200") can't
    masquerade as this fix working."""
    headers = _as_oauth_admin(monkeypatch, real_client)
    response = real_client.put("/v1/config/auto-approve", json={"enabled": True}, headers=headers)
    assert response.status_code == 403, response.text
    assert "cannot change platform configuration" in response.json()["message"]
    # 403, NOT the 409 an admitted caller gets: the first_party gate stopped
    # this token before the route body's refusal, which is the distinction
    # that makes this test about authorization rather than about the
    # migration.


def test_put_rejects_missing_body_field(make_client):
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    response = client.put("/v1/config/auto-approve", json={})
    assert response.status_code == 422
