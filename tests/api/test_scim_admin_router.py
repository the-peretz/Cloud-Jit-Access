"""Admin routes for SCIM bearer tokens and provisioning health.

Same two patching disciplines as ``test_policies_router.py``:

* patch the ROUTER's module bindings (``src.api.routers.scim_admin.<name>``),
  because that is the name the route body actually calls;
* patch audit at ``src.core.audit.put_audit_event``, never at ``emit`` -- ``emit``
  silently drops any action outside the closed ``ACTIONS`` frozenset, so an
  emit-level mock would record a call for an action that writes nothing.

``last_push_at`` is deliberately derived from the AUDIT LOG rather than from a
per-request write: Task 5 skipped ``touch_last_used`` for SCIM tokens so the
provisioning hot path never pays a DynamoDB write for telemetry. These tests pin
that derivation at the ``core.audit`` reader the route calls.
"""

import logging
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

TOKEN_ID = "0000111122223333"
FULL_TOKEN = f"scim_{TOKEN_ID}_s3cr3t-plaintext-shown-exactly-once"

PUBLIC_RECORD = {
    "token_id": TOKEN_ID,
    "created_at": "2026-08-10T09:00:00+00:00",
    "created_by": "admin@acme.example",
    "revoked": False,
}


@pytest.fixture
def admin(make_client):
    """Narrowed from the JWT era (2026-08-14 deletion): a human admin is now a
    first-party console ``oauth_user`` token, not ``actor_type == "user"``
    (which no longer exists at runtime in the API layer -- see test_auth.py's
    TestActorTypeUserIsGoneFromTheApiLayer)."""
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def non_admin(make_client):
    """See the ``admin`` fixture's docstring: a first-party console caller
    that fails only the ``is_admin`` check, so a 403 here proves that check
    still runs -- not merely that a non-oauth_user actor_type is rejected."""
    return make_client(email="alice@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)


OAUTH_ADMIN_RECORD = {
    "token_id": "f" * 16,
    "kind": "access",
    "email": "oauth-admin@acme.example",
    "client_id": "mcpc_" + "f" * 32,
    "session_id": "sess-oauth-admin",
}
OAUTH_ADMIN_CREDENTIAL = f"mat_{'f' * 16}_secret"


@pytest.fixture
def real_client(monkeypatch):
    """A TestClient over the REAL app, exercising the real PrincipalMiddleware
    -- required to prove the oauth_user containment fix (see
    test_an_oauth_user_principal_cannot_mint_a_scim_token's docstring for why
    make_client's dependency_overrides would prove nothing here)."""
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


class TestListScimTokens:
    def test_lists_tokens_without_any_secret_material(self, admin):
        """``list_scim_tokens`` already strips hash/salt; this pins that the
        ROUTE cannot reintroduce them by serializing a raw record."""
        leaky = dict(
            PUBLIC_RECORD,
            hashed_secret="deadbeef" * 8,
            salt="cafebabe" * 4,
        )
        with patch("src.api.routers.scim_admin.list_scim_tokens", return_value=[leaky]):
            response = admin.get("/v1/scim-tokens")
        assert response.status_code == 200
        body = response.text
        assert "hashed_secret" not in body
        assert "salt" not in body
        assert "deadbeef" not in body
        assert "cafebabe" not in body
        item = response.json()["items"][0]
        assert item["token_id"] == TOKEN_ID
        assert item["revoked"] is False
        # Task 5 skipped touch_last_used for SCIM tokens on purpose, so this
        # key is absent from every real record and must serialize as null
        # rather than blowing up the response model.
        assert item["last_used"] is None

    def test_a_non_admin_is_refused(self, non_admin):
        with patch("src.api.routers.scim_admin.list_scim_tokens") as listing:
            response = non_admin.get("/v1/scim-tokens")
        assert response.status_code == 403
        listing.assert_not_called()

    def test_unauthenticated_is_401(self, make_client):
        response = make_client(unauthenticated=True).get("/v1/scim-tokens")
        assert response.status_code == 401

    def test_an_api_key_principal_may_still_list_scim_tokens(self, make_client):
        """Preservation check for the 2026-08-13 oauth_user exclusion: an
        approvals:write API key's existing read access here must NOT change.
        _require_admin_read is deliberately a looser gate than
        _require_human_admin -- ("user", "api_key"), not just ("user",)."""
        client = make_client(email="bot@acme.example", is_admin=True, actor_type="api_key")
        with patch("src.api.routers.scim_admin.list_scim_tokens", return_value=[]):
            response = client.get("/v1/scim-tokens")
        assert response.status_code == 200, response.text

    def test_an_oauth_user_principal_cannot_list_scim_tokens(self, real_client, monkeypatch):
        'Test an oauth user principal cannot list scim tokens.'
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.scim_admin.list_scim_tokens") as listing:
            response = real_client.get("/v1/scim-tokens", headers=headers)
        assert response.status_code == 403, response.text
        listing.assert_not_called()


class TestCreateScimToken:
    def test_returns_the_plaintext_exactly_once_on_create(self, admin):
        with patch(
            "src.api.routers.scim_admin.create_scim_token",
            return_value=(dict(PUBLIC_RECORD), FULL_TOKEN),
        ) as create:
            response = admin.post("/v1/scim-tokens")
        assert response.status_code == 201
        body = response.json()
        assert body["scim_token"] == FULL_TOKEN
        assert body["token_id"] == TOKEN_ID
        create.assert_called_once_with("admin@acme.example")

    def test_a_subsequent_list_never_contains_the_plaintext(self, admin):
        """The whole point of "shown once": the credential exists in the create
        response and nowhere else. Only token_id/hashed_secret/salt are
        persisted, so a later GET structurally cannot return it."""
        with patch(
            "src.api.routers.scim_admin.create_scim_token",
            return_value=(dict(PUBLIC_RECORD), FULL_TOKEN),
        ):
            created = admin.post("/v1/scim-tokens").json()
        with patch(
            "src.api.routers.scim_admin.list_scim_tokens",
            return_value=[dict(PUBLIC_RECORD)],
        ):
            listed = admin.get("/v1/scim-tokens")
        assert created["scim_token"] == FULL_TOKEN
        assert FULL_TOKEN not in listed.text
        assert "scim_token" not in listed.text

    def test_the_plaintext_never_reaches_the_logs(self, admin, caplog):
        caplog.set_level(logging.DEBUG)
        with patch(
            "src.api.routers.scim_admin.create_scim_token",
            return_value=(dict(PUBLIC_RECORD), FULL_TOKEN),
        ):
            admin.post("/v1/scim-tokens")
        assert FULL_TOKEN not in caplog.text
        assert "s3cr3t-plaintext-shown-exactly-once" not in caplog.text

    def test_a_non_admin_cannot_mint_a_token(self, non_admin):
        with patch("src.api.routers.scim_admin.create_scim_token") as create:
            response = non_admin.post("/v1/scim-tokens")
        assert response.status_code == 403
        create.assert_not_called()

    def test_creating_audits_via_the_core_token_module(self, admin):
        """``create_scim_token`` emits ``scim.token_created`` itself (Task 2),
        so the route must NOT emit a second row -- a duplicate audit entry for
        one action is as wrong as a missing one. Patched at put_audit_event so
        the real emit path, including the closed-ACTIONS check, runs."""
        from src.api.scim.tokens import create_scim_token as real_create

        with (
            patch(
                "src.api.routers.scim_admin.create_scim_token",
                side_effect=lambda created_by: real_create(created_by),
            ),
            patch("src.core.scim_tokens.put_scim_token_record"),
            patch("src.core.audit.put_audit_event") as audit,
        ):
            admin.post("/v1/scim-tokens")
        assert audit.call_count == 1
        row = audit.call_args.args[0]
        assert row["action"] == "scim.token_created"
        assert row["actor"] == "admin@acme.example"
        assert row["actor_type"] == "user"


class TestRevokeScimToken:
    def test_revokes_and_returns_204(self, admin):
        with patch("src.api.routers.scim_admin.revoke_scim_token", return_value=True) as revoke:
            response = admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert response.status_code == 204
        revoke.assert_called_once_with(TOKEN_ID, "admin@acme.example")

    def test_an_unknown_or_already_revoked_token_is_404(self, admin):
        """``revoke_scim_token`` is idempotent and returns False for BOTH cases
        -- the route reports 404 rather than a cheerful 204 for a token it did
        not actually revoke, so an admin never believes they shut down a
        credential that was never there."""
        with patch("src.api.routers.scim_admin.revoke_scim_token", return_value=False):
            response = admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert response.status_code == 404

    def test_revoking_twice_is_404_the_second_time(self, admin):
        with patch("src.api.routers.scim_admin.revoke_scim_token", side_effect=[True, False]):
            first = admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
            second = admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert first.status_code == 204
        assert second.status_code == 404

    def test_revoking_audits_via_the_core_token_module(self, admin):
        from src.api.scim.tokens import revoke_scim_token as real_revoke

        with (
            patch(
                "src.api.routers.scim_admin.revoke_scim_token",
                side_effect=lambda token_id, revoked_by: real_revoke(token_id, revoked_by),
            ),
            patch("src.core.scim_tokens.revoke_scim_token_record", return_value=True),
            patch("src.core.audit.put_audit_event") as audit,
        ):
            admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert audit.call_count == 1
        row = audit.call_args.args[0]
        assert row["action"] == "scim.token_revoked"
        assert row["actor"] == "admin@acme.example"

    def test_a_non_admin_cannot_revoke(self, non_admin):
        with patch("src.api.routers.scim_admin.revoke_scim_token") as revoke:
            response = non_admin.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert response.status_code == 403
        revoke.assert_not_called()


class TestScimTokenRoutesAreHumanOnly:
    """Privilege containment, exactly as src/api/routers/api_keys.py argues it.

    A key holding ``approvals:write`` has ``is_admin=True``
    (principal_from_key_record), so an admin-ness check ALONE would let such a
    key mint itself a SCIM bearer token -- a credential with full directory
    write access over ``/scim/*``, which is strictly wider than anything the
    key itself holds. The actor_type check must come FIRST and be
    unconditional.

    NOTE: these routes are deliberately NOT added to
    ``src/api/scopes.py::HUMAN_ONLY_ROUTES``. That frozenset is pinned by a
    shipped set-equality assertion naming exactly the two API-key routes
    (test_human_only_routes_are_declared_and_coupled_to_route_scopes); adding
    to it would break a pre-existing test. The property is enforced in the
    route and pinned here instead.
    """

    def test_an_api_key_principal_cannot_mint_a_scim_token(self, make_client):
        client = make_client(email="agent@acme.example", is_admin=True, actor_type="api_key")
        with patch("src.api.routers.scim_admin.create_scim_token") as create:
            response = client.post("/v1/scim-tokens")
        assert response.status_code == 403
        create.assert_not_called()

    def test_an_api_key_principal_cannot_revoke_a_scim_token(self, make_client):
        client = make_client(email="agent@acme.example", is_admin=True, actor_type="api_key")
        with patch("src.api.routers.scim_admin.revoke_scim_token") as revoke:
            response = client.delete(f"/v1/scim-tokens/{TOKEN_ID}")
        assert response.status_code == 403
        revoke.assert_not_called()

    def test_an_oauth_user_principal_cannot_mint_a_scim_token(self, real_client, monkeypatch):
        """Sibling of the api_key case above, for the 2026-08-13 MCP OAuth
        widening: an oauth_user's is_admin is ALSO computed independently of
        this route's own containment check (live from the admin allowlist),
        so it must be rejected on the same actor_type != "user" ground an
        api_key is -- an ALLOWLIST, not a denylist naming only "api_key".

        Exercised through the REAL PrincipalMiddleware (real_client + a real
        mat_ credential). The 403 comes from the credential rule in
        ``_role_gate`` (an MCP admin is not first_party); the separate
        require_scope("approvals:write") dependency was removed when the route
        began accepting console roles."""
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.scim_admin.create_scim_token") as create:
            response = real_client.post("/v1/scim-tokens", headers=headers)
        assert response.status_code == 403, response.text
        create.assert_not_called()

    def test_an_oauth_user_principal_cannot_revoke_a_scim_token(self, real_client, monkeypatch):
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.scim_admin.revoke_scim_token") as revoke:
            response = real_client.delete(f"/v1/scim-tokens/{TOKEN_ID}", headers=headers)
        assert response.status_code == 403, response.text
        revoke.assert_not_called()


class TestScimHealth:
    HEALTH_USERS = [
        {"scim_id": "u1", "active": True},
        {"scim_id": "u2", "active": True},
        {"scim_id": "u3", "active": False},
    ]
    HEALTH_GROUPS = [{"scim_id": "g1"}, {"scim_id": "g2"}]

    def _patches(self, *, last_push="2026-08-11T12:00:00+00:00", tokens=None):
        return (
            patch(
                "src.api.routers.scim_admin.list_user_records",
                return_value=list(self.HEALTH_USERS),
            ),
            patch(
                "src.api.routers.scim_admin.list_group_records",
                return_value=list(self.HEALTH_GROUPS),
            ),
            patch(
                "src.api.routers.scim_admin.list_scim_tokens",
                return_value=[dict(PUBLIC_RECORD)] if tokens is None else tokens,
            ),
            patch(
                "src.api.routers.scim_admin.latest_scim_push_at",
                return_value=last_push,
            ),
        )

    def test_reports_directory_counts_and_an_active_token(self, admin):
        users, groups, tokens, push = self._patches()
        with users, groups, tokens, push:
            response = admin.get("/v1/scim/health")
        assert response.status_code == 200
        body = response.json()
        assert body["user_count"] == 3
        assert body["active_user_count"] == 2
        assert body["group_count"] == 2
        assert body["has_active_token"] is True
        assert body["last_push_at"] == "2026-08-11T12:00:00+00:00"

    def test_last_push_at_is_derived_from_the_audit_log_not_a_token_field(self, admin):
        """Task 5 skipped ``touch_last_used`` for SCIM tokens deliberately, so
        the provisioning hot path pays no DynamoDB write for telemetry. The
        health panel therefore reads the most recent ``scim.*`` audit event
        instead -- this pins WHICH source is consulted."""
        users, groups, tokens, push = self._patches(last_push=None)
        with users, groups, tokens, push as push_mock:
            response = admin.get("/v1/scim/health")
        assert response.json()["last_push_at"] is None
        push_mock.assert_called_once()

    def test_a_revoked_only_token_set_reports_no_active_token(self, admin):
        """The Settings UI's "provisioning is wired up" signal. A revoked token
        cannot authenticate a push, so counting it would show a green light
        over a directory the IdP can no longer write to."""
        revoked = [dict(PUBLIC_RECORD, revoked=True)]
        users, groups, tokens, push = self._patches(tokens=revoked)
        with users, groups, tokens, push:
            response = admin.get("/v1/scim/health")
        assert response.json()["has_active_token"] is False

    def test_the_scim_base_url_has_no_trailing_slash(self, admin):
        """A verified JumpCloud failure mode: a trailing slash on the Base URL
        breaks its connector. The value is rendered into the Settings UI for an
        admin to copy, so it must be correct at the source."""
        users, groups, tokens, push = self._patches()
        with users, groups, tokens, push:
            response = admin.get("/v1/scim/health")
        base_url = response.json()["scim_base_url"]
        assert base_url.endswith("/scim/v2")
        assert not base_url.endswith("/")

    def test_the_health_route_lives_under_v1_not_under_the_scim_path_space(self, admin):
        """``is_scim_path`` matches the ``/scim/`` PREFIX, and the middleware
        401s any non-SCIM credential on such a path. A health endpoint at
        ``/scim/health`` would therefore be unreachable by the very admin it
        exists for -- and would require a provisioning token to read."""
        from src.api.scim.auth import is_scim_path

        assert is_scim_path("/v1/scim/health") is False
        users, groups, tokens, push = self._patches()
        with users, groups, tokens, push:
            assert admin.get("/v1/scim/health").status_code == 200

    def test_a_non_admin_is_refused(self, non_admin):
        with patch("src.api.routers.scim_admin.list_user_records") as users:
            response = non_admin.get("/v1/scim/health")
        assert response.status_code == 403
        users.assert_not_called()

    def test_an_api_key_principal_may_still_read_scim_health(self, make_client):
        """Preservation check: an approvals:write API key's existing read
        access must not change under the 2026-08-13 oauth_user exclusion."""
        client = make_client(email="bot@acme.example", is_admin=True, actor_type="api_key")
        users, groups, tokens, push = self._patches()
        with users, groups, tokens, push:
            response = client.get("/v1/scim/health")
        assert response.status_code == 200, response.text

    def test_an_oauth_user_principal_cannot_read_scim_health(self, real_client, monkeypatch):
        'Test an oauth user principal cannot read scim health.'
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.scim_admin.list_user_records") as users:
            response = real_client.get("/v1/scim/health", headers=headers)
        assert response.status_code == 403, response.text
        users.assert_not_called()


class TestListScimGroups:
    """Task 16b: ``GET /v1/scim/groups`` -- the admin-visible group list.

    WHY THIS ROUTE EXISTS. ``/scim/v2/Groups`` sits behind Task 5's path-prefix
    guard, so an admin JWT cannot reach it (by design -- SCIM tokens only), and
    ``/v1/scim/health`` returns only a COUNT. Without this route the Settings
    policy dialog can only offer groups some EXISTING policy already
    references, so an admin can never author the FIRST policy for a group --
    the core Phase 6 workflow.

    **NOT under ``/scim/``.** ``src/api/scim/auth.py::is_scim_path`` matches the
    ``/scim/`` prefix and the middleware 401s any non-SCIM credential there, so
    ``/scim/groups`` would be unreachable by the very admin it is for.
    ``/v1/scim/groups`` sits in the ``/v1`` space, exactly as
    ``/v1/scim/health`` already does.
    """

    GROUP = {
        "scim_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "display_name": "cloud-admins",
        "member_ids": ["u-1", "u-2"],
    }

    def test_lists_groups_by_id_and_display_name(self, admin):
        with patch(
            "src.api.routers.scim_admin.list_group_records",
            return_value=[dict(self.GROUP)],
        ):
            response = admin.get("/v1/scim/groups")
        assert response.status_code == 200
        body = response.json()
        assert body["next_token"] is None
        item = body["items"][0]
        assert item["scim_id"] == self.GROUP["scim_id"]
        assert item["display_name"] == "cloud-admins"
        # Free from the same scan the route already pays for.
        assert item["member_count"] == 2

    def test_a_non_admin_is_refused(self, non_admin):
        with patch("src.api.routers.scim_admin.list_group_records") as listing:
            response = non_admin.get("/v1/scim/groups")
        assert response.status_code == 403
        listing.assert_not_called()

    def test_an_api_key_principal_may_still_list_scim_groups(self, make_client):
        """Preservation check: an approvals:write API key's existing read
        access must not change under the 2026-08-13 oauth_user exclusion."""
        client = make_client(email="bot@acme.example", is_admin=True, actor_type="api_key")
        with patch("src.api.routers.scim_admin.list_group_records", return_value=[dict(self.GROUP)]):
            response = client.get("/v1/scim/groups")
        assert response.status_code == 200, response.text

    def test_an_oauth_user_principal_cannot_list_scim_groups(self, real_client, monkeypatch):
        'Test an oauth user principal cannot list scim groups.'
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.scim_admin.list_group_records") as listing:
            response = real_client.get("/v1/scim/groups", headers=headers)
        assert response.status_code == 403, response.text
        listing.assert_not_called()

    def test_unauthenticated_is_401(self, make_client):
        response = make_client(unauthenticated=True).get("/v1/scim/groups")
        assert response.status_code == 401

    def test_sorted_by_display_name_and_tolerant_of_a_missing_one(self, admin):
        """A group row with no ``display_name`` is real data (a push that set
        only members), not a reason to 500 the whole list. It sorts last rather
        than crashing the response model."""
        rows = [
            {"scim_id": "id-z", "display_name": "zebra", "member_ids": []},
            {"scim_id": "id-a", "display_name": "alpha", "member_ids": ["u-1"]},
            {"scim_id": "id-n", "member_ids": []},
        ]
        with patch("src.api.routers.scim_admin.list_group_records", return_value=rows):
            items = admin.get("/v1/scim/groups").json()["items"]
        assert [i["scim_id"] for i in items] == ["id-a", "id-z", "id-n"]
        assert items[2]["display_name"] is None
        assert items[2]["member_count"] == 0

    def test_a_row_without_a_scim_id_is_skipped_not_fatal(self, admin):
        """The id is the whole point -- it is what a policy stores. A row
        without one cannot be offered as an option, but it must not take the
        rest of the directory down with it."""
        rows = [{"display_name": "broken"}, dict(self.GROUP)]
        with patch("src.api.routers.scim_admin.list_group_records", return_value=rows):
            items = admin.get("/v1/scim/groups").json()["items"]
        assert [i["scim_id"] for i in items] == [self.GROUP["scim_id"]]

    def test_writes_no_audit_row(self, admin):
        """A read-only directory listing. Patched at ``put_audit_event``, never
        at ``emit`` (see this module's docstring)."""
        with (
            patch(
                "src.api.routers.scim_admin.list_group_records",
                return_value=[dict(self.GROUP)],
            ),
            patch("src.core.audit.put_audit_event") as put_event,
        ):
            response = admin.get("/v1/scim/groups")
        assert response.status_code == 200
        put_event.assert_not_called()

    def test_the_path_is_outside_the_scim_token_only_space(self):
        """Pinned directly against the guard, not merely asserted in prose: a
        future move to ``/scim/groups`` would make this route admin-unreachable
        and every test above would still pass with a SCIM-token client."""
        from src.api.scim.auth import is_scim_path

        assert is_scim_path("/v1/scim/groups") is False
        assert is_scim_path("/scim/v2/Groups") is True


class TestAScimPrincipalCannotReachAnyOfTheseRoutes:
    """The Task 5 path guard, re-asserted at the route level.

    A SCIM token is authorized on ``/scim/*`` and NOWHERE else. This must be
    exercised through the REAL ``PrincipalMiddleware`` -- ``enforce_path_binding``
    lives there, so a ``dependency_overrides`` injection (what ``make_client``
    does) bypasses it entirely and would prove nothing.
    """

    CREDENTIAL = f"Bearer scim_{TOKEN_ID}_secret"

    @pytest.fixture
    def client(self, monkeypatch):
        from src.api import auth
        from src.api.app import create_app

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        return TestClient(create_app(), raise_server_exceptions=False)

    @pytest.mark.parametrize(
        "method,path",
        [
            ("get", "/v1/rules"),
            ("put", "/v1/rules"),
            ("get", "/v1/scim-tokens"),
            ("post", "/v1/scim-tokens"),
            ("delete", f"/v1/scim-tokens/{TOKEN_ID}"),
            ("get", "/v1/scim/health"),
            # Task 16b. Added to this EXISTING parametrization rather than a
            # new test: the property is identical, and a route added to the
            # /v1 admin surface without a row here is exactly what this list
            # exists to catch.
            ("get", "/v1/scim/groups"),
        ],
    )
    def test_a_scim_token_is_403_on_every_new_admin_route(self, client, method, path):
        with patch("src.api.auth.authenticate_scim_token", return_value=dict(PUBLIC_RECORD)):
            response = getattr(client, method)(path, headers={"Authorization": self.CREDENTIAL})
        assert response.status_code == 403, response.text
        assert response.json()["code"] == "forbidden"
