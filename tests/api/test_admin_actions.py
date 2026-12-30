"""Admin mutations -- POST approve / deny / revoke.

Route module under test: ``src.api.routers.admin_actions``. Patch targets are
``src.api.routers.admin_actions.<name>`` throughout, per the reconciliation
note (``src/api/routers/``, not ``src/api/routes/``).

Two things these tests pin that a looser suite would miss:

1. **Audit round trips, not audit calls.** ``core.audit.ACTIONS`` is a closed
   frozenset and ``emit()`` SILENTLY DROPS an unknown action (warns, returns
   None). A test asserting "emit was called with 'request.approve_failed'"
   passes even when the row is never written. So these tests patch the
   DynamoDB seam (``src.core.audit.put_audit_event``) and assert the written
   row -- see the ``real_audit`` fixture, following Task 5's precedent.

2. **Exactly one row per action.** Core already emits the SUCCESS actions
   (``request.approved`` in ``_emit_approval_audit``, ``request.denied`` in
   ``_emit_denial_audit``, ``grant.revoked`` inside ``core.grants.revoke``).
   The routes must therefore emit ONLY the ``*_failed`` actions. The
   ``TestNoDuplicateAuditRows`` class is the regression test for the
   duplicate-audit defect Task 6 fixed.
"""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from src.core.errors import InvalidState, NotFound, ProviderDisabled, Transient

APPROVE = "/v1/requests/r-1/approve"
DENY = "/v1/requests/r-1/deny"
REVOKE = "/v1/grants/r-1/revoke"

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
    """A TestClient over the REAL app, exercising the real PrincipalMiddleware.

    Mirrors tests/api/test_scim_admin_router.py's identical fixture: needed
    because ``require_scope("approvals:write")`` reads the ContextVar
    ``ApiPrincipal``, which ``make_client``'s ``dependency_overrides`` never
    populates -- a make_client-based oauth_user test would prove nothing about
    whether revoke is actually reachable by one.
    """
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


ROUTES = [
    (APPROVE, {}),
    (DENY, {"reason": "not justified"}),
    (REVOKE, {"reason": "incident over"}),
]


def _record(**overrides):
    defaults = dict(
        request_id="r-1",
        status="approved",
        cloud_provider="aws",
        account_id="123456789012",
        permission="ReadOnly",
        user_email="alice@example.test",
        issued_credentials_expire_at=None,
        issued_credentials_unreadable=False,
    )
    defaults.update(overrides)
    mock = MagicMock()
    for key, value in defaults.items():
        setattr(mock, key, value)
    return mock


@pytest.fixture
def cores():
    """The three core entry points, mocked at the router's import site."""
    with (
        patch("src.api.routers.admin_actions.approve_for_actor") as approve,
        patch("src.api.routers.admin_actions.deny_for_actor") as deny,
        patch("src.api.routers.admin_actions.revoke") as revoke,
    ):
        approve.return_value = _record(status="approved")
        deny.return_value = _record(status="denied")
        revoke.return_value = _record(status="revoked")
        yield {"approve": approve, "deny": deny, "revoke": revoke}


@pytest.fixture
def real_audit():
    """Exercise the REAL src.core.audit.emit, stubbing only its DynamoDB write.

    This is what makes the round-trip assertions meaningful: if an action is
    missing from ``ACTIONS``, ``emit`` returns ``None`` and
    ``put_audit_event`` is never called -- a test that only asserted ``emit``
    was invoked would still pass in that broken state.
    """
    with patch("src.core.audit.put_audit_event") as mock:
        yield mock


@pytest.fixture(autouse=True)
def slack_client():
    with patch("src.api.routers.admin_actions.get_slack_client") as mock:
        yield mock


def _actions(real_audit):
    return [call.args[0]["action"] for call in real_audit.call_args_list]


class TestAuthzMatrix:
    @pytest.mark.parametrize("path,body", ROUTES)
    def test_non_admin_is_403_and_core_untouched(self, make_client, cores, real_audit, path, body):
        response = make_client(email="user@acme.example", is_admin=False).post(path, json=body)
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"
        for mock in cores.values():
            mock.assert_not_called()

    @pytest.mark.parametrize("path,body", ROUTES)
    def test_unauthenticated_is_rejected(self, make_client, cores, real_audit, path, body):
        response = make_client(unauthenticated=True).post(path, json=body)
        assert response.status_code in (401, 403)
        for mock in cores.values():
            mock.assert_not_called()

    @pytest.mark.parametrize("path,body", ROUTES)
    def test_admin_user_is_allowed(self, make_client, cores, real_audit, path, body):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert client.post(path, json=body).status_code == 200

    @pytest.mark.parametrize("path,body", ROUTES)
    def test_admin_api_key_is_allowed(self, make_client, cores, real_audit, path, body):
        client = make_client(email="bot@acme.example", is_admin=True, actor_type="api_key")
        assert client.post(path, json=body).status_code == 200


class TestApprove:
    def test_calls_core_with_keywords_a_stored_copies_presenter_and_source(
        self, make_client, cores, real_audit, slack_client
    ):
        with patch("src.api.routers.admin_actions.stored_copies_presenter") as factory:
            make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True).post(
                APPROVE, json={}
            )
        call = cores["approve"].call_args
        assert call.args == (), "core signature is keyword-only; positional is a TypeError"
        assert call.kwargs["request_id"] == "r-1"
        assert call.kwargs["approver_id"] == "admin@acme.example"
        assert call.kwargs["source"] == "web"
        # Issue #44: one client, used for both the engine and the copy re-render.
        slack_client.assert_called_once_with()
        factory.assert_called_once_with(slack_client.return_value)
        assert call.kwargs["presenter"] is factory.return_value
        assert call.kwargs["client"] is slack_client.return_value

    def test_api_key_source_is_api(self, make_client, cores, real_audit):
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(APPROVE, json={})
        assert cores["approve"].call_args.kwargs["source"] == "api"

    def test_actor_type_is_threaded_to_core(self, make_client, cores, real_audit):
        """Core owns the success emit; the route's job is to hand it the real
        principal's actor_type so an api_key is not audited as a human."""
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(APPROVE, json={})
        assert cores["approve"].call_args.kwargs["actor_type"] == "api_key"

    def test_api_key_actor_is_the_key_id_not_the_owner_email(self, make_client, cores, real_audit):
        """Task 5: the SUCCESS audit row (emitted inside core.approvals from
        the new ``actor=`` kwarg) must be keyed by the key_id, mirroring
        revoke's ``test_api_key_actor_is_the_key_id_not_the_owner_email`` --
        so two keys owned by one person are distinguishable in the audit
        trail. ``approver_id`` (the stored/displayed identity) stays the
        owner email -- see ``test_calls_core_with_keywords_a_stored_copies_presenter_and_source``
        and the approver_id pin above, both unchanged."""
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(APPROVE, json={})
        call = cores["approve"].call_args
        assert call.kwargs["actor"] == "a" * 16
        assert call.kwargs["actor"] != "bot@acme.example"
        assert call.kwargs["approver_id"] == "bot@acme.example"

    def test_human_actor_is_the_email(self, make_client, cores, real_audit):
        """For a human admin, audit_identity falls back to the same email
        already used as approver_id -- actor and approver_id agree."""
        make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        call = cores["approve"].call_args
        assert call.kwargs["actor"] == "admin@acme.example"

    def test_response_is_request_id_and_status(self, make_client, cores, real_audit):
        response = make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        assert response.status_code == 200
        assert response.json() == {"request_id": "r-1", "status": "approved"}

    def test_body_is_not_required(self, make_client, cores, real_audit):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert client.post(APPROVE).status_code == 200

    def test_missing_request_is_404(self, make_client, cores, real_audit):
        cores["approve"].side_effect = NotFound("Request r-1 was not found")
        response = make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        assert response.status_code == 404
        assert response.json()["code"] == "not_found"

    def test_already_decided_is_409(self, make_client, cores, real_audit):
        cores["approve"].side_effect = InvalidState("already denied", current_status="denied")
        response = make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        assert response.status_code == 409
        assert response.json()["code"] == "invalid_state"

    def test_provider_disabled_is_409(self, make_client, cores, real_audit):
        cores["approve"].side_effect = ProviderDisabled("aws-gov", "approve", "AWS GovCloud")
        response = make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        assert response.status_code == 409
        assert response.json()["code"] == "provider_disabled"

    def test_transient_is_503(self, make_client, cores, real_audit):
        cores["approve"].side_effect = Transient("flaky", reason_code="provider")
        response = make_client(email="admin@acme.example", is_admin=True).post(APPROVE, json={})
        assert response.status_code == 503
        assert response.json()["code"] == "transient"


class TestDeny:
    def test_passes_reason_and_keywords(self, make_client, cores, real_audit):
        make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "no need"})
        call = cores["deny"].call_args
        assert call.args == ()
        assert call.kwargs["reason"] == "no need"
        assert call.kwargs["approver_id"] == "admin@acme.example"

    def test_reason_is_stripped_before_core(self, make_client, cores, real_audit):
        make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "  spaced  "})
        assert cores["deny"].call_args.kwargs["reason"] == "spaced"

    def test_api_key_actor_is_the_key_id_not_the_owner_email(self, make_client, cores, real_audit):
        """Task 5: mirrors post_approve's identical guarantee for deny."""
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(
            DENY, json={"reason": "not justified"}
        )
        call = cores["deny"].call_args
        assert call.kwargs["actor"] == "a" * 16
        assert call.kwargs["actor"] != "bot@acme.example"
        assert call.kwargs["approver_id"] == "bot@acme.example"

    @pytest.mark.parametrize("body", [{}, {"reason": ""}, {"reason": "   "}, {"reason": None}])
    def test_missing_or_blank_reason_rejected(self, make_client, cores, real_audit, body):
        response = make_client(email="admin@acme.example", is_admin=True).post(DENY, json=body)
        assert response.status_code in (400, 422)
        cores["deny"].assert_not_called()

    def test_oversize_reason_rejected(self, make_client, cores, real_audit):
        from src.core.approvals import DENIAL_REASON_MAX_LENGTH

        response = make_client(email="admin@acme.example", is_admin=True).post(
            DENY, json={"reason": "x" * (DENIAL_REASON_MAX_LENGTH + 1)}
        )
        assert response.status_code in (400, 422)
        cores["deny"].assert_not_called()

    def test_max_length_reason_accepted(self, make_client, cores, real_audit):
        from src.core.approvals import DENIAL_REASON_MAX_LENGTH

        response = make_client(email="admin@acme.example", is_admin=True).post(
            DENY, json={"reason": "x" * DENIAL_REASON_MAX_LENGTH}
        )
        assert response.status_code == 200

    def test_length_is_measured_after_stripping_like_core(self, make_client, cores, real_audit):
        """core.deny strips THEN length-checks. If the route checked length
        before stripping, a max-length reason with surrounding whitespace
        would be rejected here but accepted by core -- two different rules for
        one contract."""
        from src.core.approvals import DENIAL_REASON_MAX_LENGTH

        response = make_client(email="admin@acme.example", is_admin=True).post(
            DENY, json={"reason": "  " + "x" * DENIAL_REASON_MAX_LENGTH + "  "}
        )
        assert response.status_code == 200
        assert len(cores["deny"].call_args.kwargs["reason"]) == DENIAL_REASON_MAX_LENGTH

    def test_response_is_request_id_and_status(self, make_client, cores, real_audit):
        response = make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "no"})
        assert response.json() == {"request_id": "r-1", "status": "denied"}

    def test_missing_request_is_404(self, make_client, cores, real_audit):
        cores["deny"].side_effect = NotFound("Request r-1 was not found")
        response = make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "no"})
        assert response.status_code == 404

    def test_already_decided_is_409(self, make_client, cores, real_audit):
        cores["deny"].side_effect = InvalidState("granted", current_status="granted")
        response = make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "no"})
        assert response.status_code == 409

    def test_transient_is_503(self, make_client, cores, real_audit):
        cores["deny"].side_effect = Transient("flaky", reason_code="provider")
        response = make_client(email="admin@acme.example", is_admin=True).post(DENY, json={"reason": "no"})
        assert response.status_code == 503


class TestRevoke:
    def test_reason_is_optional(self, make_client, cores, real_audit):
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.status_code == 200
        assert cores["revoke"].call_args.kwargs["reason"] is None

    def test_body_may_be_omitted_entirely(self, make_client, cores, real_audit):
        assert make_client(email="admin@acme.example", is_admin=True).post(REVOKE).status_code == 200

    def test_reason_forwarded(self, make_client, cores, real_audit):
        make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={"reason": "done"})
        assert cores["revoke"].call_args.kwargs["reason"] == "done"

    def test_first_three_arguments_are_positional(self, make_client, cores, real_audit, slack_client):
        """core.grants.revoke's first three parameters are POSITIONAL
        (request_id, actor, source) -- unlike approve/deny."""
        # See test_calls_core_with_keywords_a_stored_copies_presenter_and_source above
        # for why this needs a first-party oauth_user, not the bare "user"
        # default, to exercise the real "web" source.
        make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True).post(
            "/v1/grants/r-99/revoke", json={}
        )
        call = cores["revoke"].call_args
        assert call.args == ("r-99", "admin@acme.example", "web")
        assert call.kwargs["client"] is slack_client.return_value

    def test_api_key_source_is_api(self, make_client, cores, real_audit):
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(REVOKE, json={})
        assert cores["revoke"].call_args.args[2] == "api"

    def test_api_key_actor_is_the_key_id_not_the_owner_email(self, make_client, cores, real_audit):
        """core.grants.revoke's second positional (actor) becomes both
        request.revoked_by and the grant.revoked audit row's actor. For an
        api_key caller it must be the key's key_id -- make_client's stubbed
        key_store.authenticate returns key_id='a'*16 with owner_email=email,
        so this discriminates the phase-4 defect (owner_email) from the fix
        (key_id) rather than merely checking actor_type."""
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(REVOKE, json={})
        call = cores["revoke"].call_args
        assert call.args[1] == "a" * 16
        assert call.args[1] != "bot@acme.example"

    def test_actor_type_is_threaded_to_core(self, make_client, cores, real_audit):
        """core.grants.revoke emits grant.revoked itself, so the only way the
        principal's real actor_type reaches that row is as an argument -- the
        route must not emit a second row to carry it."""
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(REVOKE, json={})
        assert cores["revoke"].call_args.kwargs["actor_type"] == "api_key"

    def test_response_is_request_id_and_status(self, make_client, cores, real_audit):
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.json() == {"request_id": "r-1", "status": "revoked"}

    def test_response_reports_issued_agent_credentials(self, make_client, cores, real_audit):
        cores["revoke"].return_value = _record(status="revoked", issued_credentials_expire_at="2026-01-01T01:00:00+00:00")
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.json()["issued_credentials_expire_at"] == "2026-01-01T01:00:00+00:00"

    def test_missing_grant_is_404(self, make_client, cores, real_audit):
        cores["revoke"].side_effect = NotFound("no such grant")
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.status_code == 404

    def test_inactive_grant_is_409(self, make_client, cores, real_audit):
        cores["revoke"].side_effect = InvalidState("not active", current_status="expired")
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.status_code == 409

    def test_transient_is_503(self, make_client, cores, real_audit):
        cores["revoke"].side_effect = Transient("declined", reason_code="provider_revoke_failed")
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={})
        assert response.status_code == 503


class TestFailureAuditRoundTrips:
    """MUTATION-TESTED. Each asserts the row actually reached put_audit_event.

    Removing the corresponding action from ``core.audit.ACTIONS`` must fail
    these -- ``emit`` short-circuits before the write when the action is not
    allowlisted.
    """

    @pytest.mark.parametrize(
        "path,body,name,action",
        [
            (APPROVE, {}, "approve", "request.approve_failed"),
            (DENY, {"reason": "no"}, "deny", "request.deny_failed"),
            (REVOKE, {}, "revoke", "grant.revoke_failed"),
        ],
    )
    def test_failure_writes_the_failed_action_row(self, make_client, cores, real_audit, path, body, name, action):
        cores[name].side_effect = InvalidState("bad state", current_status="denied")
        make_client(email="admin@acme.example", is_admin=True).post(path, json=body)

        real_audit.assert_called_once()
        item = real_audit.call_args.args[0]
        assert item["action"] == action
        assert item["actor"] == "admin@acme.example"
        assert item["actor_type"] == "user"
        assert item["request_id"] == "r-1"

    @pytest.mark.parametrize(
        "path,body,name,action",
        [
            (APPROVE, {}, "approve", "request.approve_failed"),
            (DENY, {"reason": "no"}, "deny", "request.deny_failed"),
            (REVOKE, {}, "revoke", "grant.revoke_failed"),
        ],
    )
    def test_failure_row_carries_the_error_code(self, make_client, cores, real_audit, path, body, name, action):
        cores[name].side_effect = Transient("flaky", reason_code="provider")
        # First-party oauth_user, not the bare "user" default -- see
        # test_calls_core_with_keywords_a_stored_copies_presenter_and_source above.
        make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True).post(
            path, json=body
        )

        details = real_audit.call_args.args[0]["details"]
        assert details["code"] == "transient"
        assert "flaky" in details["message"]
        assert details["source"] == "web"

    def test_api_key_failure_is_audited_as_api_key(self, make_client, cores, real_audit):
        cores["approve"].side_effect = NotFound("gone")
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(APPROVE, json={})
        assert real_audit.call_args.args[0]["actor_type"] == "api_key"

    @pytest.mark.parametrize(
        "path,body,name,action",
        [
            (APPROVE, {}, "approve", "request.approve_failed"),
            (DENY, {"reason": "no"}, "deny", "request.deny_failed"),
            (REVOKE, {}, "revoke", "grant.revoke_failed"),
        ],
    )
    def test_api_key_failure_is_audited_by_key_id_not_owner_email(
        self, make_client, cores, real_audit, path, body, name, action
    ):
        """The finding this fixes: _audit_failure used to source its actor
        from principal.email, which for an api_key caller is the owner_email,
        not the key_id -- and every existing test here only asserted
        actor_type, so this defect survived 14 reviews. make_client's stubbed
        key_store.authenticate returns key_id='a'*16 with owner_email=email,
        making the two values distinct enough to actually discriminate."""
        cores[name].side_effect = NotFound("gone")
        make_client(email="bot@acme.example", is_admin=True, actor_type="api_key").post(path, json=body)

        item = real_audit.call_args.args[0]
        assert item["action"] == action
        assert item["actor"] == "a" * 16
        assert item["actor"] != "bot@acme.example"

    @pytest.mark.parametrize(
        "name,reason_key,path,body",
        [
            ("deny", "reason", DENY, {"reason": "not justified"}),
            ("revoke", "reason", REVOKE, {"reason": "incident over"}),
        ],
    )
    def test_deny_and_revoke_failure_rows_carry_the_reason(
        self, make_client, cores, real_audit, name, reason_key, path, body
    ):
        cores[name].side_effect = InvalidState("bad", current_status="expired")
        make_client(email="admin@acme.example", is_admin=True).post(path, json=body)
        assert real_audit.call_args.args[0]["details"][reason_key] == body["reason"]

    def test_a_403_writes_no_audit_row(self, make_client, cores, real_audit):
        """Authorization is rejected before core is reached, so there is no
        mutation attempt to audit."""
        make_client(email="user@acme.example", is_admin=False).post(APPROVE, json={})
        real_audit.assert_not_called()


class TestNoDuplicateAuditRows:
    """Regression test for the duplicate-audit defect Task 6 fixed.

    Core emits the SUCCESS actions itself (``_emit_approval_audit``,
    ``_emit_denial_audit``, and the ``grant.revoked`` emit inside
    ``core.grants.revoke``). With core mocked out here, its emission never
    fires -- so ANY row observed on a success path was written by the route,
    which is exactly the defect.
    """

    @pytest.mark.parametrize("path,body", ROUTES)
    def test_success_path_writes_no_audit_row_from_the_route(self, make_client, cores, real_audit, path, body):
        response = make_client(email="admin@acme.example", is_admin=True).post(path, json=body)
        assert response.status_code == 200
        assert _actions(real_audit) == []

    @pytest.mark.parametrize("action", ["request.approved", "request.denied", "grant.revoked"])
    def test_route_never_emits_a_success_action(self, make_client, cores, real_audit, action):
        for path, body in ROUTES:
            make_client(email="admin@acme.example", is_admin=True).post(path, json=body)
        assert action not in _actions(real_audit)

    @pytest.mark.parametrize(
        "path,body,name,action",
        [
            (APPROVE, {}, "approve", "request.approve_failed"),
            (DENY, {"reason": "no"}, "deny", "request.deny_failed"),
            (REVOKE, {}, "revoke", "grant.revoke_failed"),
        ],
    )
    def test_exactly_one_row_per_failed_action(self, make_client, cores, real_audit, path, body, name, action):
        cores[name].side_effect = InvalidState("bad", current_status="denied")
        make_client(email="admin@acme.example", is_admin=True).post(path, json=body)
        assert _actions(real_audit).count(action) == 1
        assert len(_actions(real_audit)) == 1


class TestAuditActionsAllowlist:
    @pytest.mark.parametrize("action", ["request.approve_failed", "request.deny_failed", "grant.revoke_failed"])
    def test_action_is_allowlisted(self, action):
        from src.core.audit import ACTIONS

        assert action in ACTIONS, (
            f"{action} missing from the closed ACTIONS frozenset -- emit() would silently drop every row"
        )


class TestOauthAdminMayRevoke:
    """    Exercised through the REAL PrincipalMiddleware (real_client + a genuine
    mat_ credential), not make_client's dependency_overrides: this route's
    require_scope("approvals:write") dependency reads the ContextVar
    ApiPrincipal, which dependency_overrides never populates -- a
    make_client-based 200 here could be a false positive from bypassing the
    real scope check entirely.
    """

    def test_an_oauth_admin_may_revoke_a_grant(self, real_client, monkeypatch, real_audit):
        headers = _as_oauth_admin(monkeypatch, real_client)
        with patch("src.api.routers.admin_actions.revoke", return_value=_record(status="revoked")) as revoke_mock:
            response = real_client.post(REVOKE, json={"reason": "incident over"}, headers=headers)
        assert response.status_code == 200, response.text
        revoke_mock.assert_called_once()
