"""``requests: edit`` approves, denies and revokes on the api, and nothing else ``approvals:write`` opens.

Every client here drops make_client's dependency overrides, so the caller is whatever the middleware verified
from the real signed assertion and the real scope check runs.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.api.scopes import ROUTE_SCOPES
from src.security.console_permissions import AREAS, scopes_for_levels

HOLDER = dict(email="dana@example.com", actor_type="oauth_user", first_party=True, is_admin=False)
ADMIN = dict(email="admin@example.com", actor_type="oauth_user", first_party=True, is_admin=True)

APPROVE = "/v1/requests/r-1/approve"
DENY = "/v1/requests/r-1/deny"
REVOKE = "/v1/grants/r-1/revoke"
ACTIONS = [(APPROVE, None), (DENY, {"reason": "no"}), (REVOKE, {"reason": "done"})]


def _levels(levels):
    return tuple(sorted(scopes_for_levels(levels)))


REQUESTS_EDIT = _levels({"requests": "edit"})


@pytest.fixture
def signed(make_client):
    def _make(**who):
        client = make_client(**who)
        client.app.dependency_overrides.clear()
        return client

    return _make


def _record(**overrides):
    fields = dict(request_id="r-1", status="approved", user_email="someone@example.com", cloud_provider="aws")
    # What core.grants.revoke leaves at their defaults for a grant that is not an agent session.
    fields.update(issued_credentials_expire_at=None, issued_credentials_unreadable=False)
    fields.update(overrides)
    return MagicMock(**fields)


@pytest.fixture(autouse=True)
def _slack():
    with patch("src.api.routers.admin_actions.get_slack_client"):
        yield


@pytest.fixture
def cores():
    with (
        patch("src.api.routers.admin_actions.approve_for_actor", return_value=_record()) as approve,
        patch("src.api.routers.admin_actions.deny_for_actor", return_value=_record(status="denied")) as deny,
        patch("src.api.routers.admin_actions.revoke", return_value=_record(status="revoked")) as revoke,
    ):
        yield {"approve": approve, "deny": deny, "revoke": revoke}


@pytest.fixture
def audit_rows():
    with patch("src.core.audit.put_audit_event") as put:
        yield put


def _untouched(cores):
    return not any(core.called for core in cores.values())


@pytest.mark.parametrize("path,body", ACTIONS)
def test_a_requests_edit_holder_passes_the_three_actions(signed, cores, path, body):
    response = signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(path, json=body)
    assert response.status_code == 200, response.text
    assert sum(core.call_count for core in cores.values()) == 1


def test_a_role_holder_approval_forbids_self_approval_and_names_the_person(signed, cores):
    assert signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(APPROVE).status_code == 200
    kwargs = cores["approve"].call_args.kwargs
    assert kwargs["forbid_self_approval_by"] == HOLDER["email"]
    assert (kwargs["approver_id"], kwargs["actor"], kwargs["actor_type"]) == (
        HOLDER["email"],
        HOLDER["email"],
        "oauth_user",
    )


def test_a_role_holder_revoke_is_attributed_to_the_person(signed, cores):
    assert signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(REVOKE, json={}).status_code == 200
    assert cores["revoke"].call_args.args[1] == HOLDER["email"]
    assert cores["revoke"].call_args.kwargs["actor_type"] == "oauth_user"


@pytest.mark.parametrize(
    "who",
    [
        ADMIN,
        dict(ADMIN, console_scopes=REQUESTS_EDIT),
        dict(email="ops@example.com", actor_type="api_key", first_party=True, is_admin=True),
    ],
    ids=["admin", "admin_who_is_also_a_member", "api_key"],
)
def test_full_admins_and_api_keys_may_still_approve_their_own(signed, cores, who):
    assert signed(**who).post(APPROVE).status_code == 200
    assert cores["approve"].call_args.kwargs["forbid_self_approval_by"] is None


def test_an_admin_using_a_registered_client_may_not_approve_their_own(signed, cores):
    who = dict(ADMIN, first_party=False)
    assert signed(**who).post(APPROVE).status_code == 200
    assert cores["approve"].call_args.kwargs["forbid_self_approval_by"] == ADMIN["email"]
    assert cores["approve"].call_args.kwargs["source"] == "mcp"


@pytest.mark.parametrize(
    "scopes",
    [
        (),
        _levels({"requests": "read"}),
        _levels({**{a: "edit" for a in AREAS if a != "requests"}, "requests": "read"}),
    ],
    ids=["no_role", "requests_read", "edit_everywhere_else"],
)
@pytest.mark.parametrize("path,body", ACTIONS)
def test_anything_below_requests_edit_is_refused(signed, cores, scopes, path, body):
    response = signed(**HOLDER, console_scopes=scopes).post(path, json=body)
    assert (response.status_code, response.json()["code"]) == (403, "not_authorized")
    assert "approvals:write" in response.json()["message"], "the scope check still answers first, as before"
    assert _untouched(cores)


@pytest.mark.parametrize(
    "who",
    [
        dict(HOLDER, first_party=False),
        dict(HOLDER, agent_context=True),
        dict(ADMIN, agent_context=True),
        dict(ADMIN, first_party=False, is_admin=False),
    ],
    ids=["mcp_holder", "agent_holder", "agent_admin", "mcp_client"],
)
@pytest.mark.parametrize("path,body", ACTIONS)
def test_non_console_principals_holding_the_scope_are_refused(signed, cores, who, path, body):
    response = signed(**who, console_scopes=REQUESTS_EDIT).post(path, json=body)
    assert response.status_code == 403, response.text
    assert _untouched(cores)


OTHER_APPROVALS_WRITE_ROUTES = sorted(
    key
    for key, scope in ROUTE_SCOPES.items()
    if scope == "approvals:write" and not key.endswith(("/approve", "/deny", "/revoke"))
)
BODIES = {
    "PUT /v1/rules": {"rules": [], "default_action": "deny", "version": 1},
    "PUT /v1/config/auto-approve": {"enabled": True},
    "PUT /v1/workflows/order": {"workflow_ids": []},
    "POST /v1/api-keys": {"name": "x", "scopes": ["approvals:write"]},
    "POST /v1/workflows": {"name": "x", "conditions": {"providers_in": ["aws"]}, "action": {"auto_approve": True}},
    "PUT /v1/workflows/{workflow_id}": {
        "name": "x",
        "conditions": {"providers_in": ["aws"]},
        "action": {"auto_approve": True},
    },
}


def test_the_matrix_below_covers_every_other_route_the_scope_opens():
    assert len(OTHER_APPROVALS_WRITE_ROUTES) == 8


@pytest.mark.parametrize("route", OTHER_APPROVALS_WRITE_ROUTES)
def test_requests_edit_opens_nothing_else_approvals_write_opens(signed, route):
    method, template = route.split(" ", 1)
    path = template.replace("{workflow_id}", "w1").replace("{key_id}", "a" * 16)
    response = signed(**HOLDER, console_scopes=REQUESTS_EDIT).request(method, path, json=BODIES.get(route))
    assert response.status_code == 403, response.text


def test_requests_edit_never_becomes_the_approvals_write_scope(signed, cores):
    from src.api.principal import principal_from_oauth_token_record

    assert "approvals:write" not in REQUESTS_EDIT
    base = principal_from_oauth_token_record({"email": HOLDER["email"], "first_party": True}, admin_emails=[])
    assert not base.has_scope("approvals:write") and not base.is_admin


# --- Self-approval through the real core guard ---------------------------------


@pytest.fixture
def stored():
    """The real ``*_for_actor`` wrappers over a stubbed row; only the engines are mocked."""
    row = _record(status="pending", user_email="Dana@Example.COM", sandbox_lease_id=None)
    with (
        patch("src.core.approvals.get_access_request", return_value=row),
        patch("src.core.approvals.approve") as approve,
        patch("src.core.approvals.deny", side_effect=lambda **_: setattr(row, "status", "denied")) as deny,
    ):
        yield {"row": row, "approve": approve, "deny": deny}


def test_a_role_holder_approving_their_own_request_is_403_and_audited(signed, stored, audit_rows):
    response = signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(APPROVE)
    assert response.status_code == 403, response.text
    assert response.json()["code"] == "self_approval"
    assert response.json()["message"] == "You cannot approve your own request."
    stored["approve"].assert_not_called()
    [row] = [c.args[0] for c in audit_rows.call_args_list]
    assert (row["action"], row["actor"], row["request_id"]) == ("request.approve_failed", HOLDER["email"], "r-1")
    assert row["details"]["code"] == "self_approval"


def test_a_role_holder_may_deny_their_own_request(signed, stored, audit_rows):
    response = signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(DENY, json={"reason": "changed my mind"})
    assert response.status_code == 200, response.text
    stored["deny"].assert_called_once()


def test_a_role_holder_may_revoke_their_own_grant(signed):
    with patch(
        "src.api.routers.admin_actions.revoke", return_value=_record(status="revoked", user_email=HOLDER["email"])
    ) as revoke:
        response = signed(**HOLDER, console_scopes=REQUESTS_EDIT).post(REVOKE, json={})
    assert response.status_code == 200, response.text
    revoke.assert_called_once()


def test_the_action_routes_gain_no_request_parameters(make_client):
    schema = make_client(**ADMIN).get("/openapi.json").json()
    for path in (
        "/v1/requests/{request_id}/approve",
        "/v1/requests/{request_id}/deny",
        "/v1/grants/{request_id}/revoke",
    ):
        assert [p["name"] for p in schema["paths"][path]["post"]["parameters"]] == ["request_id"]
