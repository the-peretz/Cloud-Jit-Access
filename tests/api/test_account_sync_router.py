"""Admin routes for manual cloud-account sync: POST /v1/admin/account-sync and GET.

Patch the ROUTER's module bindings (``src.api.routers.account_sync.<name>``),
because that is the name the route body calls. The one end-to-end test patches
the core module's boundaries instead, and audit at ``put_audit_event`` (never at
``emit``, which silently drops unknown actions).
"""

from unittest.mock import patch

import pytest

from src.core.errors import SyncCooldown, Transient

SYNC_PATH = "/v1/admin/account-sync"
ROUTER = "src.api.routers.account_sync"

REQUEST_RESULT = {"status": "queued", "requested_at": "A", "cooldown_until": "B"}
STATUS_RESULT = {
    "last_requested": {"at": "2026-10-19T12:00:00+00:00", "by": "admin@acme.example"},
    "cooldown_until": "2026-10-19T12:05:00+00:00",
    "providers": [
        {
            "provider": "tencent",
            "display_name": "Tencent Cloud",
            "status": "failed",
            "at": "2026-10-19T12:00:03+00:00",
            "details": {"error_count": 2},
        }
    ],
}


@pytest.fixture
def admin(make_client):
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def non_admin(make_client):
    return make_client(email="alice@acme.example", is_admin=False, actor_type="oauth_user", first_party=True)


REFUSED_CALLERS = [
    dict(actor_type="api_key", is_admin=True),
    dict(actor_type="oauth_user", is_admin=True, first_party=False),
    dict(actor_type="oauth_user", is_admin=True, first_party=True, agent_context=True),
    dict(actor_type="oauth_user", is_admin=False, first_party=True),
]


def test_post_queues_for_a_first_party_admin(admin):
    with patch(f"{ROUTER}.request_account_sync", return_value=REQUEST_RESULT) as request:
        response = admin.post(SYNC_PATH)
    assert response.status_code == 202
    assert response.json() == REQUEST_RESULT
    request.assert_called_once_with(actor="admin@acme.example", actor_type="oauth_user")


def test_post_cooldown_is_409_sync_cooldown(admin):
    error = SyncCooldown(
        "An account sync was requested recently; try again after 2026-10-19T12:05:00+00:00",
        cooldown_until="2026-10-19T12:05:00+00:00",
    )
    with patch(f"{ROUTER}.request_account_sync", side_effect=error):
        response = admin.post(SYNC_PATH)
    assert response.status_code == 409
    body = response.json()
    assert body["code"] == "sync_cooldown"
    assert "2026-10-19T12:05:00+00:00" in body["message"]


def test_post_enqueue_failure_is_503_transient(admin):
    with patch(f"{ROUTER}.request_account_sync", side_effect=Transient("x", reason_code="sync_enqueue_failed")):
        response = admin.post(SYNC_PATH)
    assert response.status_code == 503
    assert response.json()["code"] == "transient"


@pytest.mark.parametrize("kwargs", REFUSED_CALLERS)
def test_post_refuses_everyone_but_a_human_console_admin(make_client, kwargs):
    client = make_client(email="mallory@acme.example", **kwargs)
    with patch(f"{ROUTER}.request_account_sync", return_value=REQUEST_RESULT) as request:
        response = client.post(SYNC_PATH)
    assert response.status_code == 403
    request.assert_not_called()


def test_post_unauthenticated_is_401(make_client):
    client = make_client(unauthenticated=True)
    with patch(f"{ROUTER}.request_account_sync", return_value=REQUEST_RESULT) as request:
        response = client.post(SYNC_PATH)
    assert response.status_code == 401
    request.assert_not_called()


def test_get_returns_status_for_a_first_party_admin(admin):
    with patch(f"{ROUTER}.account_sync_status", return_value=STATUS_RESULT):
        response = admin.get(SYNC_PATH)
    assert response.status_code == 200
    body = response.json()
    assert body["last_requested"] == STATUS_RESULT["last_requested"]
    assert body["cooldown_until"] == STATUS_RESULT["cooldown_until"]
    assert body["providers"] == STATUS_RESULT["providers"]


@pytest.mark.parametrize("kwargs", REFUSED_CALLERS)
def test_get_refuses_everyone_but_a_human_console_admin(make_client, kwargs):
    client = make_client(email="mallory@acme.example", **kwargs)
    with patch(f"{ROUTER}.account_sync_status", return_value=STATUS_RESULT) as status:
        response = client.get(SYNC_PATH)
    assert response.status_code == 403
    status.assert_not_called()


def test_post_writes_the_sync_requested_audit_row_end_to_end(admin, monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
    with (
        patch("src.core.account_sync.query_audit_events_for_date", return_value=([], None)),
        patch("src.core.account_sync.boto3") as boto3_module,
        patch("src.core.audit.put_audit_event") as put_audit_event,
    ):
        boto3_module.client.return_value.invoke.return_value = {"StatusCode": 202}
        response = admin.post(SYNC_PATH)

    assert response.status_code == 202
    put_audit_event.assert_called_once()
    item = put_audit_event.call_args.args[0]
    assert item["action"] == "sync.requested"
    assert item["actor"] == "admin@acme.example"
    assert item["actor_type"] == "oauth_user"
    assert item["details"] == {"trigger": "manual"}


def test_post_route_scope_is_declared():
    from src.api.scopes import HUMAN_ONLY_ROUTES, ROUTE_SCOPES
    from src.security.console_permissions import ROUTE_PERMISSIONS

    assert ROUTE_PERMISSIONS["POST /v1/admin/account-sync"] == ("account_sync", "edit")
    assert "POST /v1/admin/account-sync" not in ROUTE_SCOPES
    assert "POST /v1/admin/account-sync" not in HUMAN_ONLY_ROUTES


def test_the_boundary_forwards_account_sync_rather_than_serving_it():
    from src.security import api_key_authority
    from src.security.admin_authoring import is_admin_authoring_request
    from src.security.web_github import is_github_web_path

    for method in ("GET", "POST"):
        assert is_admin_authoring_request(method, SYNC_PATH) is False
    assert api_key_authority.handles(SYNC_PATH) is False
    assert is_github_web_path(SYNC_PATH) is False
