"""``GET /v1/me`` carries the sandbox capability (Plan 2, Task 7).

``accepting`` is the flag. ``visible`` is wider on purpose: a rollback (flag off)
must never hide a running lease from its holder or the console from an admin.
The holder's window is ``leases.visible_lease``'s, never re-derived here.

``permissions`` (console roles, Task 9) is a deliberate addition to the key set: the per-area
console level the console reads to decide which Settings sections to show.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from src.core.sandbox import leases
from tests.api.sandbox_world import ALICE, HOLDER_CLIENT, activate, iso, post_lease

ME = "/v1/me"


@pytest.fixture
def client(make_client):
    return make_client(**HOLDER_CLIENT)


@pytest.fixture
def admin(make_client):
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


def _pause(monkeypatch):
    monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")


def test_the_identity_fields_are_unchanged(client, store, world):
    body = client.get(ME).json()

    assert body["email"] == ALICE
    assert body["actor_type"] == "oauth_user"
    assert body["is_admin"] is False
    assert set(body) == {"email", "actor_type", "is_admin", "sandbox", "permissions"}
    assert set(body["sandbox"]) == {"visible", "accepting"}


def test_flag_on_is_visible_and_accepting(client, store, world):
    assert client.get(ME).json()["sandbox"] == {"visible": True, "accepting": True}


def test_flag_off_and_no_lease_is_neither(client, store, world, monkeypatch):
    _pause(monkeypatch)

    assert client.get(ME).json()["sandbox"] == {"visible": False, "accepting": False}


def test_a_kill_switch_stops_accepting_but_not_visibility_of_a_running_lease(client, store, world, monkeypatch):
    lease_id = post_lease(client).json()["lease_id"]
    activate(store, lease_id)
    world["killed"].add("sandbox.leases")

    assert client.get(ME).json()["sandbox"] == {"visible": True, "accepting": False}


def test_a_rollback_never_hides_a_running_lease_from_its_holder(client, store, world, monkeypatch):
    lease_id = post_lease(client).json()["lease_id"]
    activate(store, lease_id, started_ago=timedelta(days=100))  # an open lease is shown whatever its age
    _pause(monkeypatch)

    assert client.get(ME).json()["sandbox"] == {"visible": True, "accepting": False}


def test_a_recently_ended_lease_stays_visible_and_an_old_one_does_not(client, store, world, monkeypatch):
    lease_id = post_lease(client).json()["lease_id"]
    activate(store, lease_id, started_ago=timedelta(days=16))
    assert store.finish(lease_id, from_statuses={"active"}, to_status="ended", end_reason="expired")
    _pause(monkeypatch)
    assert client.get(ME).json()["sandbox"]["visible"] is True

    store.set_fields(lease_id, {"expires_at": iso(datetime.now(UTC) - timedelta(days=31))})
    assert client.get(ME).json()["sandbox"]["visible"] is False


def test_the_window_is_the_one_visible_lease_owns(client, store, world, monkeypatch):
    _pause(monkeypatch)
    with patch.object(leases, "visible_lease", return_value={"lease_id": "x"}) as visible:
        assert client.get(ME).json()["sandbox"]["visible"] is True
    visible.assert_called_once_with(ALICE)


def test_an_admin_sees_the_section_only_when_isb_is_configured(admin, store, world, monkeypatch):
    _pause(monkeypatch)
    assert admin.get(ME).json()["sandbox"] == {"visible": False, "accepting": False}

    world["config"]["isb_api_url"] = "https://isb.example.com"

    assert admin.get(ME).json()["sandbox"] == {"visible": True, "accepting": False}


def test_a_non_admin_is_not_shown_the_section_because_isb_is_configured(client, store, world, monkeypatch):
    _pause(monkeypatch)
    world["config"]["isb_api_url"] = "https://isb.example.com"

    assert client.get(ME).json()["sandbox"]["visible"] is False


@pytest.mark.parametrize("value", ["", "   ", None, 5])
def test_a_blank_isb_url_is_not_configured(admin, store, world, monkeypatch, value):
    _pause(monkeypatch)
    world["config"]["isb_api_url"] = value

    assert admin.get(ME).json()["sandbox"]["visible"] is False


def test_a_lease_read_error_never_fails_me(client, store, world, monkeypatch):
    with patch.object(leases.store, "get_holder", side_effect=RuntimeError("ddb down")):
        response = client.get(ME)

    assert response.status_code == 200
    assert response.json()["sandbox"] == {"visible": True, "accepting": True}  # flag on: still visible


def test_a_lease_read_error_with_the_flag_off_is_not_visible_but_still_200(client, store, world, monkeypatch):
    _pause(monkeypatch)
    with patch.object(leases.store, "get_holder", side_effect=RuntimeError("ddb down")):
        response = client.get(ME)

    assert response.status_code == 200
    assert response.json()["sandbox"] == {"visible": False, "accepting": False}


def test_a_config_read_error_never_fails_me(admin, store, world, monkeypatch):
    _pause(monkeypatch)

    def boom(key, **kwargs):
        raise RuntimeError("config down")

    with patch.object(leases, "get_config_value", boom):
        response = admin.get(ME)

    assert response.status_code == 200
    assert response.json()["sandbox"] == {"visible": False, "accepting": False}


# --- Console view role "All sandboxes" (2026-12-23) ---------------------------
VIEW = ("console:sandboxes:read",)
VIEWER_CLIENT = dict(email="dana@example.com", actor_type="oauth_user", first_party=True, console_scopes=VIEW)


def _signed(make_client, **who):
    """The caller the middleware verified from the signed assertion, not make_client's override."""
    signed = make_client(**who)
    signed.app.dependency_overrides.clear()
    return signed


def test_a_sandboxes_viewer_sees_the_section_only_when_isb_is_configured(make_client, store, world, monkeypatch):
    _pause(monkeypatch)
    viewer = _signed(make_client, **VIEWER_CLIENT)
    assert viewer.get(ME).json()["sandbox"] == {"visible": False, "accepting": False}

    world["config"]["isb_api_url"] = "https://isb.example.com"

    assert viewer.get(ME).json()["sandbox"] == {"visible": True, "accepting": False}


@pytest.mark.parametrize("who", [dict(first_party=False), dict(agent_context=True)])
def test_a_forged_sandboxes_scope_shows_nothing_to_a_non_console_principal(make_client, store, world, monkeypatch, who):
    _pause(monkeypatch)
    world["config"]["isb_api_url"] = "https://isb.example.com"

    assert _signed(make_client, **{**VIEWER_CLIENT, **who}).get(ME).json()["sandbox"]["visible"] is False


def test_a_sandboxes_viewer_cannot_extend_someone_elses_lease(make_client, client, store, world):
    lease_id = post_lease(client).json()["lease_id"]
    activate(store, lease_id, started_ago=timedelta(days=14))
    url, headers = f"/v1/sandbox/leases/{lease_id}/extend", {"Idempotency-Key": "k-ext"}
    plain = _signed(make_client, **{**VIEWER_CLIENT, "console_scopes": ()}).post(url, headers=headers)

    viewed = _signed(make_client, **VIEWER_CLIENT).post(url, headers=headers)

    assert viewed.status_code == plain.status_code >= 400
    assert viewed.json()["code"] == plain.json()["code"]
    # The control: the lease IS extendable, so ownership is the only thing that refused them.
    assert client.post(url, headers={"Idempotency-Key": "k-own"}).status_code == 202


@pytest.mark.parametrize("state", [{"action": "deny"}, {"teams": []}])
def test_a_sandboxes_viewer_requests_under_the_same_rules(make_client, store, world, state):
    world.update(state)
    plain = post_lease(_signed(make_client, **{**VIEWER_CLIENT, "console_scopes": ()}), key="k-plain")

    viewed = post_lease(_signed(make_client, **VIEWER_CLIENT), key="k-view")

    assert viewed.status_code == plain.status_code >= 400
    assert viewed.json()["code"] == plain.json()["code"]


def test_a_sandboxes_viewer_requests_a_sandbox_for_themself_only(make_client, store, world):
    response = post_lease(_signed(make_client, **VIEWER_CLIENT))

    assert response.status_code == 202, response.text
    assert response.json()["holder_email"] == VIEWER_CLIENT["email"]
