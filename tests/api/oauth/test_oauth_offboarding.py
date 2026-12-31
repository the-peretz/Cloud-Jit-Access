"""Sessions and unfinished sign-ins against a running offboarding, on real token, flow and closure rows."""

from unittest.mock import patch

import pytest

from src.api.oauth import store
from src.api.routers import oauth
from src.services import scim_deprovision, tombstones

from .test_oauth_token import BASE, CHALLENGE, CLIENT_ID, REDIRECT, REGISTERED_CLIENT, VERIFIER

EMAIL = "dana@acme.example"


@pytest.fixture
def client(oauth_tables, make_client, monkeypatch):
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value", lambda key, **kwargs: {"api_base_url": BASE}.get(key)
    )
    with (
        patch.object(oauth, "consume_oauth_token", return_value=True),
        patch.object(oauth, "get_client", return_value=dict(REGISTERED_CLIENT)),
        patch.object(oauth, "touch_client"),
    ):
        yield make_client()


def _offboard():
    result = {"oauth_tokens_revoked": 0, "token_families_tombstoned": 0, "oauth_revocation_failed": False}
    scim_deprovision._end_sessions(EMAIL, user_scim_id="u-1", reason="deactivated", result=result)
    return result


def _code(flow_id="flow-1"):
    store.create_flow(
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT,
        code_challenge=CHALLENGE,
        client_state="s",
        jumpcloud_state="js",
        jumpcloud_nonce="jn",
        flow_id=flow_id,
    )
    return store.attach_identity_to_flow(flow_id, email=EMAIL)


def _redeem(client, code):
    return client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": CLIENT_ID,
            "code_verifier": VERIFIER,
        },
    )


def _refresh(client, token):
    return client.post(
        "/oauth/token", data={"grant_type": "refresh_token", "refresh_token": token, "client_id": CLIENT_ID}
    )


def test_a_closed_session_cannot_be_refreshed(client):
    pair = _redeem(client, _code()).json()
    session_id = store.authenticate_refresh_token(pair["refresh_token"])["session_id"]
    tombstones.tombstone_token_family(session_id, reason="test")

    assert _refresh(client, pair["refresh_token"]).status_code == 400
    assert store.authenticate_access_token(pair["access_token"]) is None


def test_a_code_issued_before_offboarding_is_refused(client):
    code = _code()
    _offboard()

    assert _redeem(client, code).status_code == 400


def test_a_reactivated_person_can_sign_in_again(client):
    _offboard()

    pair = _redeem(client, _code("flow-2"))

    assert pair.status_code == 200
    assert _refresh(client, pair.json()["refresh_token"]).status_code == 200


def test_a_refresh_running_during_the_offboarding_leaves_no_session(client):
    pair = _redeem(client, _code()).json()
    real = oauth.issue_token_pair
    issued = []

    def issue_late(**kwargs):
        # The whole offboarding runs between the rotation and the new pair.
        _offboard()
        issued.append(real(**kwargs))
        return issued[-1]

    with patch.object(oauth, "issue_token_pair", side_effect=issue_late):
        response = _refresh(client, pair["refresh_token"])

    assert response.status_code == 400
    assert store.authenticate_access_token(issued[0]["access_token"]) is None
    assert store.authenticate_refresh_token(issued[0]["refresh_token"]) is None


def test_the_closure_is_written_before_the_tokens_are_revoked():
    order = []
    with (
        patch.object(tombstones, "close_sign_ins", side_effect=lambda *a, **k: order.append("sign_ins")),
        patch.object(
            scim_deprovision,
            "_tombstone_token_families_for_email",
            side_effect=lambda e: order.append("families") or 0,
        ),
        patch.object(
            scim_deprovision, "revoke_oauth_tokens_for_email", side_effect=lambda e: order.append("tokens") or 0
        ),
    ):
        _offboard()

    assert order == ["sign_ins", "families", "tokens"]
