import base64
import hashlib
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from src.security.oauth_boundary import create_oauth_app as create_app

from src.api.oauth import tokens

CLIENT_ID = "mcpc_" + "a" * 32
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
BASE = "https://api.test/Prod"
RESOURCE = f"{BASE}/mcp"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()

FLOW = {
    "flow_id": "flow-1",
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT,
    "code_challenge": CHALLENGE,
    "client_state": "s",
    "email": "alice@acme.example",
    "resource": RESOURCE,
    "code_used": True,
}

REGISTERED_CLIENT = {
    "client_id": CLIENT_ID,
    "redirect_uris": [REDIRECT],
    "client_name": "Claude",
}


@pytest.fixture
def client(monkeypatch):
    # The RFC 8707 validator derives the canonical resource from the
    # configured base URL, so both must be wired for the resource tests below.
    monkeypatch.setattr(
        "src.api.oauth.config.get_config_value",
        lambda key, **kwargs: {"api_base_url": BASE}.get(key),
    )
    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def allow_rate_limit():
    with patch("src.api.routers.oauth.consume_oauth_token", return_value=True) as mock:
        yield mock


@pytest.fixture(autouse=True)
def registered_client():
    "Registered client."
    with patch("src.api.routers.oauth.get_client", return_value=dict(REGISTERED_CLIENT)) as mock:
        yield mock


@pytest.fixture(autouse=True)
def not_closed():
    """Nothing is closed by offboarding; tests/api/oauth/test_oauth_offboarding.py covers that."""
    with patch("src.api.routers.oauth.sign_in_closed", return_value=False):
        yield


@pytest.fixture
def consumed():
    with patch("src.api.routers.oauth.consume_flow_code", return_value=dict(FLOW)) as m:
        yield m


@pytest.fixture
def issued():
    with patch("src.api.routers.oauth.issue_token_pair") as mock:
        mock.return_value = {
            "access_token": "mat_" + "a" * 16 + "_secret",
            "refresh_token": "mrt_" + "b" * 16 + "_secret",
            "expires_in": tokens.ACCESS_TOKEN_TTL_SECONDS,
            "session_id": "sess-new",
        }
        yield mock


def _code_form(**overrides):
    form = {
        "grant_type": "authorization_code",
        # The wire code is "<flow_id>.<code>". RFC 6749's token request carries
        # only `code`, and no real client would send a non-standard `flow_id`
        # field -- so the flow id rides inside the code itself, which is what
        # keeps the redemption a single keyed GetItem with no index.
        "code": "flow-1.our-auth-code",
        "redirect_uri": REDIRECT,
        "client_id": CLIENT_ID,
        "code_verifier": VERIFIER,
    }
    form.update(overrides)
    return {k: v for k, v in form.items() if v is not None}


class TestAuthorizationCodeGrant:
    def test_issues_an_access_and_refresh_pair(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["access_token"].startswith("mat_")
        assert body["refresh_token"].startswith("mrt_")
        assert body["token_type"] == "Bearer"
        assert body["expires_in"] == tokens.ACCESS_TOKEN_TTL_SECONDS

    def test_the_success_body_is_exactly_the_four_rfc_fields(self, client, consumed, issued):
        """Pin the response shape by set-equality, not by presence checks
        alone -- a stray extra key (e.g. a leaked ``scope`` or ``session_id``)
        must fail this test even though every individual assertion above would
        still pass."""
        response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 200, response.text
        assert set(response.json().keys()) == {"access_token", "token_type", "expires_in", "refresh_token"}

    def test_the_pair_is_issued_for_the_flows_verified_email(self, client, consumed, issued):
        client.post("/oauth/token", data=_code_form())
        assert issued.call_args.kwargs["email"] == "alice@acme.example"

    def test_no_caching_headers(self, client, consumed, issued):
        """RFC 6749 5.1: a token response MUST NOT be cached."""
        response = client.post("/oauth/token", data=_code_form())
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"

    def test_wrong_pkce_verifier_is_rejected(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(code_verifier="w" * 64))
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        issued.assert_not_called()

    def test_missing_verifier_is_rejected(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(code_verifier=None))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_client_id_must_match_the_flows_client(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(client_id="mcpc_" + "f" * 32))
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        issued.assert_not_called()

    def test_redirect_uri_must_match_the_flows_redirect_uri(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(redirect_uri="https://evil.test/cb"))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_a_code_that_does_not_verify_is_rejected(self, client, issued):
        with patch("src.api.routers.oauth.consume_flow_code", return_value=None):
            response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        issued.assert_not_called()

    def test_code_reuse_is_rejected(self, client, issued):
        """consume_flow_code is single-use at the storage layer (a conditional
        update). The second call returns None, which is this rejection."""
        with patch("src.api.routers.oauth.consume_flow_code", side_effect=[dict(FLOW), None]):
            first = client.post("/oauth/token", data=_code_form())
            second = client.post("/oauth/token", data=_code_form())
        assert first.status_code == 200
        assert second.status_code == 400
        assert second.json()["error"] == "invalid_grant"

    def test_a_flow_with_no_verified_email_cannot_mint_a_token(self, client, issued):
        """A code redeemed before /oauth/callback verified anyone would be a
        token with no identity behind it."""
        with patch("src.api.routers.oauth.consume_flow_code", return_value={**FLOW, "email": None}):
            response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 400
        issued.assert_not_called()

    def test_a_code_with_no_flow_prefix_is_rejected(self, client, consumed, issued):
        """Without the "<flow_id>." prefix there is nothing to look the flow up
        by, and guessing is not an option -- the table has no index."""
        response = client.post("/oauth/token", data=_code_form(code="nodot"))
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        issued.assert_not_called()

    def test_an_empty_code_half_is_rejected(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(code="flow-1."))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_the_verifier_never_reaches_a_log(self, client, consumed, issued, caplog):
        with caplog.at_level("DEBUG"):
            client.post("/oauth/token", data=_code_form())
        assert VERIFIER not in caplog.text
        assert "our-auth-code" not in caplog.text
        assert "flow-1" not in caplog.text
        assert "oauth code redeemed" in caplog.text


REFRESH_RECORD = {
    "token_id": "b" * 16,
    "kind": "refresh",
    "email": "alice@acme.example",
    "client_id": CLIENT_ID,
    "session_id": "sess-1",
    "expires_at": 9999999999,
    "revoked": False,
}


class TestRefreshTokenGrant:
    @pytest.fixture
    def authenticated_refresh(self):
        with patch("src.api.routers.oauth.authenticate_refresh_token", return_value=dict(REFRESH_RECORD)) as mock:
            yield mock

    @pytest.fixture
    def revoked(self):
        with patch("src.api.routers.oauth.revoke_token", return_value=True) as mock:
            yield mock

    def _form(self, **overrides):
        form = {
            "grant_type": "refresh_token",
            "refresh_token": "mrt_" + "b" * 16 + "_secret",
            "client_id": CLIENT_ID,
        }
        form.update(overrides)
        return {k: v for k, v in form.items() if v is not None}

    def test_issues_a_fresh_pair(self, client, authenticated_refresh, revoked, issued):
        response = client.post("/oauth/token", data=self._form())
        assert response.status_code == 200, response.text
        assert response.json()["access_token"].startswith("mat_")
        assert response.json()["refresh_token"].startswith("mrt_")

    def test_the_old_refresh_token_is_revoked_on_rotation(self, client, authenticated_refresh, revoked, issued):
        client.post("/oauth/token", data=self._form())
        revoked.assert_called_once_with("b" * 16)

    def test_the_new_pair_stays_in_the_same_session_family(self, client, authenticated_refresh, revoked, issued):
        client.post("/oauth/token", data=self._form())
        assert issued.call_args.kwargs["session_id"] == "sess-1"

    def test_rotation_does_not_extend_the_family_ceiling(self, client, authenticated_refresh, revoked, issued):
        """30 days is a hard re-login ceiling (spec section 2). The new pair
        inherits the OLD refresh token's expiry as its family ceiling, so a
        client refreshing forever still has to log in on day 30."""
        client.post("/oauth/token", data=self._form())
        assert issued.call_args.kwargs["family_expires_at"] == 9999999999

    def test_reuse_of_a_revoked_refresh_token_kills_the_whole_family(self, client, issued):
        """OAuth 2.1 theft response: a reused refresh token means either the
        client or an attacker holds a copy and we cannot tell which, so both
        lose the session."""
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=None),
            patch("src.api.routers.oauth.find_revoked_refresh_session", return_value="sess-1"),
            patch("src.api.routers.oauth.revoke_session") as kill,
        ):
            response = client.post("/oauth/token", data=self._form())
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        kill.assert_called_once_with("sess-1")
        issued.assert_not_called()

    def test_an_unknown_refresh_token_revokes_nothing(self, client, issued):
        """Only a token we ISSUED and then revoked implies theft. A garbage
        string must not let an attacker kill an arbitrary session."""
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=None),
            patch("src.api.routers.oauth.find_revoked_refresh_session", return_value=None),
            patch("src.api.routers.oauth.revoke_session") as kill,
        ):
            response = client.post("/oauth/token", data=self._form(refresh_token="mrt_" + "0" * 16 + "_nope"))
        assert response.status_code == 400
        kill.assert_not_called()

    def test_an_access_token_presented_as_a_refresh_token_is_rejected(self, client, issued):
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=None),
            patch("src.api.routers.oauth.find_revoked_refresh_session", return_value=None),
        ):
            response = client.post("/oauth/token", data=self._form(refresh_token="mat_" + "a" * 16 + "_secret"))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_client_id_must_match_the_tokens_client(self, client, authenticated_refresh, revoked, issued):
        response = client.post("/oauth/token", data=self._form(client_id="mcpc_" + "f" * 32))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_missing_refresh_token_is_rejected(self, client, issued):
        response = client.post("/oauth/token", data=self._form(refresh_token=None))
        assert response.status_code == 400
        issued.assert_not_called()

    def test_the_loser_of_a_concurrent_refresh_race_gets_invalid_grant(self, client, authenticated_refresh, issued):
        """revoke_token is a conditional update: it returns False for whichever
        of two interleaved refreshes of the same token loses the race. Without
        gating on that return, the loser would still mint a second live token
        pair from a token it did NOT successfully revoke -- two live pairs from
        one refresh token, and the loser's still-held token would trigger
        spurious family revocation on its next use."""
        with patch("src.api.routers.oauth.revoke_token", return_value=False):
            response = client.post("/oauth/token", data=self._form())
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        issued.assert_not_called()


class TestTokenResourceIndicator:
    """RFC 8707 on the TOKEN request, required by the MCP authorization spec
    (2025-11-25) alongside the authorization request. Both grants validate it
    the same way: absent passes (older clients), present-but-foreign is
    `invalid_target`."""

    def test_the_canonical_resource_is_accepted_on_the_code_grant(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(resource=RESOURCE))
        assert response.status_code == 200, response.text

    def test_an_omitted_resource_is_accepted_on_the_code_grant(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 200, response.text

    def test_a_trailing_slash_is_the_same_resource(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(resource=RESOURCE + "/"))
        assert response.status_code == 200, response.text

    def test_a_foreign_resource_is_invalid_target_on_the_code_grant(self, client, consumed, issued):
        response = client.post("/oauth/token", data=_code_form(resource="https://evil.test/mcp"))
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        issued.assert_not_called()

    def test_a_foreign_resource_is_rejected_BEFORE_the_code_is_burned(self, client, consumed, issued):
        """Single-use codes are a scarce resource. A request rejected for
        naming the wrong target must not consume the user's code and force
        them to log in again."""
        client.post("/oauth/token", data=_code_form(resource="https://evil.test/mcp"))
        consumed.assert_not_called()

    def test_a_resource_disagreeing_with_the_flows_stored_value_is_rejected(self, client, issued):
        """The two legs of one flow must name the same resource. Here the
        authorize leg stored the canonical URI and the token leg names a
        different (also-canonical-looking) one."""
        with patch(
            "src.api.routers.oauth.consume_flow_code", return_value={**FLOW, "resource": "https://api.test/Prod/other"}
        ):
            response = client.post("/oauth/token", data=_code_form(resource=RESOURCE))
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        issued.assert_not_called()

    def test_the_canonical_resource_is_accepted_on_the_refresh_grant(self, client, issued):
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=dict(REFRESH_RECORD)),
            patch("src.api.routers.oauth.revoke_token", return_value=True),
        ):
            response = client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "mrt_" + "b" * 16 + "_secret",
                    "client_id": CLIENT_ID,
                    "resource": RESOURCE,
                },
            )
        assert response.status_code == 200, response.text

    def test_a_foreign_resource_is_invalid_target_on_the_refresh_grant(self, client, issued):
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=dict(REFRESH_RECORD)),
            patch("src.api.routers.oauth.revoke_token") as revoked,
        ):
            response = client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "mrt_" + "b" * 16 + "_secret",
                    "client_id": CLIENT_ID,
                    "resource": "https://evil.test/mcp",
                },
            )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        issued.assert_not_called()
        # Rejected before rotation: a wrong-target request must not cost the
        # caller their live refresh token.
        revoked.assert_not_called()

    def test_an_omitted_resource_is_accepted_on_the_refresh_grant(self, client, issued):
        with (
            patch("src.api.routers.oauth.authenticate_refresh_token", return_value=dict(REFRESH_RECORD)),
            patch("src.api.routers.oauth.revoke_token", return_value=True),
        ):
            response = client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "mrt_" + "b" * 16 + "_secret",
                    "client_id": CLIENT_ID,
                },
            )
        assert response.status_code == 200, response.text


class TestTokenEndpointGeneral:
    def test_unsupported_grant_type_is_rejected(self, client):
        response = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": CLIENT_ID})
        assert response.status_code == 400
        assert response.json()["error"] == "unsupported_grant_type"

    def test_missing_grant_type_is_rejected(self, client):
        assert client.post("/oauth/token", data={"client_id": CLIENT_ID}).status_code == 400

    def test_rate_limited_per_client_id(self, client, consumed, issued, allow_rate_limit):
        allow_rate_limit.return_value = False
        response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 429
        issued.assert_not_called()

    def test_the_bucket_key_is_namespaced_not_the_raw_client_id(self, client, consumed, issued, allow_rate_limit):
        """Was ``== CLIENT_ID`` before the incident: a raw client_id
        bucket key upserts into the SAME DynamoDB item as the client row
        (OauthClients is keyed by client_id), and the first-party client id
        ``spa-console`` has no ``ttl`` by design -- the bucket write's
        ``if_not_exists(ttl, ...)`` stamped a short-lived TTL onto that row and
        DynamoDB TTL deleted it, taking down console sign-in. The bucket key
        must be namespaced so it can never collide with a client row's key."""
        client.post("/oauth/token", data=_code_form())
        assert allow_rate_limit.call_args.args[0] == f"client:{CLIENT_ID}"

    def test_a_rate_limiter_fault_fails_closed(self, client, consumed, issued, allow_rate_limit):
        allow_rate_limit.side_effect = RuntimeError("dynamo down")
        response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 429
        issued.assert_not_called()


class TestUnknownClientNeverConsumesTheBucket:
    "Testunknownclientneverconsumesthebucket."

    def test_unknown_client_is_rejected_before_the_bucket_is_touched(self, client, issued, allow_rate_limit):
        with patch("src.api.routers.oauth.get_client", return_value=None):
            response = client.post("/oauth/token", data=_code_form())
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_client"
        allow_rate_limit.assert_not_called()
        issued.assert_not_called()

    def test_the_bucket_is_consumed_only_for_a_known_client(
        self, client, consumed, issued, allow_rate_limit, registered_client
    ):
        client.post("/oauth/token", data=_code_form())
        registered_client.assert_called_once_with(CLIENT_ID)
        allow_rate_limit.assert_called_once()
