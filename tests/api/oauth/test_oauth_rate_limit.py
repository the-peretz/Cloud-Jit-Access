"""Namespace-separation invariants for src.api.oauth.rate_limit's bucket keys.

Regression coverage for the incident: the per-client bucket key
used to be the raw client_id, which collided with the OauthClients table's
own primary key (client_id) for the first-party console client
("spa-console", terraform-seeded with no ttl). The bucket write's
if_not_exists(ttl, ...) stamped a short-lived ttl onto that row and DynamoDB
TTL deleted it, taking down console sign-in. This file pins the structural
property that makes that class of bug impossible going forward: every bucket
key carries a reserved prefix no registered client id can ever have.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from src.security.oauth_boundary import create_oauth_app as create_app

from src.api.oauth import rate_limit, tokens
from src.api.oauth.tokens import CLIENT_PREFIX

#: Derived, not hand-maintained: every callable in the module whose name
#: ends in "_bucket_key" is picked up automatically, so a future builder that
#: forgets to update this file is still covered rather than silently
#: escaping the invariant. The count assertion below guards against the
#: derivation itself silently finding nothing (e.g. a rename that no longer
#: matches the "_bucket_key" suffix) and the test suite vacuously passing.
BUCKET_KEY_BUILDERS = [value for name, value in vars(rate_limit).items() if name.endswith("_bucket_key")]

SAMPLE_INPUTS = ("203.0.113.1", "sess-abc123", "mcpc_" + "a" * 32, "spa-console")

RESERVED_PREFIXES = ("ip:", "sess:", "client:", "authz:")


class TestBucketKeyNamespaceSeparation:
    def test_the_builder_derivation_found_exactly_the_four_known_builders(self):
        """Guards the derivation itself: if this ever drops (or drifts from 4
        for a reason other than a deliberate new builder), the tests below
        would be vacuously trivial rather than actually checking anything."""
        assert len(BUCKET_KEY_BUILDERS) == 4
        assert BUCKET_KEY_BUILDERS

    def test_every_bucket_key_starts_with_a_reserved_prefix(self):
        for builder in BUCKET_KEY_BUILDERS:
            for sample_input in SAMPLE_INPUTS:
                key = builder(sample_input)
                assert key.startswith(RESERVED_PREFIXES), (
                    f"{builder.__name__}({sample_input!r}) produced {key!r}, "
                    "which does not start with any reserved bucket-key prefix"
                )

    def test_no_reserved_prefix_is_a_valid_registered_client_id_shape(self):
        """The property that actually matters: a reserved prefix can never
        equal (or be a prefix collision with) a real client id, whether that
        id is a DCR-minted ``mcpc_...`` id or a terraform-seeded first-party
        id like ``spa-console``. Pinned explicitly so the next bucket-key
        builder cannot regress the namespace separation by picking a prefix
        that happens to also be a legitimate client_id string."""
        mcpc_shaped = f"{CLIENT_PREFIX}_" + "a" * 32
        mcpc_generated = tokens.generate_client_id()
        terraform_seeded = "spa-console"

        for prefix in RESERVED_PREFIXES:
            assert not mcpc_shaped.startswith(prefix)
            assert not mcpc_generated.startswith(prefix)
            assert not terraform_seeded.startswith(prefix)
            # And the reverse: no real client id IS one of the bare prefixes.
            assert prefix not in (mcpc_shaped, mcpc_generated, terraform_seeded)

    def test_client_bucket_key_is_never_equal_to_the_raw_client_id(self):
        """The exact defect: before the fix, the per-client bucket key WAS
        the raw client_id, so this equality held and the DynamoDB write
        landed on the client's own row."""
        for client_id in ("spa-console", "mcpc_" + "b" * 32):
            assert rate_limit.client_bucket_key(client_id) != client_id

    def test_ip_and_session_bucket_keys_are_also_never_equal_to_their_raw_input(self):
        assert rate_limit.ip_bucket_key("spa-console") != "spa-console"
        assert rate_limit.session_bucket_key("spa-console") != "spa-console"


class TestAuthorizeBucketKey:
    def test_authorize_bucket_key_is_namespaced(self):
        """Same rule as every other builder in this module (see the module
        docstring): a bare IP must never be usable as a bucket key, since
        bucket rows share the OauthClients table's primary key with real
        registered clients."""
        assert rate_limit.authorize_bucket_key("203.0.113.7") == "authz:203.0.113.7"

    def test_authorize_bucket_key_is_never_equal_to_its_raw_input(self):
        assert rate_limit.authorize_bucket_key("spa-console") != "spa-console"


# ---------------------------------------------------------------------------
# Task 4: per-IP rate limiting on GET /oauth/authorize and GET /oauth/callback
# ---------------------------------------------------------------------------

_BASE = "https://api.test/Prod"
_CLIENT_ID = "mcpc_" + "a" * 32
_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"  # 43 chars, base64url

_BROKER = {
    "issuer": "https://oauth.id.jumpcloud.com/",
    "client_id": "broker-client-id",
    "client_secret": "broker-secret",
    "jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
    "authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
    "token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
}

_FLOW = {
    "flow_id": "jc-state-value",
    "client_id": _CLIENT_ID,
    "redirect_uri": _REDIRECT,
    "code_challenge": _CHALLENGE,
    "client_state": "client-state-abc",
    "jumpcloud_state": "jc-state-value",
    "jumpcloud_nonce": "the-nonce",
    "code_used": False,
}


def _authorize_params(**overrides):
    params = {
        "response_type": "code",
        "client_id": _CLIENT_ID,
        "redirect_uri": _REDIRECT,
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
        "state": "client-state-abc",
    }
    params.update(overrides)
    return {k: v for k, v in params.items() if v is not None}


@pytest.fixture
def rl_client(monkeypatch):
    monkeypatch.setattr("src.api.routers.oauth.get_broker_public_config", lambda: dict(_BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_broker_config", lambda: dict(_BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_api_base_url", lambda: _BASE)
    # config.canonical_resource_uri() / resource_indicator_is_acceptable() call
    # config's OWN get_api_base_url binding, not the router's from-import --
    # patching only the router's name leaves this one hitting real DynamoDB.
    monkeypatch.setattr("src.api.oauth.config.get_api_base_url", lambda: _BASE)
    with TestClient(create_app()) as test_client:
        yield test_client


@pytest.fixture
def registered_client():
    with patch("src.api.routers.oauth.get_client") as mock:
        mock.return_value = {
            "client_id": _CLIENT_ID,
            "redirect_uris": [_REDIRECT],
            "client_name": "Claude",
        }
        yield mock


@pytest.fixture(autouse=True)
def touched():
    with patch("src.api.routers.oauth.touch_client", return_value=True):
        yield


class TestAuthorizeIsRateLimited:
    def test_authorize_is_rate_limited_per_ip(self, rl_client, registered_client):
        with (
            patch("src.api.routers.oauth.consume_oauth_token", return_value=False),
            patch("src.api.routers.oauth.create_flow") as flows,
        ):
            response = rl_client.get(
                "/oauth/authorize",
                params=_authorize_params(),
                headers={"x-forwarded-for": "203.0.113.7"},
                follow_redirects=False,
            )
        assert response.status_code == 429, response.text
        assert response.json()["error"] == "temporarily_unavailable"
        flows.assert_not_called()

    def test_authorize_limiter_failure_fails_closed(self, rl_client, registered_client):
        with (
            patch("src.api.routers.oauth.consume_oauth_token", side_effect=RuntimeError("boom")),
            patch("src.api.routers.oauth.create_flow") as flows,
        ):
            response = rl_client.get(
                "/oauth/authorize",
                params=_authorize_params(),
                headers={"x-forwarded-for": "203.0.113.7"},
                follow_redirects=False,
            )
        assert response.status_code == 429, response.text
        assert response.json()["error"] == "temporarily_unavailable"
        flows.assert_not_called()

    def test_authorize_bucket_key_passed_to_the_limiter_is_namespaced(self, rl_client, registered_client):
        """The load-bearing assertion: the key handed to consume_oauth_token
        must be `authz:<ip>`, never a bare IP -- bucket rows share the
        OauthClients table with real client rows (see rate_limit.py's module
        docstring)."""
        registered_client.return_value["first_party"] = True
        calls = []

        def recording_fake(bucket_key, **kwargs):
            calls.append(bucket_key)
            return True

        with (
            patch("src.api.routers.oauth.consume_oauth_token", side_effect=recording_fake),
            patch("src.api.routers.oauth.create_flow", side_effect=lambda **kwargs: {"flow_id": "f", **kwargs}),
        ):
            rl_client.get(
                "/oauth/authorize",
                params=_authorize_params(),
                headers={"x-forwarded-for": "203.0.113.7"},
                follow_redirects=False,
            )
        assert calls == ["authz:203.0.113.7"]


class TestCallbackIsRateLimited:
    def test_callback_is_rate_limited_per_ip(self, rl_client):
        with (
            patch("src.api.routers.oauth.consume_oauth_token", return_value=False),
            patch("src.api.routers.oauth.get_flow") as get_flow,
        ):
            response = rl_client.get(
                "/oauth/callback",
                params={"state": "x", "code": "y"},
                headers={"x-forwarded-for": "198.51.100.9"},
                follow_redirects=False,
            )
        assert response.status_code == 429, response.text
        assert response.json()["error"] == "temporarily_unavailable"
        get_flow.assert_not_called()

    def test_callback_limiter_failure_fails_closed(self, rl_client):
        with (
            patch("src.api.routers.oauth.consume_oauth_token", side_effect=RuntimeError("boom")),
            patch("src.api.routers.oauth.get_flow") as get_flow,
        ):
            response = rl_client.get(
                "/oauth/callback",
                params={"state": "x", "code": "y"},
                headers={"x-forwarded-for": "198.51.100.9"},
                follow_redirects=False,
            )
        assert response.status_code == 429, response.text
        assert response.json()["error"] == "temporarily_unavailable"
        get_flow.assert_not_called()

    def test_callback_bucket_key_passed_to_the_limiter_is_namespaced(self, rl_client):
        calls = []

        def recording_fake(bucket_key, **kwargs):
            calls.append(bucket_key)
            return False

        with (
            patch("src.api.routers.oauth.consume_oauth_token", side_effect=recording_fake),
            patch("src.api.routers.oauth.get_flow") as get_flow,
        ):
            rl_client.get(
                "/oauth/callback",
                params={"state": "x", "code": "y"},
                headers={"x-forwarded-for": "198.51.100.9"},
                follow_redirects=False,
            )
        assert calls == ["authz:198.51.100.9"]
        get_flow.assert_not_called()


class TestVisitorAddressBehindTheEdge:
    """Through CloudFront, X-Forwarded-For ends ``..., <visitor>, <CloudFront>``."""

    CHAIN = "198.18.0.1, 203.0.113.7, 130.176.0.9"

    def _key_for(self, rl_client, monkeypatch, headers, *, mode="off", secret="edge-secret"):
        monkeypatch.setenv("ORIGIN_VERIFY_MODE", mode)
        monkeypatch.setenv("ORIGIN_VERIFY_SECRET", secret)
        with patch("src.api.routers.oauth.consume_oauth_token", return_value=False) as consume:
            rl_client.get("/oauth/authorize", headers=headers)
        return consume.call_args.args[0]

    @pytest.mark.parametrize("mode", ["off", "log", "enforce"])
    def test_the_visitor_is_used_when_the_origin_header_is_valid(self, rl_client, monkeypatch, mode):
        headers = {"x-forwarded-for": self.CHAIN, "x-origin-verify": "edge-secret"}
        key = self._key_for(rl_client, monkeypatch, headers, mode=mode)
        assert key == rate_limit.authorize_bucket_key("203.0.113.7")

    @pytest.mark.parametrize("origin", [None, "wrong"])
    def test_the_last_hop_is_used_without_a_valid_origin_header(self, rl_client, monkeypatch, origin):
        headers = {"x-forwarded-for": self.CHAIN}
        if origin:
            headers["x-origin-verify"] = origin
        key = self._key_for(rl_client, monkeypatch, headers)
        assert key == rate_limit.authorize_bucket_key("130.176.0.9")

    def test_no_configured_secret_keeps_the_last_hop(self, rl_client, monkeypatch):
        headers = {"x-forwarded-for": self.CHAIN, "x-origin-verify": ""}
        key = self._key_for(rl_client, monkeypatch, headers, secret="")
        assert key == rate_limit.authorize_bucket_key("130.176.0.9")

    def test_a_single_hop_is_used_as_it_is(self, rl_client, monkeypatch):
        headers = {"x-forwarded-for": "203.0.113.7", "x-origin-verify": "edge-secret"}
        key = self._key_for(rl_client, monkeypatch, headers)
        assert key == rate_limit.authorize_bucket_key("203.0.113.7")
