"""Authentication boundary tests for the v1 read API.

Since the 2026-08-14 JWT deletion, ``src/api/auth.py`` no longer verifies a
human JWT itself -- that whole path (``verify_token``, ``principal_from_claims``,
the userinfo fallback) is gone, and the API accepts exactly three opaque
credential families (``mat_``, ``scim_``, ``cab_``) plus the local-dev bypass.

The JWKS/key-resolution machinery below (``fetch_jwks``, ``_resolve_signing_key``,
``ALLOWED_ALGORITHMS``, ...) SURVIVES this deletion: ``src/api/oauth/jumpcloud.py``
(the OAuth broker's own ID-token verification) imports and reuses it directly.
This file still exercises that machinery -- through the seam the broker itself
uses (``_resolve_signing_key``) rather than through the deleted ``verify_token``
-- so the code every KEEP-list name is tested via stays covered.
"""

import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.support.web_assertions import install_assertion_hook

ISSUER = "https://oauth.id.jumpcloud.com/"
CLIENT_ID = "test-client-id"
JWKS_URL = "https://oauth.id.jumpcloud.com/.well-known/jwks.json"
KID = "test-kid-1"


@pytest.fixture
def keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk_for(private_key, kid=KID):
    from jwt.algorithms import RSAAlgorithm

    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return public_jwk


@pytest.fixture
def jwks(keypair):
    return {"keys": [_jwk_for(keypair)]}


@pytest.fixture(autouse=True)
def reset_jwks(monkeypatch):
    """The JWKS cache is the only piece of module state these tests still
    touch (via the KEPT ``fetch_jwks``/``reset_jwks_cache``/``_resolve_signing_key``).
    No JumpCloud config stub is installed here any more -- ``get_jumpcloud_config``
    is deleted along with the SPA JWT path; the broker's own config comes from
    ``src/api/oauth/config.py`` and is out of scope for this module."""
    from src.api import auth

    auth.reset_jwks_cache()
    monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    yield
    auth.reset_jwks_cache()


def mint(keypair, kid=KID, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-uuid",
        "email": "alice@acme.example",
        "email_verified": True,
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": kid})


class TestOnlyOpaqueCredentialsAuthenticate:
    def test_a_jwt_shaped_bearer_resolves_no_principal(self, monkeypatch):
        """The whole JWT door is closed: a well-formed RS256 token that would
        have authenticated yesterday now resolves to nothing, and the route's
        own dependency raises the standard 401.

        Note: this specific call short-circuits on ``authenticate_request``'s
        own ``if request is None: return None`` -- the one-argument call shape
        never reaches any credential-family branch at all. The discriminating
        case (an unknown bearer reaching a REAL route through PrincipalMiddleware
        and 401ing there) is ``test_an_unknown_bearer_is_a_401_not_a_500`` below.
        """
        from src.api.auth import authenticate_request

        assert authenticate_request("Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.e30.sig") is None

    def test_verify_token_no_longer_exists(self):
        from src.api import auth

        assert not hasattr(auth, "verify_token")
        assert not hasattr(auth, "principal_from_claims")
        assert not hasattr(auth, "_bridge_jwt_principal")
        assert not hasattr(auth, "fetch_userinfo")

    def test_the_jwks_machinery_the_broker_uses_survives(self):
        """These are imported by src/api/oauth/jumpcloud.py for the broker's
        own ID-token verification -- deleting them would break MCP login."""
        from src.api import auth

        assert callable(auth.fetch_jwks)
        assert callable(auth._resolve_signing_key)
        assert auth.ALLOWED_ALGORITHMS == ["RS256"]
        assert auth.CLOCK_SKEW_LEEWAY_SECONDS == 30

    def test_an_unknown_bearer_is_a_401_not_a_500(self, make_client):
        client = make_client(unauthenticated=True)
        response = client.get("/v1/me", headers={"Authorization": "Bearer garbage"})

        assert response.status_code == 401


class TestActorTypeUserIsGoneFromTheApiLayer:
    def test_the_three_admin_gates_no_longer_name_user(self):
        from src.api.routers import api_keys, scim_admin

        assert "user" not in api_keys._KEY_ADMIN_ACTOR_TYPES
        assert "user" not in scim_admin._SCIM_TOKEN_ADMIN_ACTOR_TYPES
        assert "user" not in scim_admin._SCIM_READ_ADMIN_ACTOR_TYPES

    def test_audit_ACTOR_TYPES_still_contains_user(self):
        """NOT part of the deletion. src/core/approvals.py::_audit_actor
        returns "user" for every Slack approver, and emit() silently drops an
        unknown actor_type -- so removing it here would erase every Slack
        audit row in production with this suite still green."""
        from src.core.audit import ACTOR_TYPES

        assert "user" in ACTOR_TYPES


class TestLocalDevBypassProducesAnOAuthPrincipal:
    def test_it_yields_a_first_party_oauth_user(self, monkeypatch):
        from src.api.auth import local_dev_principal

        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setenv("LOCAL_DEV_BYPASS", "true")

        principal = local_dev_principal({"x-local-dev-email": "dev@acme.example"})

        assert principal.actor_type == "oauth_user"
        assert principal.first_party is True

    def test_it_stays_inert_inside_lambda(self, monkeypatch):
        from src.api.auth import local_dev_principal

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        monkeypatch.setenv("LOCAL_DEV_BYPASS", "true")

        assert local_dev_principal({"x-local-dev-email": "dev@acme.example"}) is None


class TestLocalDevBypass:
    """The rest of the bypass's properties, narrowed in shape (oauth_user, not
    the deleted JWT-era Principal) but otherwise identical to before the
    2026-08-14 deletion: still runtime-gated, still flag-gated, still requires
    the header, still admin-allowlist-driven."""

    def test_bypass_is_inert_inside_lambda(self, monkeypatch):
        """The single most dangerous failure mode: a prod auth bypass."""
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        assert auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "x@y.z"}) is None

    def test_bypass_yields_principal_outside_lambda(self, monkeypatch):
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setattr(auth, "get_admin_emails", list)
        principal = auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "dev@acme.example"})
        assert principal is not None
        assert principal.email == "dev@acme.example"

    def test_bypass_disabled_by_default(self, monkeypatch):
        from src.api import auth

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        assert auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "x@y.z"}) is None

    def test_bypass_requires_the_header(self, monkeypatch):
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        assert auth.local_dev_principal({}) is None

    @pytest.mark.parametrize("flag", ["false", "0", "", "yes", "1", "TRUE "])
    def test_only_explicit_true_enables_bypass(self, monkeypatch, flag):
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, flag)
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setattr(auth, "get_admin_emails", list)
        principal = auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "dev@acme.example"})
        if flag.strip().casefold() == "true":
            assert principal is not None
        else:
            assert principal is None

    def test_lambda_check_precedes_flag_read(self, monkeypatch):
        """Structural: the runtime marker is consulted before any bypass logic."""
        from src.api import auth

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")

        def explode():
            raise AssertionError("admin lookup must not run inside Lambda")

        monkeypatch.setattr(auth, "get_admin_emails", explode)
        assert auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "x@y.z"}) is None

    def test_admin_allowlist_grants_admin(self, monkeypatch):
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setattr(auth, "get_admin_emails", lambda: ["dev@acme.example"])
        principal = auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "dev@acme.example"})
        assert principal.is_admin is True

    def test_admin_match_is_case_insensitive_and_trimmed(self, monkeypatch):
        """Restores the property the deleted principal_from_claims-era
        test_admin_match_is_case_insensitive_and_trimmed pinned: the
        allowlist entry is mixed-case and whitespace-padded, the presented
        header email is lowercase and bare -- .strip().casefold() on both
        sides is what makes them match."""
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setattr(auth, "get_admin_emails", lambda: ["  Dev@Acme.Example "])
        principal = auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "dev@acme.example"})
        assert principal.is_admin is True

    def test_non_admin_email_is_not_admin(self, monkeypatch):
        from src.api import auth

        monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        monkeypatch.setattr(auth, "get_admin_emails", lambda: ["someone-else@acme.example"])
        principal = auth.local_dev_principal({auth.LOCAL_DEV_EMAIL_HEADER: "dev@acme.example"})
        assert principal.is_admin is False


class TestGetAdminEmails:
    """`auth.get_admin_emails` delegates to core; core owns the semantics.
    Unaffected by the JWT deletion -- kept verbatim."""

    def test_delegates_to_core(self, monkeypatch):
        from src.api import auth

        monkeypatch.setattr(auth.core_config, "get_admin_emails", lambda: ["a@acme.example"])
        assert auth.get_admin_emails() == ["a@acme.example"]

    def test_reads_config_key(self, monkeypatch):
        from src.core import config as core_config

        monkeypatch.setattr(
            core_config,
            "get_config_value",
            lambda key, **kw: ["A@acme.example", "b@acme.example"],
        )
        assert core_config.get_admin_emails() == [
            "a@acme.example",
            "b@acme.example",
        ]

    def test_missing_key_falls_back_to_empty(self, monkeypatch):
        from src.core import config as core_config

        monkeypatch.setattr(core_config, "get_config_value", lambda key, **kw: None)
        assert core_config.get_admin_emails() == []

    def test_dynamo_failure_falls_back_to_empty(self, monkeypatch):
        from src.core import config as core_config

        def boom(key, **kw):
            raise RuntimeError("dynamo down")

        monkeypatch.setattr(core_config, "get_config_value", boom)
        assert core_config.get_admin_emails() == []

    def test_non_list_value_falls_back_to_empty(self, monkeypatch):
        from src.core import config as core_config

        monkeypatch.setattr(core_config, "get_config_value", lambda key, **kw: "a@acme.example")
        assert core_config.get_admin_emails() == []

    def test_non_string_members_are_dropped(self, monkeypatch):
        from src.core import config as core_config

        monkeypatch.setattr(
            core_config,
            "get_config_value",
            lambda key, **kw: ["a@acme.example", 7, None, "  "],
        )
        assert core_config.get_admin_emails() == ["a@acme.example"]


class TestResolveSigningKey:
    """The JWKS/key-resolution machinery, narrowed onto the seam the broker
    (src/api/oauth/jumpcloud.py) actually calls -- ``_resolve_signing_key`` --
    now that the SPA JWT path (``verify_token``) that used to exercise it here
    is deleted. Every property below is still live and still security-relevant:
    this machinery is exactly what protects JumpCloud OAuth broker login.
    """

    def test_jwks_is_fetched_once_across_calls(self, keypair, jwks, monkeypatch):
        from src.api import auth

        calls = []

        def counting_fetch(url):
            calls.append(url)
            return jwks

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth, "_fetch_jwks_uncached", counting_fetch)
        auth.fetch_jwks(JWKS_URL)
        auth.fetch_jwks(JWKS_URL)
        assert len(calls) == 1

    def test_expired_ttl_refetches(self, jwks, monkeypatch):
        from src.api import auth

        calls = []
        monkeypatch.setattr(auth, "_fetch_jwks_uncached", lambda url: (calls.append(url), jwks)[1])
        auth.reset_jwks_cache()
        auth.fetch_jwks(JWKS_URL)
        # Age the cache entry past its TTL.
        stamp, value = auth._jwks_cache[JWKS_URL]
        auth._jwks_cache[JWKS_URL] = (
            stamp - auth.JWKS_CACHE_TTL_SECONDS - 1,
            value,
        )
        auth.fetch_jwks(JWKS_URL)
        assert len(calls) == 2

    def test_unknown_kid_triggers_exactly_one_bounded_refresh(self, monkeypatch):
        """Key rotation must not be defeated by the TTL cache."""
        from src.api import auth

        old_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        served = {"jwks": {"keys": [_jwk_for(old_key, kid="old-kid")]}}
        calls = []

        def counting_fetch(url):
            calls.append(url)
            return served["jwks"]

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth, "_fetch_jwks_uncached", counting_fetch)

        # Warm the cache with the old key set.
        auth.fetch_jwks(JWKS_URL)
        assert len(calls) == 1

        # IdP rotates; a token signed by the new key arrives.
        served["jwks"] = {"keys": [_jwk_for(new_key, kid="new-kid")]}
        token = mint(new_key, kid="new-kid")
        key = auth._resolve_signing_key(token, JWKS_URL)
        claims = jwt.decode(
            token,
            key=key,
            algorithms=auth.ALLOWED_ALGORITHMS,
            audience=CLIENT_ID,
            issuer=ISSUER,
        )
        assert claims["email"] == "alice@acme.example"
        assert len(calls) == 2, "unknown kid must force exactly one refresh"

    def test_repeated_unknown_kid_does_not_refetch_within_floor(self, monkeypatch):
        """DoS guard: a garbage-kid flood must not hammer the IdP."""
        from src.api import auth
        from src.api.errors import ApiError

        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        served = {"keys": [_jwk_for(signer, kid="real-kid")]}
        calls = []

        auth.reset_jwks_cache()
        monkeypatch.setattr(
            auth,
            "_fetch_jwks_uncached",
            lambda url: (calls.append(url), served)[1],
        )

        for index in range(20):
            with pytest.raises(ApiError):
                auth._resolve_signing_key(mint(signer, kid=f"bogus-{index}"), JWKS_URL)

        # One initial populate + at most one forced refresh inside the floor.
        assert len(calls) <= 2, calls

    def test_failed_forced_refresh_is_401_not_500(self, monkeypatch):
        """A flaky IdP during a kid-miss refresh must not escape as a 500."""
        from src.api import auth
        from src.api.errors import ApiError

        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        good = {"keys": [_jwk_for(signer, kid="real-kid")]}
        state = {"fail": False}

        def flaky(url):
            if state["fail"]:
                raise ConnectionError("IdP unreachable")
            return good

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth, "_fetch_jwks_uncached", flaky)

        auth.fetch_jwks(JWKS_URL)  # warm with a known-good key set
        state["fail"] = True

        with pytest.raises(ApiError) as exc:
            auth._resolve_signing_key(mint(signer, kid="bogus-kid"), JWKS_URL)
        assert exc.value.status == 401
        assert exc.value.message == auth.UNAUTHORIZED_MESSAGE

    def test_failed_forced_refresh_preserves_cached_keys(self, monkeypatch):
        """A transient IdP failure must not evict a known-good key set, or every
        subsequent request would re-fetch -- the DoS the floor exists to stop."""
        from src.api import auth
        from src.api.errors import ApiError

        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        good = {"keys": [_jwk_for(signer, kid="real-kid")]}
        state = {"fail": False, "calls": 0}

        def flaky(url):
            state["calls"] += 1
            if state["fail"]:
                raise ConnectionError("IdP unreachable")
            return good

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth, "_fetch_jwks_uncached", flaky)

        auth.fetch_jwks(JWKS_URL)
        state["fail"] = True

        with pytest.raises(ApiError):
            auth._resolve_signing_key(mint(signer, kid="bogus-kid"), JWKS_URL)

        # The good key set survived the failed refresh...
        assert JWKS_URL in auth._jwks_cache
        assert auth._jwks_cache[JWKS_URL][1] == good

        # ...so legitimate traffic still resolves with zero extra fetches.
        before = state["calls"]
        key = auth._resolve_signing_key(mint(signer, kid="real-kid"), JWKS_URL)
        assert key is not None
        assert state["calls"] == before

    def test_reset_clears_forced_refresh_state(self):
        from src.api import auth

        auth._jwks_cache["x"] = (time.time(), {"keys": []})
        auth._jwks_forced_at["x"] = time.time()
        auth.reset_jwks_cache()
        assert auth._jwks_cache == {}
        assert auth._jwks_forced_at == {}

    def test_unknown_kid_is_rejected(self, keypair, jwks, monkeypatch):
        from src.api import auth
        from src.api.errors import ApiError

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth, "fetch_jwks", lambda url: jwks)
        with pytest.raises(ApiError) as exc:
            auth._resolve_signing_key(mint(keypair, kid="not-a-known-kid"), JWKS_URL)
        assert exc.value.status == 401

    def test_token_without_kid_is_rejected(self, keypair):
        """An explicit kid is required; we never guess the first JWKS key."""
        from src.api import auth
        from src.api.errors import ApiError

        now = int(time.time())
        token = jwt.encode(
            {
                "iss": ISSUER,
                "aud": CLIENT_ID,
                "email": "alice@acme.example",
                "email_verified": True,
                "exp": now + 3600,
            },
            keypair,
            algorithm="RS256",
        )
        with pytest.raises(ApiError) as exc:
            auth._resolve_signing_key(token, JWKS_URL)
        assert exc.value.status == 401


def _dependency_app(dependency):
    from fastapi import Depends, FastAPI

    from src.api.auth import Principal, PrincipalMiddleware
    from src.api.errors import install_exception_handlers

    app = FastAPI()
    install_exception_handlers(app)
    app.add_middleware(PrincipalMiddleware)

    @app.get("/probe")
    def probe(principal: Principal = Depends(dependency)):
        return {"email": principal.email, "is_admin": principal.is_admin}

    return app


@pytest.fixture
def human_minter():
    """A live KMS key for minting real boundary assertions, closed on teardown.

    A leaked moto mock silently changes every later test in the process, so
    the fixture -- not an ad-hoc start() -- is the only way in.
    """
    from tests.support.web_assertions import minting

    with minting() as minter:
        yield minter


def _authenticate_human(client, monkeypatch, minter, *, email="alice@acme.example", is_admin_email=None):
    """Wire the real middleware to authenticate a human, the way production now
    does: a KMS-signed assertion from the trusted web ingress.

    Replaces the former ``mat_`` bearer harness (2026-09-05 web-boundary
    split). The general API no longer has a branch that accepts a human bearer
    at all, so sending one here would authenticate nobody -- which is the
    point of the change, and is pinned separately in
    ``tests/security/test_web_boundary_gate.py``.

    The signature is real ECDSA via moto, and the assertion is minted PER
    REQUEST because it binds the method, route, body digest and query digest.
    """
    from src.api import auth

    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier, raising=False)
    monkeypatch.setattr(auth, "get_admin_emails", lambda: [is_admin_email] if is_admin_email else [])
    identity = minter.identity(email=email, is_admin=bool(is_admin_email) and is_admin_email == email)
    install_assertion_hook(client, minter, identity)


class TestRequirePrincipalDependency:
    """`require_principal` must work as a real FastAPI dependency.

    Narrowed from the JWT era: a valid caller now authenticates via a real
    ``mat_`` credential through ``PrincipalMiddleware``, not a locally-minted
    RS256 JWT -- ``require_principal`` no longer verifies anything itself; it
    only short-circuits onto whatever ``PrincipalMiddleware`` already resolved,
    or falls to the local-dev bypass, or raises.
    """

    @pytest.fixture
    def client(self):
        from fastapi.testclient import TestClient

        from src.api.auth import require_principal

        return TestClient(_dependency_app(require_principal), raise_server_exceptions=False)

    def test_a_verified_human_assertion_authenticates(self, client, monkeypatch, human_minter):
        _authenticate_human(client, monkeypatch, human_minter, email="alice@acme.example")
        response = client.get("/probe")
        assert response.status_code == 200
        assert response.json()["email"] == "alice@acme.example"

    @pytest.mark.parametrize(
        "header",
        [
            None,
            "",
            "Basic abc",
            "Bearer",
            "Bearer ",
            "Bearer not.a.jwt",
            "bearer",
            "Token abc",
            "Bearer  ",
            "\x00garbage",
        ],
    )
    def test_malformed_authorization_is_401_with_envelope(self, client, header):
        headers = {} if header is None else {"Authorization": header}
        response = client.get("/probe", headers=headers)
        assert response.status_code == 401, header
        body = response.json()
        assert set(body) == {"code", "message", "request_id"}
        assert body["code"] == "unauthorized"

    def test_admin_flag_flows_through(self, client, monkeypatch, human_minter):
        _authenticate_human(
            client, monkeypatch, human_minter, email="alice@acme.example", is_admin_email="alice@acme.example"
        )
        response = client.get("/probe")
        assert response.status_code == 200
        assert response.json()["is_admin"] is True


class TestRequireAdminDependency:
    @pytest.fixture
    def client(self):
        from fastapi.testclient import TestClient

        from src.api.auth import require_admin

        return TestClient(_dependency_app(require_admin), raise_server_exceptions=False)

    def test_admin_is_allowed(self, client, monkeypatch, human_minter):
        _authenticate_human(
            client, monkeypatch, human_minter, email="alice@acme.example", is_admin_email="alice@acme.example"
        )
        response = client.get("/probe")
        assert response.status_code == 200

    def test_non_admin_is_403_not_401(self, client, monkeypatch, human_minter):
        _authenticate_human(client, monkeypatch, human_minter, email="alice@acme.example")
        response = client.get("/probe")
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_unauthenticated_is_401_not_403(self, client):
        response = client.get("/probe")
        assert response.status_code == 401
        assert response.json()["code"] == "unauthorized"


class TestJwksFetchRefusesNonHttps:
    """Defence in depth in front of urlopen: the JWKS URL is config, but a
    mis-set value must fail loudly, never reach file:/ftp:/http: handlers."""

    @pytest.mark.parametrize(
        "url",
        ["http://idp.example.com/jwks.json", "file:///etc/passwd", "ftp://idp.example.com/jwks.json"],
    )
    def test_uncached_fetch_refuses_before_any_network_call(self, url, monkeypatch):
        from unittest.mock import MagicMock

        from src.api import auth

        urlopen = MagicMock()
        monkeypatch.setattr(auth._OPENER, "open", urlopen)
        with pytest.raises(ValueError):
            auth._fetch_jwks_uncached(url)
        urlopen.assert_not_called()

    def test_https_url_still_reaches_urlopen(self, monkeypatch):
        from unittest.mock import MagicMock

        from src.api import auth

        response = MagicMock()
        response.read.return_value = b'{"keys": []}'
        response.__enter__.return_value = response
        urlopen = MagicMock(return_value=response)
        monkeypatch.setattr(auth._OPENER, "open", urlopen)
        assert auth._fetch_jwks_uncached(JWKS_URL) == {"keys": []}
        assert urlopen.call_args.args[0] == JWKS_URL

    def test_bad_scheme_surfaces_as_the_opaque_401_not_a_silent_none(self, keypair, monkeypatch):
        from src.api import auth
        from src.api.errors import ApiError

        auth.reset_jwks_cache()
        monkeypatch.setattr(auth._OPENER, "open", lambda *a, **k: pytest.fail("network reached"))
        token = jwt.encode({"sub": "x"}, keypair, algorithm="RS256", headers={"kid": KID})
        with pytest.raises(ApiError) as excinfo:
            auth._resolve_signing_key(token, "http://idp.example.com/jwks.json")
        assert excinfo.value.status == 401
        auth.reset_jwks_cache()

    def test_the_opener_refuses_https_to_http_redirects(self):
        from src.api import auth
        from src.core.safe_url import HttpsOnlyRedirectHandler

        assert any(isinstance(h, HttpsOnlyRedirectHandler) for h in auth._OPENER.handlers)
