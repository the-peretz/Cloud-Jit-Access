import json
import time
from unittest.mock import patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.api import auth
from src.api.oauth import jumpcloud

ISSUER = "https://oauth.id.jumpcloud.com/"
BROKER_CLIENT_ID = "broker-client-id"
JWKS_URL = "https://oauth.id.jumpcloud.com/.well-known/jwks.json"
KID = "broker-kid-1"
NONCE = "the-nonce"

BROKER = {
    "issuer": ISSUER,
    "client_id": BROKER_CLIENT_ID,
    "client_secret": "broker-secret",
    "jwks_url": JWKS_URL,
    "authorization_endpoint": ISSUER + "oauth2/auth",
    "token_endpoint": ISSUER + "oauth2/token",
}


@pytest.fixture
def keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def wired_jwks(keypair, monkeypatch):
    """Serve the in-test public key as JumpCloud's JWKS, through the REAL
    src.api.auth JWKS machinery -- verify_id_token must reuse it, not
    reimplement key resolution."""
    from jwt.algorithms import RSAAlgorithm

    public_jwk = json.loads(RSAAlgorithm.to_jwk(keypair.public_key()))
    public_jwk.update({"kid": KID, "use": "sig", "alg": "RS256"})
    auth.reset_jwks_cache()
    monkeypatch.setattr(auth, "fetch_jwks", lambda url: {"keys": [public_jwk]})
    yield
    auth.reset_jwks_cache()


def mint(keypair, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": BROKER_CLIENT_ID,
        "sub": "jc-user-1",
        "email": "alice@acme.example",
        "email_verified": True,
        "nonce": NONCE,
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": KID})


class TestVerifyIdToken:
    def test_accepts_a_valid_token_and_returns_the_email(self, keypair):
        token = mint(keypair)
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) == ("alice@acme.example")

    def test_rejects_a_wrong_nonce(self, keypair):
        """The nonce is what binds this ID token to OUR flow. Without it, a
        token minted for a different login could be replayed into this one."""
        token = mint(keypair, nonce="someone-elses-nonce")
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_missing_nonce(self, keypair):
        token = mint(keypair)
        claims = jwt.decode(token, options={"verify_signature": False})
        del claims["nonce"]
        stripped = jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": KID})
        assert jumpcloud.verify_id_token(stripped, broker=BROKER, nonce=NONCE) is None

    def test_rejects_when_the_expected_nonce_is_empty_even_if_the_token_carries_none(self, keypair):
        """Hardening, not a live bug: an expected nonce of None/empty is
        unreachable in practice (/oauth/authorize always mints one via
        secrets.token_urlsafe), but a bare ``claims.get("nonce") != nonce``
        would fail OPEN if it were ever reached -- None == None. Reject
        whenever there is no expected nonce to bind against, regardless of
        what the token carries."""
        token = mint(keypair)
        claims = jwt.decode(token, options={"verify_signature": False})
        del claims["nonce"]
        stripped = jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": KID})
        assert jumpcloud.verify_id_token(stripped, broker=BROKER, nonce=None) is None
        assert jumpcloud.verify_id_token(stripped, broker=BROKER, nonce="") is None

    def test_rejects_email_verified_false(self, keypair):
        token = mint(keypair, email_verified=False)
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_email_verified_absent(self, keypair):
        """Absent is treated exactly like false -- fail closed, mirroring
        src/api/auth.py::verify_token."""
        token = mint(keypair)
        claims = jwt.decode(token, options={"verify_signature": False})
        del claims["email_verified"]
        stripped = jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": KID})
        assert jumpcloud.verify_id_token(stripped, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_truthy_non_true_email_verified(self, keypair):
        """`"true"` and `1` are truthy but are not True. The spec says
        `email_verified is True`, mandatory."""
        for value in ("true", 1, "yes"):
            token = mint(keypair, email_verified=value)
            assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_missing_email(self, keypair):
        token = mint(keypair)
        claims = jwt.decode(token, options={"verify_signature": False})
        del claims["email"]
        stripped = jwt.encode(claims, keypair, algorithm="RS256", headers={"kid": KID})
        assert jumpcloud.verify_id_token(stripped, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_wrong_audience(self, keypair):
        token = mint(keypair, aud="a-different-client")
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_wrong_issuer(self, keypair):
        token = mint(keypair, iss="https://evil.test/")
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_an_expired_token(self, keypair):
        token = mint(keypair, exp=int(time.time()) - 3600)
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) is None

    def test_rejects_alg_none(self, keypair):
        """The RS256 allowlist is reused from src.api.auth.ALLOWED_ALGORITHMS,
        which is what blocks alg=none and HS256 confusion. Never widen it."""
        claims = jwt.decode(mint(keypair), options={"verify_signature": False})
        unsigned = jwt.encode(claims, key=None, algorithm="none", headers={"kid": KID})
        assert jumpcloud.verify_id_token(unsigned, broker=BROKER, nonce=NONCE) is None

    def test_rejects_hs256_signed_with_the_public_key(self, keypair):
        """Algorithm confusion: sign with the PUBLIC key as an HMAC secret.

        Hand-rolled rather than ``jwt.encode(..., algorithm="HS256")``: PyJWT
        2.13.0's ``HMACAlgorithm.prepare_key`` now refuses a PEM/SSH-shaped key
        outright (``InvalidKeyError``), which would raise before a forged
        token could even be constructed -- the brief's spelling predates that
        guard. Building the token by hand keeps testing the real property:
        that ``verify_id_token`` rejects an HS256-signed token even though the
        HMAC "secret" happens to be the genuine RSA public key.
        """
        import base64
        import hashlib
        import hmac

        from cryptography.hazmat.primitives import serialization

        public_pem = keypair.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        claims = jwt.decode(mint(keypair), options={"verify_signature": False})

        def _segment(raw: bytes) -> bytes:
            return base64.urlsafe_b64encode(raw).rstrip(b"=")

        signing_input = (
            _segment(json.dumps({"alg": "HS256", "typ": "JWT", "kid": KID}).encode())
            + b"."
            + _segment(json.dumps(claims).encode())
        )
        signature = hmac.new(public_pem, signing_input, hashlib.sha256).digest()
        forged = (signing_input + b"." + _segment(signature)).decode()

        assert jumpcloud.verify_id_token(forged, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_token_signed_by_an_unknown_key(self, keypair):
        """Plain signature forgery, with a RESOLVABLE kid: the forged token's
        header names the SAME kid the JWKS serves (``wired_jwks`` above), so
        ``_resolve_signing_key`` succeeds and finds the genuine key -- only
        the signature check itself can reject this. This is the exact
        property ``verify_id_token``'s ``jwt.decode`` call (with
        ``auth.ALLOWED_ALGORITHMS``) depends on for MCP login: an attacker
        who can get JumpCloud to hand back a resolvable kid must still be
        unable to forge a token verifying under a key they do not hold."""
        attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        forged = mint(attacker)  # signed by `attacker`, header kid still KID
        assert jumpcloud.verify_id_token(forged, broker=BROKER, nonce=NONCE) is None

    def test_rejects_a_tampered_payload(self, keypair):
        """Re-encoding the payload without re-signing must fail the signature
        check, exactly like the forged-key case above -- the kid still
        resolves to the genuine key, so only the signature protects the
        claims from being altered in transit."""
        import base64

        header, payload, signature = mint(keypair).split(".")

        def _b64d(segment: str) -> bytes:
            return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

        def _b64e(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        claims = json.loads(_b64d(payload))
        claims["email"] = "attacker@acme.example"
        tampered = ".".join([header, _b64e(json.dumps(claims).encode()), signature])

        assert jumpcloud.verify_id_token(tampered, broker=BROKER, nonce=NONCE) is None

    def test_rejects_garbage(self):
        for value in ("", "not.a.token", None, "a.b.c"):
            assert jumpcloud.verify_id_token(value, broker=BROKER, nonce=NONCE) is None

    def test_email_is_normalized_lowercase(self, keypair):
        token = mint(keypair, email="Alice@Acme.Example")
        assert jumpcloud.verify_id_token(token, broker=BROKER, nonce=NONCE) == ("alice@acme.example")


class TestExchangeCode:
    def test_posts_the_authorization_code_grant_with_the_broker_secret(self):
        with patch.object(jumpcloud, "post_form", return_value={"id_token": "x"}) as m:
            result = jumpcloud.exchange_code(
                "jc-code", broker=BROKER, redirect_uri="https://api.test/Prod/oauth/callback"
            )
        assert result == {"id_token": "x"}
        url, data = m.call_args.args[0], m.call_args.args[1]
        assert url == BROKER["token_endpoint"]
        assert data["grant_type"] == "authorization_code"
        assert data["code"] == "jc-code"
        assert data["redirect_uri"] == "https://api.test/Prod/oauth/callback"
        assert data["client_id"] == BROKER_CLIENT_ID
        assert data["client_secret"] == BROKER["client_secret"]

    def test_a_transport_failure_is_none_not_an_exception(self):
        with patch.object(jumpcloud, "post_form", side_effect=OSError("boom")):
            assert jumpcloud.exchange_code("jc-code", broker=BROKER, redirect_uri="https://api.test/cb") is None

    def test_a_non_dict_response_is_none(self):
        with patch.object(jumpcloud, "post_form", return_value=None):
            assert jumpcloud.exchange_code("jc-code", broker=BROKER, redirect_uri="https://api.test/cb") is None

    def test_the_client_secret_never_reaches_a_log(self, caplog):
        with caplog.at_level("DEBUG"):
            with patch.object(jumpcloud, "post_form", return_value={"id_token": "x"}):
                jumpcloud.exchange_code("jc-code", broker=BROKER, redirect_uri="https://api.test/cb")
        assert BROKER["client_secret"] not in caplog.text
        assert "jc-code" not in caplog.text


class TestPostFormRefusesNonHttps:
    """The token endpoint is config; a mis-set scheme must fail loudly before
    any socket is opened, and must not leak the code or secret."""

    @pytest.mark.parametrize(
        "url",
        ["http://idp.example.com/oauth2/token", "file:///etc/passwd", "ftp://idp.example.com/token"],
    )
    def test_refuses_before_any_network_call(self, url):
        with patch.object(jumpcloud._OPENER, "open") as urlopen:
            with pytest.raises(ValueError):
                jumpcloud.post_form(url, {"code": "jc-code", "client_secret": "broker-secret"})
        urlopen.assert_not_called()

    def test_https_url_still_reaches_urlopen(self):
        response = type(
            "R",
            (),
            {
                "status": 200,
                "read": lambda self: b'{"id_token": "x"}',
                "__enter__": lambda self: self,
                "__exit__": lambda self, *a: False,
            },
        )()
        with patch.object(jumpcloud._OPENER, "open", return_value=response) as urlopen:
            assert jumpcloud.post_form(BROKER["token_endpoint"], {"code": "c"}) == {"id_token": "x"}
        assert urlopen.call_args.args[0].full_url == BROKER["token_endpoint"]

    def test_exchange_code_with_a_bad_scheme_is_none_and_logs_the_class_only(self, caplog):
        broker = {**BROKER, "token_endpoint": "http://idp.example.com/oauth2/token?secret=QUERYSECRET"}
        with patch.object(jumpcloud._OPENER, "open") as urlopen:
            with caplog.at_level("WARNING"):
                result = jumpcloud.exchange_code("jc-code", broker=broker, redirect_uri="https://api.test/cb")
        assert result is None
        urlopen.assert_not_called()
        assert "InsecureUrlError" in caplog.text
        error_records = [r for r in caplog.records if r.levelname == "ERROR"]
        assert error_records, "a permanent misconfiguration must log at ERROR, not WARNING"
        assert "scheme='http'" in error_records[0].getMessage()
        assert "endpoint_host='idp.example.com'" in error_records[0].getMessage()
        for leaked in ("QUERYSECRET", "jc-code", BROKER["client_secret"]):
            assert leaked not in caplog.text

    def test_the_opener_refuses_https_to_http_redirects(self):
        from src.core.safe_url import HttpsOnlyRedirectHandler

        assert any(isinstance(h, HttpsOnlyRedirectHandler) for h in jumpcloud._OPENER.handlers)

    def test_post_form_docstring_does_not_claim_it_never_raises(self):
        assert "never raises" not in jumpcloud.post_form.__doc__

    def test_exchange_code_with_a_malformed_endpoint_still_returns_none(self, caplog):
        broker = {**BROKER, "token_endpoint": "https://[::1\n/oauth2/token"}
        with patch.object(jumpcloud._OPENER, "open") as urlopen:
            with caplog.at_level("WARNING"):
                result = jumpcloud.exchange_code("jc-code", broker=broker, redirect_uri="https://api.test/cb")
        assert result is None
        urlopen.assert_not_called()
        assert any(r.levelname == "ERROR" and "unparseable" in r.getMessage() for r in caplog.records)

    def test_a_refused_downgrade_redirect_is_logged_as_a_redirect_not_a_misconfiguration(self, caplog):
        from src.core.safe_url import InsecureUrlError

        error = InsecureUrlError("refusing redirect to non-https target (scheme='http' host='evil.example.com')")
        with patch.object(jumpcloud._OPENER, "open", side_effect=error):
            with caplog.at_level("WARNING"):
                result = jumpcloud.exchange_code("jc-code", broker=BROKER, redirect_uri="https://api.test/cb")
        assert result is None
        text = " ".join(r.getMessage() for r in caplog.records if r.levelname == "ERROR")
        assert "redirect" in text
        assert "host='evil.example.com'" in text
        assert "jc-code" not in caplog.text
        assert BROKER["client_secret"] not in caplog.text
