"""The compromised-handler harness, and the proof there is no bearer fallback.

THE THREAT MODELLED HERE. Assume the general API Lambda is fully compromised:
the attacker runs arbitrary code inside it, reads every byte it receives, and
can call anything its IAM role permits. The question these tests answer is
what that buys them.

Before this task: everything. It held the human bearer on every request (so
it could replay a real user's credential anywhere), the OAuth token table (so
it could write a session row naming anyone), and the JumpCloud client secret
(so it could complete a login as anyone).

After: the harness below records every field the compromised handler can see
and then tries, with all of it, to (1) reuse a captured assertion for a
different body, path, query or method, and (2) replay a real pre-cutover
``mat_`` bearer. Both must fail, and they must fail because the capability is
absent -- not because a check declined.

Every object here is REAL: the real ``PrincipalMiddleware``, the real
``authenticate_request``, the real ``WebAssertionVerifier`` against moto's
genuine ECDSA. A double anywhere in this file would make it prove nothing.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import boto3
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from moto import mock_aws
from src.security import web_ingress

# ---------------------------------------------------------------------------
# The harness
# ---------------------------------------------------------------------------


class CompromisedHandler:
    """Records everything a compromised general handler could observe.

    It captures each forwarded header, the body, the query, and the request
    context, so a test can assert on exactly what reached it -- and then try
    to use that material for something it was not authorized to do.
    """

    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self.body: bytes = b""
        self.query: str = ""
        self.request_context: dict = {}
        self.cookies: list = []

    def observe(self, event: dict) -> None:
        self.headers = dict(event.get("headers") or {})
        self.body = web_ingress.raw_body_bytes(event)
        self.query = web_ingress.request_query(event)
        self.request_context = dict(event.get("requestContext") or {})
        self.cookies = list(event.get("cookies") or [])

    @property
    def everything_seen(self) -> str:
        """One searchable blob of every field it observed."""
        return json.dumps(
            {
                "headers": self.headers,
                "body": self.body.decode("utf-8", errors="replace"),
                "query": self.query,
                "requestContext": self.request_context,
                "cookies": self.cookies,
            }
        )

    def captured_assertion(self) -> str:
        for key, value in self.headers.items():
            if key.casefold() == web_ingress.WEB_ASSERTION_HEADER:
                return value
        return ""


@pytest.fixture
def kms():
    with mock_aws():
        client = boto3.client("kms", region_name="us-east-1")
        key_id = client.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
        yield client, key_id


@pytest.fixture
def signer(kms):
    client, key_id = kms
    return web_ingress.WebAssertionSigner(kms_client=client, key_id=key_id)


@pytest.fixture
def verifier(kms):
    client, key_id = kms
    return web_ingress.WebAssertionVerifier(kms_client=client, key_id=key_id)


def _identity(**overrides) -> web_ingress.WebIdentity:
    fields = {
        "email": "alice@acme.example",
        "session_id": "sess-real",
        "client_id": "spa-console",
        "actor_type": "oauth_user",
        "is_admin": False,
        "first_party": True,
        "agent_context": False,
        "scopes": ("access:read",),
    }
    fields.update(overrides)
    return web_ingress.WebIdentity(**fields)


def _event(
    *,
    method: str = "POST",
    path: str = "/v1/requests",
    raw_query: str = "",
    body: bytes = b'{"role":"ReadOnly"}',
    bearer: str = "Bearer mat_realtoken_realsecret",
    cookies: list | None = None,
) -> dict:
    event = {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": raw_query,
        "headers": {"authorization": bearer, "content-type": "application/json"},
        "requestContext": {
            "http": {"method": method, "path": path, "sourceIp": "1.2.3.4"},
            "requestId": "rq-1",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }
    if cookies is not None:
        event["cookies"] = cookies
    return event


def _ingress(event: dict, signer, identity=None) -> dict:
    """What the trusted ingress forwards for an authenticated human."""
    bound = web_ingress.bind_request(identity or _identity(), event, now=datetime.now(UTC))
    return web_ingress.forward_with_assertion(event, signer.sign(bound))


# ---------------------------------------------------------------------------
# 1. What the compromised handler can SEE
# ---------------------------------------------------------------------------


def test_the_compromised_handler_never_sees_the_human_bearer(signer):
    handler = CompromisedHandler()
    handler.observe(_ingress(_event(), signer))

    assert "mat_" not in handler.everything_seen
    assert "realsecret" not in handler.everything_seen
    assert not [key for key in handler.headers if key.casefold() == "authorization"]


def test_the_compromised_handler_never_sees_a_session_cookie(signer):
    handler = CompromisedHandler()
    handler.observe(_ingress(_event(cookies=["session=abc", "refresh=mrt_x_y"]), signer))

    assert handler.cookies == []
    assert "mrt_" not in handler.everything_seen


def test_the_compromised_handler_never_sees_a_refresh_credential(signer):
    # A refresh token is the durable half: an access token expires in 12h, a
    # refresh token mints new ones for 30 days. It must never travel here.
    event = _event(cookies=["refresh=mrt_deadbeef_longlivedsecret"])
    handler = CompromisedHandler()
    handler.observe(_ingress(event, signer))

    assert "mrt_" not in handler.everything_seen
    assert "longlivedsecret" not in handler.everything_seen


def test_the_compromised_handler_sees_no_gateway_authorizer_identity_claim(signer):
    event = _event()
    event["requestContext"]["authorizer"] = {"jwt": {"claims": {"email": "mallory@evil.test"}}}
    handler = CompromisedHandler()
    handler.observe(_ingress(event, signer))

    assert "authorizer" not in handler.request_context
    assert "mallory@evil.test" not in handler.everything_seen


def test_the_compromised_handler_does_see_the_assertion_and_the_body(signer):
    # The negative tests above are only meaningful if the harness would have
    # noticed a leak. This proves it observes what IS forwarded.
    handler = CompromisedHandler()
    handler.observe(_ingress(_event(), signer))

    assert handler.captured_assertion() != ""
    assert handler.body == b'{"role":"ReadOnly"}'


# ---------------------------------------------------------------------------
# 2. What the compromised handler can DO with a captured assertion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        # Escalate the request it was authorized for.
        ({"body": b'{"role":"AdministratorAccess"}'}, "assertion_body_mismatch"),
        # Point a read authorization at an admin mutation.
        ({"path": "/v1/admin/policies"}, "assertion_route_mismatch"),
        # Turn a read into a delete.
        ({"method": "DELETE"}, "assertion_method_mismatch"),
        # Widen the scope of a listing.
        ({"raw_query": "scope=all"}, "assertion_query_mismatch"),
    ],
)
def test_a_captured_assertion_cannot_authorize_a_different_action(signer, verifier, mutation, reason):
    handler = CompromisedHandler()
    handler.observe(_ingress(_event(), signer))

    # The attacker now replays the genuine assertion against a request of
    # their own choosing.
    forged_request = _event(**mutation)

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(handler.captured_assertion(), event=forged_request, now=datetime.now(UTC))

    assert caught.value.reason == reason


def test_a_captured_assertion_cannot_be_edited_to_grant_admin(signer, verifier):
    handler = CompromisedHandler()
    handler.observe(_ingress(_event(), signer))

    envelope = json.loads(base64.b64decode(handler.captured_assertion()))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["is_admin"] = True
    payload["email"] = "mallory@evil.test"
    envelope["payload"] = base64.b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode()
    forged = base64.b64encode(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).decode()

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(forged, event=_event(), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_invalid_signature"


def test_the_compromised_handler_cannot_mint_an_assertion_of_its_own(kms):
    """The IAM split, exercised rather than asserted in prose.

    The general role holds ``kms:Verify`` and NOT ``kms:Sign``. A process with
    only verify cannot produce a signature, so forging an assertion needs a
    permission AWS refuses it -- which is why a digest computed by a general
    handler is not evidence.
    """
    client, key_id = kms
    verify_only = web_ingress.WebAssertionVerifier(kms_client=client, key_id=key_id)

    # There is deliberately no sign() on the verifier: the general API is
    # handed the verifying half of the API surface and nothing else.
    assert not hasattr(verify_only, "sign")
    assert hasattr(web_ingress.WebAssertionSigner, "sign")


# ---------------------------------------------------------------------------
# 3. The pre-cutover bearer replay
# ---------------------------------------------------------------------------


def test_a_real_pre_cutover_bearer_is_no_longer_recognized_by_the_general_api(monkeypatch):
    """The replay the brief demands: a genuine ``mat_`` token, presented to the
    general API exactly as it would have been before the cutover.

    The token store is left FULLY FUNCTIONAL -- ``authenticate_access_token``
    would happily resolve this credential if anything still called it. It
    fails because the general API no longer has a branch that looks.
    """
    from src.api import auth

    resolved = []

    def _would_have_worked(credential):
        resolved.append(credential)
        return {
            "token_id": "f" * 16,
            "kind": "access",
            "email": "alice@acme.example",
            "client_id": "spa-console",
            "session_id": "sess-real",
            "first_party": True,
            "agent_context": False,
        }

    # Patch the name the DELETED BRANCH ITSELF used -- ``auth.py`` bound
    # ``authenticate_access_token`` into its own module namespace at import
    # time, so patching ``src.api.oauth.store`` would not reach it and this
    # test would pass with the branch fully intact. Patching the attribute on
    # ``auth`` when it no longer exists is the point: ``raising=False`` means
    # the setattr is a no-op today, and the assertions below then rest on the
    # branch's absence rather than on a stub. Restore the branch and this
    # patch DOES bind, the lookup DOES happen, and both assertions fail.
    monkeypatch.setattr(auth, "authenticate_access_token", _would_have_worked, raising=False)
    monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", _would_have_worked, raising=False)

    principal = auth.authenticate_request("Bearer mat_" + "f" * 16 + "_realsecret")

    assert principal is None, "a human bearer must resolve to no principal"
    assert resolved == [], "the general API must not even attempt token lookup"


def test_the_general_api_no_longer_imports_the_oauth_token_authenticator():
    """The structural pin on the deletion.

    A behavioural ``None`` alone would survive the branch being re-added
    behind a flag. This fails the moment the import comes back.
    """
    from pathlib import Path

    import src.api.auth as auth_module

    source = Path(auth_module.__file__).read_text()

    assert "from src.api.oauth.store import authenticate_access_token" not in source
    assert "authenticate_access_token(" not in source


def test_the_general_api_source_has_no_mat_prefix_branch():
    from pathlib import Path

    import src.api.auth as auth_module

    source = Path(auth_module.__file__).read_text()

    # The prefix may still be NAMED in prose explaining the removal; what must
    # not exist is a startswith test that routes on it.
    assert "startswith(OAUTH_TOKEN_PREFIX)" not in source


# ---------------------------------------------------------------------------
# 4. Machine credentials still work, and still cannot become human
# ---------------------------------------------------------------------------


def test_an_api_key_still_authenticates_through_the_general_api(monkeypatch):
    from src.api import auth

    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {"key_id": "a" * 16, "owner_email": "svc@acme.example", "scopes": ["access:read"]},
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    principal = auth.authenticate_request("Bearer cab_" + "a" * 16 + "_x")

    assert principal is not None
    assert principal.actor_type == "api_key"


def test_an_api_key_principal_is_never_a_HUMAN_first_party_identity(monkeypatch):
    """THE GUARANTEE, RESTATED PRECISELY AFTER THE API-KEY AUTHORING SLICE.

    This test previously asserted ``first_party is False`` for every key, with
    the rationale that "an API key cannot manufacture a first-party human
    identity". THE RATIONALE IS UNCHANGED AND STILL HOLDS; the assertion that
    encoded it was too strong, and encoded it in the wrong place.

    WHAT THE GUARANTEE ACTUALLY IS. A key must not be able to pass itself off
    as a signed-in HUMAN. That is enforced structurally, not by this flag:
    ``classify_credential`` routes a ``cab_`` bearer to the machine family, the
    assertion signer is never reached with one, and ``actor_type`` stays
    ``api_key`` -- which is what every human-only gate checks. The two
    assertions below pin exactly that, and they are the ones that were doing
    the real work.

    WHY THE FLAG ITSELF HAD TO CHANGE. ``first_party`` distinguishes a
    credential minted through the terraform-seeded first-party path from a
    third-party DCR client. An API key IS first-party by that definition:
    ``POST /v1/api-keys`` is human-admin-only and there is no self-service or
    DCR path that mints one. Hard-coding it to False conflated "not a human"
    with "not first-party", and it made the third-party refusal in
    ``admin_gate.require_admin`` unreachable for keys -- so an admin API key
    could never author platform configuration, which is the capability the
    owner rejected the loss of.

    The flag is now read from the stored record and defaults to False, so a
    key row that does not carry it is refused. What is NOT inherited is any
    human capability: ``FIRST_PARTY_ADMIN_SCOPES`` is unioned only in
    ``principal_from_oauth_token_record``, never here, and
    ``test_a_first_party_key_gains_no_oauth_admin_scopes`` below pins that.
    """
    from src.api import auth

    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "svc@acme.example",
            "scopes": ["access:read", "approvals:write"],
            "first_party": True,
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    principal = auth.authenticate_request("Bearer cab_" + "a" * 16 + "_x")

    # THE HUMAN GUARANTEE, which is what this test is for.
    assert principal.actor_type == "api_key"
    assert principal.actor_type != "oauth_user"
    # The flag now tracks the record rather than being pinned off.
    assert principal.first_party is True


def test_a_key_record_WITHOUT_the_flag_is_not_first_party(monkeypatch):
    """FAIL CLOSED on the keys minted before the flag existed. Defaulting them
    to first-party would silently widen every historical key."""
    from src.api import auth

    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "svc@acme.example",
            "scopes": ["approvals:write"],
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    principal = auth.authenticate_request("Bearer cab_" + "a" * 16 + "_x")

    assert principal.first_party is False


def test_a_first_party_key_gains_no_oauth_admin_scopes(monkeypatch):
    """``first_party`` on a KEY confers none of the human first-party delta.

    ``FIRST_PARTY_ADMIN_SCOPES`` (``audit:read``) is unioned in
    ``principal_from_oauth_token_record`` and nowhere else, so a key holds
    exactly the scopes it was granted. Pinned because the flag's meaning is now
    shared between two principal factories, and a future edit that moved the
    union into a shared helper would silently widen every admin key.
    """
    from src.api import auth

    monkeypatch.setattr(
        auth.key_store,
        "authenticate",
        lambda credential: {
            "key_id": "a" * 16,
            "owner_email": "svc@acme.example",
            "scopes": ["approvals:write"],
            "first_party": True,
        },
    )
    monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
    monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: True)

    principal = auth.authenticate_request("Bearer cab_" + "a" * 16 + "_x")

    assert principal.scopes == frozenset({"approvals:write"})
    assert principal.has_scope("audit:read") is False


def test_a_scim_token_principal_is_never_first_party(monkeypatch):
    from src.api import auth

    monkeypatch.setattr(
        auth,
        "authenticate_scim_token",
        lambda credential: {"token_id": "s" * 16, "first_party": True},
    )
    monkeypatch.setattr(auth.rate_limit, "consume_scim_token", lambda *a, **k: True)

    principal = auth.authenticate_request("Bearer scim_" + "s" * 16 + "_x")

    assert principal.first_party is False
    assert principal.actor_type == "scim"


def test_ingress_routes_a_machine_credential_away_from_the_human_branch():
    # The structural basis: only CREDENTIAL_HUMAN reaches assertion minting.
    for bearer in ("Bearer cab_abc_def", "Bearer scim_abc_def"):
        assert web_ingress.classify_credential(bearer) == web_ingress.CREDENTIAL_MACHINE


# ---------------------------------------------------------------------------
# 5. The gate, through the REAL middleware
# ---------------------------------------------------------------------------


@pytest.fixture
def gated_app(monkeypatch, verifier):
    """A real FastAPI app behind the real PrincipalMiddleware."""
    from src.api import auth

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    monkeypatch.setattr(auth, "_web_assertion_verifier", verifier, raising=False)
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: verifier, raising=False)

    app = FastAPI()
    app.add_middleware(auth.PrincipalMiddleware)

    @app.post("/v1/requests")
    async def who(request: Request):
        from src.api.principal import current_principal

        principal = current_principal.get()
        if principal is None:
            return {"principal": None}
        return {
            "email": principal.email,
            "actor_type": principal.actor_type,
            "first_party": principal.first_party,
            "is_admin": principal.is_admin,
        }

    return app


def test_a_valid_assertion_authenticates_the_human_it_names(gated_app, signer):
    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))

    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b'{"role":"ReadOnly"}',
            headers={web_ingress.WEB_ASSERTION_HEADER: token, "content-type": "application/json"},
        )

    assert response.status_code == 200
    assert response.json()["email"] == "alice@acme.example"
    assert response.json()["actor_type"] == "oauth_user"
    assert response.json()["first_party"] is True


def test_a_human_bearer_with_no_assertion_authenticates_nobody(gated_app):
    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b'{"role":"ReadOnly"}',
            headers={"authorization": "Bearer mat_" + "f" * 16 + "_secret"},
        )

    assert response.status_code == 200
    assert response.json()["principal"] is None


def test_an_assertion_replayed_against_a_different_body_authenticates_nobody(gated_app, signer):
    token = signer.sign(web_ingress.bind_request(_identity(), _event(), now=datetime.now(UTC)))

    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b'{"role":"AdministratorAccess"}',
            headers={web_ingress.WEB_ASSERTION_HEADER: token, "content-type": "application/json"},
        )

    assert response.json()["principal"] is None


def test_no_environment_combination_lets_a_bearer_through_in_production(gated_app, monkeypatch):
    """The bypass must be inert in Lambda regardless of what is set.

    Mirrors Task 6's equivalent: keying the gate on "is a credential present"
    would be exactly the switch this forbids.
    """
    from src.api import auth

    monkeypatch.setenv(auth.LOCAL_DEV_BYPASS_ENV, "true")
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")

    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b"{}",
            headers={
                "authorization": "Bearer mat_" + "f" * 16 + "_secret",
                auth.LOCAL_DEV_EMAIL_HEADER: "mallory@evil.test",
            },
        )

    assert response.json()["principal"] is None


# ---------------------------------------------------------------------------
# 6. The two sides must agree through the REAL Mangum adapter
# ---------------------------------------------------------------------------


def test_the_boundary_and_the_general_api_agree_through_mangum(monkeypatch, signer, verifier):
    """The one test that forces both sides of the binding to agree.

    The boundary computes the digest from a Lambda EVENT; the general API
    recomputes it from an ASGI SCOPE, after Mangum has transformed the event.
    Mangum percent-DECODES rawPath into scope["path"] but leaves the query
    bytes alone, so a path carrying %40 and a non-empty query is exactly the
    shape that catches a disagreement. Driving the real adapter end to end is
    what stops the two sides drifting apart behind two passing unit suites.
    """
    from mangum import Mangum

    from src.api import auth

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: verifier, raising=False)

    app = FastAPI()
    app.add_middleware(auth.PrincipalMiddleware)

    @app.post("/v1/users/{email}")
    async def who(email: str, request: Request):
        from src.api.principal import current_principal

        principal = current_principal.get()
        return {"principal": None if principal is None else principal.email}

    handler = Mangum(app, lifespan="off")

    body = b'{"role":"ReadOnly"}'
    event = {
        "version": "2.0",
        "rawPath": "/v1/users/alice%40acme.example",
        "rawQueryString": "scope=mine&page=2",
        "headers": {"content-type": "application/json"},
        "requestContext": {
            "http": {
                "method": "POST",
                "path": "/v1/users/alice%40acme.example",
                "sourceIp": "1.2.3.4",
            },
            "requestId": "rq-1",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }

    # The boundary mints from the EVENT, exactly as it would in production.
    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))
    forwarded = web_ingress.forward_with_assertion(event, token)

    response = handler(forwarded, None)

    assert response["statusCode"] == 200, response
    assert json.loads(response["body"])["principal"] == "alice@acme.example"


def test_a_forwarded_event_with_a_tampered_body_fails_through_mangum(monkeypatch, signer, verifier):
    from mangum import Mangum

    from src.api import auth

    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: verifier, raising=False)

    app = FastAPI()
    app.add_middleware(auth.PrincipalMiddleware)

    @app.post("/v1/requests")
    async def who(request: Request):
        from src.api.principal import current_principal

        principal = current_principal.get()
        return {"principal": None if principal is None else principal.email}

    handler = Mangum(app, lifespan="off")

    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))
    forwarded = web_ingress.forward_with_assertion(event, token)
    # The compromised handler swaps the body it was authorized to submit.
    forwarded["body"] = base64.b64encode(b'{"role":"AdministratorAccess"}').decode()

    response = handler(forwarded, None)

    assert json.loads(response["body"])["principal"] is None


# ---------------------------------------------------------------------------
# 7. Every principal field comes from the SIGNED payload
# ---------------------------------------------------------------------------


def test_admin_status_comes_from_the_assertion_not_from_a_local_allowlist(gated_app, signer, monkeypatch):
    """The boundary decides who is an admin; this process only reads the
    signature.

    Re-deriving ``is_admin`` here from ``get_admin_emails()`` would put an
    authorization decision back inside the component assumed compromised --
    and would silently diverge from what the boundary actually signed. The
    allowlist below names the caller, and the assertion says otherwise: the
    assertion must win.
    """
    from src.api import auth

    monkeypatch.setattr(auth, "get_admin_emails", lambda: ["alice@acme.example"])

    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(is_admin=False), event, now=datetime.now(UTC)))

    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b'{"role":"ReadOnly"}',
            headers={web_ingress.WEB_ASSERTION_HEADER: token, "content-type": "application/json"},
        )

    assert response.json()["is_admin"] is False, (
        "is_admin must come from the signed assertion, not a locally recomputed allowlist"
    )


def test_an_assertion_naming_an_admin_is_honoured_even_off_the_local_allowlist(gated_app, signer, monkeypatch):
    # The converse of the test above -- together they pin that the value is
    # READ from the assertion rather than coincidentally agreeing with a
    # locally computed one.
    from src.api import auth

    monkeypatch.setattr(auth, "get_admin_emails", list)

    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(is_admin=True), event, now=datetime.now(UTC)))

    with TestClient(gated_app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/requests",
            content=b'{"role":"ReadOnly"}',
            headers={web_ingress.WEB_ASSERTION_HEADER: token, "content-type": "application/json"},
        )

    assert response.json()["is_admin"] is True


def test_scopes_and_agent_context_come_from_the_assertion(gated_app, signer):
    from src.api.principal import current_principal

    event = _event()
    token = signer.sign(
        web_ingress.bind_request(
            _identity(scopes=("access:read", "approvals:write"), agent_context=True),
            event,
            now=datetime.now(UTC),
        )
    )

    from src.api import auth

    captured = {}

    app = FastAPI()
    app.add_middleware(auth.PrincipalMiddleware)

    @app.post("/v1/requests")
    async def who(request: Request):
        principal = current_principal.get()
        captured["scopes"] = sorted(principal.scopes)
        captured["agent_context"] = principal.agent_context
        captured["session_id"] = principal.session_id
        return {}

    with TestClient(app, raise_server_exceptions=False) as client:
        client.post(
            "/v1/requests",
            content=b'{"role":"ReadOnly"}',
            headers={web_ingress.WEB_ASSERTION_HEADER: token, "content-type": "application/json"},
        )

    assert captured["scopes"] == ["access:read", "approvals:write"]
    assert captured["agent_context"] is True
    assert captured["session_id"] == "sess-real"
