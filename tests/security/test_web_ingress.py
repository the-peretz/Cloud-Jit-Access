"""The trusted web ingress: what it proves, what it strips, what it binds.

These tests exercise the REAL objects throughout. The KMS client is moto's,
which performs genuine ECDSA P-256 signing and verification -- a fake
returning ``SignatureValid=True`` would make every signature test vacuous,
which is exactly the defect the sabotage reviewer hunts for.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.security import web_ingress


@pytest.fixture
def signer():
    with mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
        yield web_ingress.WebAssertionSigner(kms_client=kms, key_id=key_id)


@pytest.fixture
def verifier(signer):
    return web_ingress.WebAssertionVerifier(kms_client=signer.kms_client, key_id=signer.key_id)


def _identity(**overrides) -> web_ingress.WebIdentity:
    fields = {
        "email": "alice@acme.example",
        "session_id": "sess-1",
        "client_id": "mcpc_abc",
        "actor_type": "oauth_user",
        "is_admin": False,
        "first_party": True,
        "agent_context": False,
        "scopes": ("access:read", "access:write"),
    }
    fields.update(overrides)
    return web_ingress.WebIdentity(**fields)


def _event(
    *,
    method: str = "POST",
    path: str = "/v1/requests",
    raw_query: str = "",
    body: bytes = b'{"role":"ReadOnly"}',
    headers: dict | None = None,
    cookies: list | None = None,
) -> dict:
    event = {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": raw_query,
        "headers": {"authorization": "Bearer mat_deadbeef_secret", **(headers or {})},
        "requestContext": {"http": {"method": method, "path": path}, "requestId": "rq-1"},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }
    if cookies is not None:
        event["cookies"] = cookies
    return event


# ---------------------------------------------------------------------------
# 1. What the assertion binds
# ---------------------------------------------------------------------------


def test_a_minted_assertion_carries_the_identity_and_the_bound_request_facts(signer, verifier):
    event = _event()
    body = b'{"role":"ReadOnly"}'

    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))
    assertion = verifier.verify(token, event=event, now=datetime.now(UTC))

    assert assertion.email == "alice@acme.example"
    assert assertion.session_id == "sess-1"
    assert assertion.first_party is True
    assert assertion.method == "POST"
    assert assertion.route == "/v1/requests"
    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()
    assert assertion.query_sha256 == hashlib.sha256(b"").hexdigest()
    assert assertion.audience == web_ingress.ASSERTION_AUDIENCE
    assert assertion.nonce


def test_every_assertion_gets_a_distinct_nonce(signer):
    event = _event()
    first = web_ingress.bind_request(_identity(), event, now=datetime.now(UTC))
    second = web_ingress.bind_request(_identity(), event, now=datetime.now(UTC))

    assert first.nonce != second.nonce


def test_the_assertion_payload_never_carries_the_bearer_or_any_secret(signer):
    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))

    envelope = json.loads(base64.b64decode(token))
    payload = base64.b64decode(envelope["payload"]).decode()

    assert "mat_" not in payload
    assert "Bearer" not in payload
    assert "secret" not in payload
    assert "authorization" not in payload.casefold()


# ---------------------------------------------------------------------------
# 2. Replay: a genuine assertion is worthless against a changed request
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ({"body": b'{"role":"AdministratorAccess"}'}, "assertion_body_mismatch"),
        ({"path": "/v1/admin/policies"}, "assertion_route_mismatch"),
        ({"method": "DELETE"}, "assertion_method_mismatch"),
        ({"raw_query": "scope=all"}, "assertion_query_mismatch"),
    ],
)
def test_a_genuine_assertion_is_refused_against_a_changed_request(signer, verifier, mutation, reason):
    original = _event()
    token = signer.sign(web_ingress.bind_request(_identity(), original, now=datetime.now(UTC)))

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(token, event=_event(**mutation), now=datetime.now(UTC))

    assert caught.value.reason == reason


def test_an_expired_assertion_is_refused(signer, verifier):
    now = datetime.now(UTC)
    token = signer.sign(web_ingress.bind_request(_identity(), _event(), now=now))

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(
            token,
            event=_event(),
            now=now + timedelta(seconds=web_ingress.ASSERTION_TTL_SECONDS + 1),
        )

    assert caught.value.reason == "assertion_expired"


def test_an_assertion_signed_by_a_different_key_is_refused(signer, verifier):
    other = signer.kms_client.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
    foreign = web_ingress.WebAssertionSigner(kms_client=signer.kms_client, key_id=other)
    token = foreign.sign(web_ingress.bind_request(_identity(), _event(), now=datetime.now(UTC)))

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(token, event=_event(), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_invalid_signature"


def test_a_tampered_payload_is_refused_rather_than_believed(signer, verifier):
    token = signer.sign(web_ingress.bind_request(_identity(), _event(), now=datetime.now(UTC)))
    envelope = json.loads(base64.b64decode(token))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["is_admin"] = True
    envelope["payload"] = base64.b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode()
    forged = base64.b64encode(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).decode()

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(forged, event=_event(), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_invalid_signature"


def test_an_assertion_for_a_foreign_audience_is_refused(signer, verifier):
    bound = web_ingress.bind_request(_identity(), _event(), now=datetime.now(UTC))
    token = signer.sign(bound, audience="some-other-service")

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(token, event=_event(), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_audience_mismatch"


def test_a_missing_assertion_is_refused(verifier):
    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify("", event=_event(), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_missing"


# ---------------------------------------------------------------------------
# 3. Credential stripping
# ---------------------------------------------------------------------------


def test_the_forwarded_event_carries_no_authorization_header_in_any_casing():
    event = _event(headers={"Authorization": "Bearer mat_x_y", "AUTHORIZATION": "Bearer mat_x_y"})

    forwarded = web_ingress.strip_credentials(event)

    assert not [key for key in forwarded["headers"] if key.casefold() == "authorization"]


def test_the_forwarded_event_carries_no_cookies_at_all():
    event = _event(cookies=["session=abc", "refresh=mrt_x_y"])

    forwarded = web_ingress.strip_credentials(event)

    # Deleted outright, not emptied: an empty list still says "cookies were
    # considered", and a downstream merge could repopulate it.
    assert "cookies" not in forwarded
    assert not [key for key in forwarded["headers"] if key.casefold() == "cookie"]


def test_the_forwarded_event_carries_no_gateway_authorizer_context():
    event = _event()
    event["requestContext"]["authorizer"] = {"jwt": {"claims": {"email": "mallory@evil.test"}}}

    forwarded = web_ingress.strip_credentials(event)

    assert "authorizer" not in forwarded["requestContext"]


def test_an_inbound_header_of_the_assertion_name_is_dropped_not_honoured():
    event = _event(headers={web_ingress.WEB_ASSERTION_HEADER: "forged-by-the-internet"})

    forwarded = web_ingress.strip_credentials(event)

    assert web_ingress.WEB_ASSERTION_HEADER not in forwarded["headers"]
    assert "forged-by-the-internet" not in json.dumps(forwarded)


def test_stripping_does_not_mutate_the_original_event():
    event = _event(cookies=["a=b"])

    web_ingress.strip_credentials(event)

    assert "cookies" in event
    assert any(key.casefold() == "authorization" for key in event["headers"])


def test_stripping_preserves_the_body_bytes_exactly():
    body = b'{"role":"ReadOnly","note":"\xc3\xa9+ &"}'
    event = _event(body=body)

    forwarded = web_ingress.strip_credentials(event)

    assert web_ingress.raw_body_bytes(forwarded) == body


# ---------------------------------------------------------------------------
# 4. Credential classification at ingress
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("authorization", "expected"),
    [
        ("Bearer mat_abc_def", web_ingress.CREDENTIAL_HUMAN),
        ("bearer mat_abc_def", web_ingress.CREDENTIAL_HUMAN),
        ("Bearer cab_abc_def", web_ingress.CREDENTIAL_MACHINE),
        ("Bearer scim_abc_def", web_ingress.CREDENTIAL_MACHINE),
        ("Bearer nonsense", web_ingress.CREDENTIAL_NONE),
        ("", web_ingress.CREDENTIAL_NONE),
        (None, web_ingress.CREDENTIAL_NONE),
    ],
)
def test_ingress_classifies_the_credential_family_from_the_bearer(authorization, expected):
    assert web_ingress.classify_credential(authorization) == expected


def test_a_machine_credential_is_never_classified_as_human():
    # The whole "API keys cannot manufacture a human assertion" guarantee
    # rests on this: cab_/scim_ never reach the human branch.
    for prefix in ("cab_", "scim_"):
        assert web_ingress.classify_credential(f"Bearer {prefix}anything") != web_ingress.CREDENTIAL_HUMAN


# ---------------------------------------------------------------------------
# 5. Machine credentials: forwarded intact, and never assertable
# ---------------------------------------------------------------------------


def test_a_machine_credential_is_forwarded_with_its_bearer_intact():
    # API-key and SCIM behaviour is unchanged: the general API still
    # authenticates those itself, so the bearer must survive the hop.
    event = _event(headers={"authorization": "Bearer cab_abc_def"})

    forwarded = web_ingress.forward_machine_credential(event)

    assert forwarded["headers"]["authorization"] == "Bearer cab_abc_def"


def test_a_machine_credential_is_forwarded_with_no_assertion_attached():
    event = _event(headers={"authorization": "Bearer scim_abc_def"})

    forwarded = web_ingress.forward_machine_credential(event)

    assert web_ingress.WEB_ASSERTION_HEADER not in forwarded["headers"]


def test_a_machine_credential_still_loses_its_cookies_and_authorizer_context():
    event = _event(headers={"authorization": "Bearer cab_abc_def"}, cookies=["s=1"])
    event["requestContext"]["authorizer"] = {"jwt": {"claims": {"email": "mallory@evil.test"}}}

    forwarded = web_ingress.forward_machine_credential(event)

    assert "cookies" not in forwarded
    assert "authorizer" not in forwarded["requestContext"]


def test_a_human_request_is_forwarded_with_the_assertion_and_without_the_bearer(signer):
    event = _event()
    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))

    forwarded = web_ingress.forward_with_assertion(event, token)

    assert forwarded["headers"][web_ingress.WEB_ASSERTION_HEADER] == token
    assert not [key for key in forwarded["headers"] if key.casefold() == "authorization"]
    assert "mat_" not in json.dumps(forwarded)


# ---------------------------------------------------------------------------
# 6. Route normalization must survive the Mangum transformation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/v1/grants", "/v1/grants"),
        ("/v1/grants/", "/v1/grants"),
        # Mangum unquotes rawPath into the ASGI scope, so the boundary must
        # bind the DECODED spelling or a percent-encoded path fails its own
        # binding on the far side.
        ("/v1/users/alice%40acme.example", "/v1/users/alice@acme.example"),
        ("/v1/a%2Fb", "/v1/a/b"),
        ("/", "/"),
    ],
)
def test_the_bound_route_is_the_spelling_mangum_will_produce(raw, expected):
    assert web_ingress.normalize_route(raw) == expected


def test_an_encoded_and_a_decoded_spelling_of_one_path_bind_identically(signer, verifier):
    encoded = _event(path="/v1/users/alice%40acme.example")
    decoded = _event(path="/v1/users/alice@acme.example")

    token = signer.sign(web_ingress.bind_request(_identity(), encoded, now=datetime.now(UTC)))

    # Same request, two spellings the gateway and Mangum disagree about:
    # verification must accept it rather than reject a genuine request.
    assertion = verifier.verify(token, event=decoded, now=datetime.now(UTC))
    assert assertion.route == "/v1/users/alice@acme.example"


# ---------------------------------------------------------------------------
# 7. The RELOCATED bearer-authentication branch
#
# These cases moved here from tests/api/oauth/test_oauth_principal.py's
# TestAuthenticateRequest and TestOauthRateLimiting. The behaviour they pin is
# unchanged; only the process that performs it moved, out of the general API
# and into the trusted boundary. Losing them in the move would have deleted
# the spec for fail-closed store handling and session-keyed rate limiting.
# ---------------------------------------------------------------------------


WIRE = "mat_" + "a" * 16 + "_secret"

RECORD = {
    "token_id": "a" * 16,
    "kind": "access",
    "email": "alice@acme.example",
    "client_id": "mcpc_" + "a" * 32,
    "session_id": "sess-1",
}


@pytest.fixture
def store(monkeypatch):
    """Patch the boundary's store/limiter seams, leaving the REAL principal
    factory in place -- the scope and admin rules under test are its own."""

    state = {
        "record": RECORD,
        "admin_emails": [],
        "allowed": True,
        "bucket_calls": [],
    }

    def _authenticate(credential):
        if isinstance(state["record"], Exception):
            raise state["record"]
        return state["record"]

    def _consume(key, **kwargs):
        state["bucket_calls"].append(key)
        if isinstance(state["allowed"], Exception):
            raise state["allowed"]
        return state["allowed"]

    class _Authority:
        """Stands in for the PROTECTED store at the seam the boundary uses.

        Deliberately NOT a patch of ``core.config.get_admin_emails``, which is
        where this fixture used to inject: that reader is the PUBLIC table and
        the boundary no longer consults it (Task 8). Patching it would leave
        these tests passing against either source, which is exactly the
        vacuous shape the divergence tests at the bottom of this file exist to
        rule out.

        The moto-backed REAL ``PolicyAuthorityStore`` is exercised there; here
        a double is right, because these tests are about the principal
        factory's scope/admin rules, not about storage.
        """

        def admin_emails(self):
            return list(state["admin_emails"])

    monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", _authenticate)
    monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", _consume)
    monkeypatch.setattr(web_ingress, "_policy_authority", _Authority)
    return state


def test_a_valid_token_resolves_to_the_human_it_names(store):
    identity = web_ingress.authenticate_human(WIRE)

    assert isinstance(identity, web_ingress.WebIdentity)
    assert identity.email == "alice@acme.example"
    assert identity.actor_type == "oauth_user"
    assert identity.session_id == "sess-1"


def test_an_invalid_token_resolves_to_nobody(store):
    store["record"] = None

    assert web_ingress.authenticate_human(WIRE) is None


def test_a_store_fault_fails_closed(store):
    # A Dynamo fault during token lookup is authentication failure, not a
    # licence to skip it.
    store["record"] = RuntimeError("dynamo down")

    assert web_ingress.authenticate_human(WIRE) is None


def test_scopes_are_recomputed_per_request_not_stored(store):
    # An admin-list change takes effect on the NEXT CALL, not the next login.
    store["admin_emails"] = []
    before = web_ingress.authenticate_human(WIRE)
    store["admin_emails"] = ["alice@acme.example"]
    after = web_ingress.authenticate_human(WIRE)

    assert "approvals:write" not in before.scopes
    assert "approvals:write" in after.scopes
    assert before.is_admin is False
    assert after.is_admin is True


def test_the_credential_never_reaches_a_log(store, caplog):
    store["record"] = None

    with caplog.at_level("DEBUG"):
        web_ingress.authenticate_human(WIRE)

    assert WIRE not in caplog.text
    assert "secret" not in caplog.text


def test_the_rate_limit_bucket_is_keyed_by_session_not_token_id(store):
    # A token-keyed bucket would reset on every 12h refresh rotation and
    # therefore limit nothing.
    web_ingress.authenticate_human(WIRE)

    assert store["bucket_calls"] == ["sess:sess-1"]
    assert RECORD["token_id"] not in store["bucket_calls"][0]


def test_an_exhausted_bucket_is_reported_as_rate_limited_not_as_no_identity(store):
    # Distinct outcomes: 429 is not the same answer as "who are you".
    store["allowed"] = False

    outcome = web_ingress.authenticate_human(WIRE)

    assert isinstance(outcome, web_ingress.RateLimited)
    assert outcome.session_id == "sess-1"


def test_a_limiter_fault_fails_open_for_an_already_verified_caller(store):
    # Opposite direction from the store: a real credential was already
    # verified, so a Dynamo blip must not 429 every request.
    store["allowed"] = RuntimeError("dynamo down")

    identity = web_ingress.authenticate_human(WIRE)

    assert isinstance(identity, web_ingress.WebIdentity)


def test_an_agent_marked_token_is_demoted_by_the_real_principal_factory(store):
    # Not recomputed here: the existing factory owns this rule, and the
    # boundary must not carry a second copy of it that can drift.
    store["record"] = {**RECORD, "agent_context": True, "first_party": True}
    store["admin_emails"] = ["alice@acme.example"]

    identity = web_ingress.authenticate_human(WIRE)

    assert identity.agent_context is True
    assert identity.is_admin is False
    assert "approvals:write" not in identity.scopes


def test_a_first_party_admin_gains_audit_read_through_the_real_factory(store):
    store["record"] = {**RECORD, "first_party": True}
    store["admin_emails"] = ["alice@acme.example"]

    identity = web_ingress.authenticate_human(WIRE)

    assert identity.first_party is True
    assert "audit:read" in identity.scopes


# ---------------------------------------------------------------------------
# 8. Non-ASCII paths must verify, not fail closed by accident
# ---------------------------------------------------------------------------


def test_a_non_ascii_path_verifies_instead_of_raising(signer, verifier):
    """``hmac.compare_digest`` raises TypeError on two ``str`` operands when
    either holds a non-ASCII character, and the route is percent-DECODED
    before comparison -- so a genuine request to a path carrying a non-ASCII
    parameter would blow up rather than verify.

    It fails closed (auth.py turns it into a 401, not a 500), but a real
    human on a real route getting a spurious 401 is still a bug. Compared as
    BYTES, exactly as slack_ingress does for the same TypeError.
    """
    event = _event(path="/v1/users/%C3%A9")

    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))
    assertion = verifier.verify(token, event=event, now=datetime.now(UTC))

    assert assertion.route == "/v1/users/é"


def test_a_non_ascii_route_mismatch_is_still_refused(signer, verifier):
    # The fix must not turn the comparison into a no-op.
    token = signer.sign(web_ingress.bind_request(_identity(), _event(path="/v1/users/%C3%A9"), now=datetime.now(UTC)))

    with pytest.raises(web_ingress.IngressRejected) as caught:
        verifier.verify(token, event=_event(path="/v1/users/%C3%A8"), now=datetime.now(UTC))

    assert caught.value.reason == "assertion_route_mismatch"


def test_a_non_ascii_query_verifies_instead_of_raising(signer, verifier):
    event = _event(raw_query="name=%C3%A9")

    token = signer.sign(web_ingress.bind_request(_identity(), event, now=datetime.now(UTC)))

    assert verifier.verify(token, event=event, now=datetime.now(UTC)).query_sha256


# ---------------------------------------------------------------------------
# Admin status comes from PROTECTED storage, not the public config table
# (Task 8, design section 4 point 4)
# ---------------------------------------------------------------------------


def test_admin_status_ignores_the_public_config_table_entirely(monkeypatch):
    """The bypass Task 8 exists to close, driven through the REAL boundary path.

    ``authenticate_human`` runs INSIDE the trusted boundary, so whatever it
    consults to decide ``is_admin`` is an authorization input. It used to
    consult ``core.config.get_admin_emails()`` -- the PUBLIC config table the
    general API can write. A compromised API writes its own address there and
    the boundary mints an admin assertion over it.

    This is a DIVERGENCE test: the public list names the caller and the
    protected list does not. An implementation reading the public table
    returns ``is_admin=True`` and fails here. The real ``PolicyAuthorityStore``
    is exercised against moto -- not a double -- so the storage semantics are
    under test too.
    """
    import boto3
    from moto import mock_aws
    from src.security.policy_authority import ADMIN_EMAILS_KEY, PolicyAuthorityStore

    table_name = "CloudAccess-PolicyAuthority"

    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=table_name,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        authority = PolicyAuthorityStore(table_name=table_name, region_name="us-east-1")
        # The protected list does NOT name alice.
        authority.seed_baseline(
            ADMIN_EMAILS_KEY,
            ["someone-else@acme.example"],
            source="inventory",
            reviewed_by="alexm",
            now=datetime(2026, 9, 5, tzinfo=UTC),
        )

        monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", lambda credential: RECORD)
        monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", lambda key, **kwargs: True)
        # The PUBLIC table says alice IS an admin. It must not be consulted.
        monkeypatch.setattr("src.core.config.get_admin_emails", lambda: ["alice@acme.example"])
        monkeypatch.setattr(web_ingress, "_policy_authority", lambda: authority)

        identity = web_ingress.authenticate_human(WIRE)

    assert identity.email == "alice@acme.example"
    assert identity.is_admin is False, "the public config table decided admin status inside the trusted boundary"


def test_admin_status_is_granted_when_the_protected_list_names_the_caller(monkeypatch):
    """The other half of the divergence: protected grants, public denies.

    Without this, an implementation that simply hard-coded ``is_admin=False``
    would pass the test above.
    """
    import boto3
    from moto import mock_aws
    from src.security.policy_authority import ADMIN_EMAILS_KEY, PolicyAuthorityStore

    table_name = "CloudAccess-PolicyAuthority"

    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=table_name,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        authority = PolicyAuthorityStore(table_name=table_name, region_name="us-east-1")
        authority.seed_baseline(
            ADMIN_EMAILS_KEY,
            ["alice@acme.example"],
            source="inventory",
            reviewed_by="alexm",
            now=datetime(2026, 9, 5, tzinfo=UTC),
        )

        monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", lambda credential: RECORD)
        monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", lambda key, **kwargs: True)
        # The PUBLIC table denies. The protected one must still win.
        monkeypatch.setattr("src.core.config.get_admin_emails", list)
        monkeypatch.setattr(web_ingress, "_policy_authority", lambda: authority)

        identity = web_ingress.authenticate_human(WIRE)

    assert identity.is_admin is True


def test_an_unreadable_protected_admin_list_fails_authentication_closed(monkeypatch):
    """No baseline means the boundary cannot tell -- so it must refuse.

    Returning an identity with ``is_admin=False`` would be a silent demotion
    of every real administrator on a storage blip; returning one with
    ``is_admin=True`` would be catastrophic. Refusing is the only safe answer.
    """
    import boto3
    from moto import mock_aws
    from src.security.policy_authority import PolicyAuthorityStore

    table_name = "CloudAccess-PolicyAuthority"

    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=table_name,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        authority = PolicyAuthorityStore(table_name=table_name, region_name="us-east-1")

        monkeypatch.setattr("src.api.oauth.store.authenticate_access_token", lambda credential: RECORD)
        monkeypatch.setattr("src.api.oauth.rate_limit.consume_oauth_token", lambda key, **kwargs: True)
        monkeypatch.setattr("src.core.config.get_admin_emails", lambda: ["alice@acme.example"])
        monkeypatch.setattr(web_ingress, "_policy_authority", lambda: authority)

        assert web_ingress.authenticate_human(WIRE) is None


def test_minter_identity_carries_console_scopes_added_after_the_factory():
    from tests.support.web_assertions import minting

    with minting() as minter:
        ident = minter.identity(console_scopes=("console:rules:read",))
        plain = minter.identity()
    assert "console:rules:read" in ident.scopes
    assert not any(s.startswith("console:") for s in plain.scopes)
