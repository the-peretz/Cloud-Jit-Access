"""Mint REAL boundary assertions for tests that need an authenticated human.

Since the 2026-09-05 web-boundary split, the general API recognises a logged-in
person ONLY by a KMS-signed assertion from the trusted ingress. Tests that used
to send a ``mat_`` bearer send one of these instead.

The signature is genuine: moto's KMS performs real ECDSA P-256. A stub
returning ``SignatureValid=True`` would make every test built on this helper
prove nothing, so there is deliberately no such shortcut here.

The assertion binds the method, route, body digest and query digest, so it must
be minted PER REQUEST -- a single static header cannot satisfy more than one
request. ``install_assertion_hook`` wires an httpx event hook that does exactly
that, which is why callers get a hook rather than a header value.
"""

from __future__ import annotations

import dataclasses
from contextlib import contextmanager
from datetime import UTC, datetime

import boto3
from moto import mock_aws
from src.security import web_ingress

DEFAULT_EMAIL = "alice@acme.example"

#: moto contexts opened by ``authenticate_as_oauth_human``, drained after each
#: test by the autouse fixture in ``tests/conftest.py``.
_OPEN_CONTEXTS: list = []


def close_open_contexts() -> None:
    """Close every moto context this module opened. Idempotent."""
    while _OPEN_CONTEXTS:
        _OPEN_CONTEXTS.pop().__exit__(None, None, None)


class AssertionMinter:
    """A live KMS key plus the signer/verifier pair built on it."""

    def __init__(self, mock, kms_client, key_id: str) -> None:
        self._mock = mock
        self.kms_client = kms_client
        self.key_id = key_id
        self.signer = web_ingress.WebAssertionSigner(kms_client=kms_client, key_id=key_id)
        self.verifier = web_ingress.WebAssertionVerifier(kms_client=kms_client, key_id=key_id)

    def identity(
        self,
        *,
        email: str = DEFAULT_EMAIL,
        is_admin: bool = False,
        first_party: bool = True,
        agent_context: bool = False,
        session_id: str = "sess-1",
        client_id: str = "spa-console",
        console_scopes=(),
    ) -> web_ingress.WebIdentity:
        """An identity built by the REAL principal factory.

        ``principal_from_oauth_token_record`` owns the scope/admin/agent
        rules. Recomputing them here would be a second policy that drifts from
        the first, and tests built on the drifted copy would keep passing
        while production diverged.
        """
        from src.api.principal import principal_from_oauth_token_record

        principal = principal_from_oauth_token_record(
            {
                "token_id": "f" * 16,
                "kind": "access",
                "email": email,
                "client_id": client_id,
                "session_id": session_id,
                "first_party": first_party,
                "agent_context": agent_context,
            },
            admin_emails=[email] if is_admin else [],
        )
        ident = web_ingress.WebIdentity.from_principal(principal)
        if console_scopes:
            # Same step the boundary resolver performs: scopes added AFTER the factory.
            ident = dataclasses.replace(ident, scopes=tuple(sorted({*ident.scopes, *console_scopes})))
        return ident

    def sign_for(self, identity: web_ingress.WebIdentity, *, method: str, path: str, query: str, body: bytes) -> str:
        event = {
            "version": "2.0",
            "rawPath": path,
            "rawQueryString": query,
            "headers": {},
            "requestContext": {"http": {"method": method, "path": path, "sourceIp": "1.2.3.4"}},
            "body": body.decode("latin-1"),
            "isBase64Encoded": False,
        }
        bound = web_ingress.bind_request(identity, event, now=datetime.now(UTC))
        return self.signer.sign(bound)


@contextmanager
def minting():
    """Yield an :class:`AssertionMinter`, stopping moto on the way out.

    A leaked ``mock_aws()`` silently changes every later test in the process:
    calls that should raise ``NoCredentialsError`` quietly succeed against the
    mock instead. The context manager is the only public entry point for that
    reason -- there is deliberately no start-and-forget helper.
    """
    mock = mock_aws()
    mock.start()
    try:
        client = boto3.client("kms", region_name="us-east-1")
        key_id = client.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
        yield AssertionMinter(mock, client, key_id)
    finally:
        mock.stop()


def install_assertion_hook(client, minter: AssertionMinter, identity: web_ingress.WebIdentity) -> None:
    """Attach a per-request assertion to every request this client sends.

    A static header cannot work: the assertion binds the body digest, the
    method, the route and the query, so it must be recomputed for each request.
    """

    def _hook(request):
        body = request.content or b""
        token = minter.sign_for(
            identity,
            method=request.method,
            path=request.url.path,
            query=request.url.query.decode() if isinstance(request.url.query, bytes) else str(request.url.query),
            body=body,
        )
        request.headers[web_ingress.WEB_ASSERTION_HEADER] = token

    client.event_hooks["request"].append(_hook)


def protected_admins(monkeypatch, emails):
    """State where the BOUNDARY's administrator list comes from.

    Since Task 8, ``web_ingress.authenticate_human`` reads the admin allowlist
    from PROTECTED storage rather than ``core.config.get_admin_emails`` (the
    public config table the general API can write). It fails CLOSED when that
    storage is unreachable, so any test that drives ``authenticate_human``
    must say who the administrators are -- there is deliberately no default
    and deliberately no fallback to the public reader.

    This exists as a shared helper rather than a conftest autouse fixture on
    purpose. An autouse shim pointing the protected seam at the public list
    would make every future test that BELIEVES it proves protection pass
    against an implementation that reads the public table -- the precise
    vacuity the divergence tests in tests/security/ exist to rule out. Making
    each test state its own admin source keeps that impossible.
    """

    class _Authority:
        @staticmethod
        def admin_emails():
            return list(emails)

    monkeypatch.setattr(web_ingress, "_policy_authority", lambda: _Authority, raising=False)
    return _Authority


def authenticate_as_oauth_human(monkeypatch, client, record, *, admin_emails=()):
    """Authenticate ``client``'s requests as the human named by ``record``.

    Drop-in replacement for the ``_as_oauth_admin(monkeypatch)`` helpers that
    used to stub ``auth.authenticate_access_token`` and return an
    ``Authorization`` header. The general API no longer has a branch that
    reads a human bearer, so those headers now authenticate nobody.

    The identity is derived from ``record`` by the REAL principal factory, so
    every scope/admin/first_party/agent rule under test is production's.

    Returns ``{}`` -- callers can keep passing the result as ``headers=`` with
    no other change, and the assertion rides on a per-request hook because it
    binds the method, route, body digest and query digest.

    The moto mock is started here and stopped by ``monkeypatch``'s own
    finalizer, so no test leaks a live mock into the ones that follow.
    """
    from src.api import auth
    from src.api.principal import principal_from_oauth_token_record

    # Teardown without relying on GC timing: monkeypatch has no
    # addfinalizer, but `request.addfinalizer` does -- and every caller of
    # this helper already has a monkeypatch, so the moto context is closed by
    # the autouse `_close_leaked_minters` fixture in tests/conftest.py, which
    # drains this module-level registry after each test. Leaking a live mock
    # would silently change every later test in the process: calls that
    # should raise NoCredentialsError would quietly succeed against it.
    context = minting()
    minter = context.__enter__()
    _OPEN_CONTEXTS.append(context)

    resolved_admins = list(admin_emails)
    monkeypatch.setattr(auth, "get_admin_emails", lambda: list(resolved_admins), raising=False)
    monkeypatch.setattr("src.core.config.get_admin_emails", lambda: list(resolved_admins), raising=False)

    # The BOUNDARY's admin source, which since Task 8 is protected storage and
    # no longer ``core.config.get_admin_emails``. Installed in addition to
    # (not instead of) the two patches above: those still serve the general
    # API's own reads, while this one serves ``authenticate_human``.
    protected_admins(monkeypatch, resolved_admins)
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier, raising=False)

    principal = principal_from_oauth_token_record(record, admin_emails=resolved_admins)
    install_assertion_hook(client, minter, web_ingress.WebIdentity.from_principal(principal))
    return {}


def authenticate_as_api_key(monkeypatch, client, record):
    """Exercise production assertion verification with an API-key principal."""
    from src.api import auth
    from src.api.principal import principal_from_key_record

    context = minting()
    minter = context.__enter__()
    _OPEN_CONTEXTS.append(context)
    monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier)
    identity = web_ingress.WebIdentity.from_principal(principal_from_key_record(record))
    install_assertion_hook(client, minter, identity)
