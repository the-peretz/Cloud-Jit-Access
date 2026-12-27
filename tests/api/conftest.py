import pytest
from fastapi.testclient import TestClient

from tests.core.sandbox.test_leases import store, world  # noqa: F401  # fixtures for the sandbox API tests
from tests.support.web_assertions import install_assertion_hook, minting


@pytest.fixture(autouse=True)
def _reset_current_principal():
    """Task 5+: src/api/principal.py's ContextVar must never leak a principal
    from one test into the next. Order-dependence risk flagged in review --
    a test that forgets to reset (or crashes before its own finally/context
    manager runs) must not poison a LATER test's ``get_principal()`` read.
    """
    from src.api.principal import current_principal

    token = current_principal.set(None)
    try:
        yield
    finally:
        current_principal.reset(token)


@pytest.fixture
def make_client(monkeypatch):
    """Endpoint harness using real signed assertions for humans and keys.

    API-key actor IDs/scopes come from the production principal factory.
    Credential lookup and boundary rate limiting have separate security tests.
    """

    def _make(
        *,
        email="alice@acme.example",
        is_admin=False,
        unauthenticated=False,
        actor_type="user",
        first_party=False,
        agent_context=False,
        console_scopes=(),
    ):
        from src.api import auth, keys
        from src.api.app import create_app

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")
        # The line above puts the app in Lambda mode (to keep the dev bypass
        # inert); several endpoint tests read /openapi.json, so re-enable docs
        # explicitly -- production sets neither var (see api_v1.tf).
        monkeypatch.setenv("API_DOCS_ENABLED", "true")

        app = create_app()
        headers = {}
        assertion_identity = None
        if not unauthenticated:
            principal = auth.Principal(
                email=email,
                actor_type=actor_type,
                is_admin=is_admin,
                claims={"email": email},
                first_party=first_party,
                agent_context=agent_context,
                scopes=frozenset(console_scopes),
            )
            app.dependency_overrides[auth.require_principal] = lambda: principal

            def _admin():
                from src.core.errors import NotAuthorized

                if not is_admin:
                    raise NotAuthorized("Administrator privileges are required")
                return principal

            app.dependency_overrides[auth.require_admin] = _admin

            if actor_type == "api_key":
                from src.api.principal import principal_from_key_record
                from src.security.web_ingress import WebIdentity

                monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier)
                assertion_identity = WebIdentity.from_principal(
                    principal_from_key_record(
                        {
                            "key_id": "a" * 16,
                            "owner_email": email,
                            "scopes": sorted(keys.SCOPES),
                            "first_party": first_party,
                        }
                    )
                )

            if actor_type == "oauth_user":
                monkeypatch.setattr(auth, "get_admin_emails", lambda: [email] if is_admin else [])
                monkeypatch.setattr(auth, "_get_web_assertion_verifier", lambda: minter.verifier, raising=False)
                assertion_identity = minter.identity(
                    email=email,
                    is_admin=is_admin,
                    first_party=first_party,
                    agent_context=agent_context,
                    console_scopes=console_scopes,
                    session_id="sess-make-client",
                    client_id="spa-console" if first_party else "mcpc_" + "f" * 32,
                )
        client = TestClient(app, raise_server_exceptions=False)
        client.headers.update(headers)
        if assertion_identity is not None:
            # Per-request, not a static header: the assertion binds the
            # method, route, body digest and query digest, so one fixed value
            # could satisfy only the first request a test makes.
            install_assertion_hook(client, minter, assertion_identity)
        return client

    with minting() as minter:
        yield _make
