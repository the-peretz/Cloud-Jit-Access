'CORS is the login-critical layer, not merely a data-exposure control.'

from __future__ import annotations

import pytest


@pytest.fixture()
def app_module():
    """The module itself, NOT a reload.

    ``spa_origins()`` reads ``os.environ`` at CALL time and ``create_app()``
    calls it, so ``monkeypatch.setenv`` then ``create_app()`` is sufficient.
    Reloading would re-execute module-level code and hand back a module object
    other importers (``src/api/handler.py``) do not share -- fragility with no
    upside.
    """
    from src.api import app as app_module

    return app_module


class TestSpaOrigins:
    def test_defaults_to_the_site_origin(self, app_module, monkeypatch):
        monkeypatch.delenv("SPA_ORIGIN", raising=False)

        assert app_module.spa_origins() == ["https://console.example.invalid"]

    def test_reads_a_comma_separated_env_var(self, app_module, monkeypatch):
        monkeypatch.setenv("SPA_ORIGIN", "https://a.test, https://b.test")

        assert app_module.spa_origins() == ["https://a.test", "https://b.test"]

    def test_a_blank_env_var_falls_back_to_the_default(self, app_module, monkeypatch):
        monkeypatch.setenv("SPA_ORIGIN", "   ")

        assert app_module.spa_origins() == ["https://console.example.invalid"]

    def test_wildcard_is_never_returned(self, app_module, monkeypatch):
        """A '*' in the env var would silently restore the permissive posture
        this task exists to remove, and would ALSO break the SPA: a browser
        refuses a wildcard origin on a credentialed-style preflight chain."""
        monkeypatch.setenv("SPA_ORIGIN", "*")

        assert "*" not in app_module.spa_origins()


class TestPreflight:
    def test_the_token_endpoint_preflight_allows_the_site_origin(self, app_module, monkeypatch):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("SPA_ORIGIN", "https://app.test")
        client = TestClient(app_module.create_app())

        response = client.options(
            "/oauth/token",
            headers={
                "Origin": "https://app.test",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == "https://app.test"
        # Form-encoded POSTs carry content-type; a preflight that does not
        # allow it fails before the token exchange is ever attempted.
        assert "content-type" in response.headers["access-control-allow-headers"].lower()

    def test_a_foreign_origin_gets_no_allow_origin_header(self, app_module, monkeypatch):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("SPA_ORIGIN", "https://app.test")
        client = TestClient(app_module.create_app())

        response = client.options(
            "/oauth/token",
            headers={"Origin": "https://evil.test", "Access-Control-Request-Method": "POST"},
        )

        # A `!=` comparison against a literal origin string is vacuous here:
        # it would pass under the old allow_origins=["*"] (which echoes the
        # literal "*", not the origin) just as readily as under the new
        # allowlist -- proven by this exact assertion passing before
        # spa_origins() even existed. Starlette's CORSMiddleware rejects a
        # disallowed preflight outright (400, no allow-origin header at all),
        # so pinning both of those facts is the only pair that actually bites
        # if allow_origins ever regresses back to "*" (200 + header present).
        assert response.status_code == 400
        assert "access-control-allow-origin" not in response.headers
