import pytest


class TestErrorStatusMapping:
    @pytest.mark.parametrize(
        "code,status",
        [
            ("not_found", 404),
            ("not_authorized", 403),
            ("invalid_state", 409),
            ("policy_violation", 422),
            ("idempotency_conflict", 409),
            ("transient", 503),
            ("sync_cooldown", 409),
            ("self_approval", 403),
            ("core_error", 500),
        ],
    )
    def test_spec_mapping(self, code, status):
        from src.api.errors import ERROR_STATUS

        assert ERROR_STATUS[code] == status

    def test_every_core_error_class_is_mapped(self):
        """A new core error must never fall through to an unmapped 500 silently."""
        from src.api.errors import ERROR_STATUS
        from src.core import errors as core_errors

        for name in dir(core_errors):
            cls = getattr(core_errors, name)
            if isinstance(cls, type) and issubclass(cls, core_errors.CoreError):
                assert cls.code in ERROR_STATUS, f"{name} code {cls.code} unmapped"

    def test_status_for_core_error_instance(self):
        from src.api.errors import status_for
        from src.core.errors import InvalidState, NotFound, Transient

        assert status_for(NotFound("gone")) == 404
        assert status_for(InvalidState("bad", current_status="denied")) == 409
        assert status_for(Transient("retry", reason_code="throttled")) == 503

    def test_status_for_unknown_exception_is_500(self):
        from src.api.errors import status_for

        assert status_for(RuntimeError("surprise")) == 500


class TestErrorBody:
    def test_envelope_has_exactly_three_keys(self):
        from src.api.errors import error_body

        body = error_body("not_found", "Request not found", "corr-1")
        assert body == {
            "code": "not_found",
            "message": "Request not found",
            "request_id": "corr-1",
        }


class TestApiError:
    def test_carries_code_message_status(self):
        from src.api.errors import ApiError

        err = ApiError("bad_request", "Bad filter", 400)
        assert (err.code, err.message, err.status) == ("bad_request", "Bad filter", 400)
        assert "Bad filter" in str(err)


class TestInstallExceptionHandlers:
    @pytest.fixture
    def client(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from src.api.errors import ApiError, install_exception_handlers
        from src.core.errors import NotFound

        app = FastAPI()
        install_exception_handlers(app)

        @app.get("/not-found")
        def _not_found():
            raise NotFound("gone")

        @app.get("/api-error")
        def _api_error():
            raise ApiError("bad_filter", "Bad filter", 400)

        @app.get("/boom")
        def _boom():
            raise RuntimeError("SECRET-INTERNAL-DETAIL")

        @app.get("/typed")
        def _typed(limit: int):
            return {"limit": limit}

        # raise_server_exceptions=False: Starlette routes the bare-Exception
        # handler through ServerErrorMiddleware, and TestClient defaults to
        # re-raising server exceptions instead of returning the response.
        return TestClient(app, raise_server_exceptions=False)

    def test_core_error_maps_via_status_for(self, client):
        resp = client.get("/not-found")
        assert resp.status_code == 404
        body = resp.json()
        assert set(body.keys()) == {"code", "message", "request_id"}
        assert body["code"] == "not_found"
        assert body["request_id"] == "unknown"

    def test_api_error_uses_its_own_status_not_status_for(self, client):
        resp = client.get("/api-error")
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "bad_filter"
        assert body["message"] == "Bad filter"

    def test_unhandled_exception_returns_500_without_leaking_internals(self, client):
        resp = client.get("/boom")
        assert resp.status_code == 500
        body = resp.json()
        assert set(body.keys()) == {"code", "message", "request_id"}
        assert body["code"] == "internal_error"
        assert "SECRET-INTERNAL-DETAIL" not in resp.text
        assert "Traceback" not in resp.text

    def test_validation_error_returns_422(self, client):
        resp = client.get("/typed", params={"limit": "abc"})
        assert resp.status_code == 422
        body = resp.json()
        assert set(body.keys()) == {"code", "message", "request_id"}
        assert body["code"] == "invalid_request"
