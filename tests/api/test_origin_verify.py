"""Origin-verification middleware (2026-09-01 minimal public-exposure
reduction, spec step 7). Three modes, default OFF so the code ships inert
before the CloudFront cutover.
"""

import os

import pytest
from src.api.origin_verify import (
    ORIGIN_VERIFY_HEADER,
    ORIGIN_VERIFY_MODE_ENV,
    ORIGIN_VERIFY_SECRET_ENV,
    OriginVerifyMiddleware,
    origin_verify_mode,
)
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient


def _client() -> TestClient:
    app = Starlette(routes=[Route("/v1/me", lambda request: PlainTextResponse("ok"))])
    app.add_middleware(OriginVerifyMiddleware)
    return TestClient(app)


@pytest.mark.parametrize("value", [None, "", "   ", "nonsense", "ENFORCE_MAYBE"])
def test_the_mode_defaults_to_off(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(ORIGIN_VERIFY_MODE_ENV, raising=False)
    else:
        monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, value)

    assert origin_verify_mode() == "off"


@pytest.mark.parametrize("raw,expected", [("log", "log"), ("LOG", "log"), (" enforce ", "enforce")])
def test_the_mode_is_parsed_case_and_space_insensitively(monkeypatch, raw, expected):
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, raw)

    assert origin_verify_mode() == expected


def test_off_mode_passes_a_headerless_request_straight_through(monkeypatch):
    monkeypatch.delenv(ORIGIN_VERIFY_MODE_ENV, raising=False)
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    response = _client().get("/v1/me")

    assert response.status_code == 200


def test_log_mode_warns_but_still_serves(monkeypatch, caplog):
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "log")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    with caplog.at_level("WARNING"):
        response = _client().get("/v1/me")

    assert response.status_code == 200
    assert "origin_verify" in caplog.text
    # The secret must NEVER reach the log.
    assert "s3cret" not in caplog.text


def test_enforce_mode_rejects_a_request_with_no_header(monkeypatch):
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    response = _client().get("/v1/me")

    assert response.status_code == 403
    # error_body() (src/api/errors.py) produces a FLAT envelope --
    # {"code", "message", "request_id"} -- not a nested {"error": {...}}.
    assert response.json()["code"] == "origin_verification_failed"


def test_enforce_mode_rejects_a_wrong_header(monkeypatch):
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    response = _client().get("/v1/me", headers={ORIGIN_VERIFY_HEADER: "wrong"})

    assert response.status_code == 403


def test_enforce_mode_serves_a_correct_header(monkeypatch):
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    response = _client().get("/v1/me", headers={ORIGIN_VERIFY_HEADER: "s3cret"})

    assert response.status_code == 200


def test_log_mode_handles_a_non_ascii_header_without_crashing(monkeypatch, caplog):
    """Regression: ASGI/Starlette decodes header bytes as latin-1, so a
    presented header containing a byte in 0x80-0xFF surfaces here as a
    non-ASCII str. hmac.compare_digest raises TypeError on non-ASCII str
    operands -- previously this escaped the middleware as an unhandled 500,
    breaking log mode's contract ("warn and proceed"). httpx's str-header
    validation rejects non-ASCII values client-side, so the raw latin-1 BYTES
    are passed directly as the header value -- TestClient/httpx accept bytes
    and forward them unchanged through the real ASGI scope, exercising the
    exact code path a crafted CloudFront-adjacent request would hit."""
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "log")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")
    non_ascii_header = "sécret".encode("latin-1")

    with caplog.at_level("WARNING"):
        response = _client().get("/v1/me", headers={ORIGIN_VERIFY_HEADER: non_ascii_header})

    assert response.status_code == 200
    assert "origin_verify" in caplog.text
    # The (garbled, non-ASCII) header value must never reach the log either.
    assert "sécret" not in caplog.text
    assert "sÃ©cret" not in caplog.text


def test_enforce_mode_rejects_a_non_ascii_header_with_403_not_500(monkeypatch):
    """Same regression as the log-mode case above, but for enforce: a crafted
    non-ASCII header must fall through to a normal 403 rejection, never an
    unhandled 500 that bypasses the app's error envelope."""
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")
    non_ascii_header = "sécret".encode("latin-1")

    response = _client().get("/v1/me", headers={ORIGIN_VERIFY_HEADER: non_ascii_header})

    assert response.status_code == 403
    assert response.json()["code"] == "origin_verification_failed"


def test_enforce_mode_with_a_surrogate_escaped_secret_does_not_500(monkeypatch):
    """Regression (fix-wave finding, IMPORTANT): os.environ decodes POSIX env
    bytes with surrogateescape (PEP 383), so a secret env value containing a
    byte that is not valid UTF-8 comes back as a str carrying a lone
    surrogate codepoint. secret.encode("utf-8") (no error handler) raises
    UnicodeEncodeError on that surrogate -- an unhandled 500 in enforce mode,
    exactly the failure this module's docstring says a misconfigured secret
    must never cause ("FAILS OPEN ... A misconfigured secret must not
    black-hole the entire API").

    monkeypatch.setenv can't inject a lone surrogate directly (os.putenv
    round-trips through the platform's own surrogateescape encode/decode, so
    a str with an unpaired surrogate can't be handed to it as-is on most
    platforms) -- so this patches os.environ itself with a full copy of the
    real environment plus the surrogate-carrying secret, which is exactly
    the object os.environ.get(ORIGIN_VERIFY_SECRET_ENV, "") reads at request
    time. A full copy (not a bare two-key dict) so anything else the request
    path reads from the environment mid-request keeps working.

    A matching presented header is unreachable through the real ASGI path on
    purpose here: Starlette decodes incoming header BYTES as latin-1, so a
    presented byte 0xFF becomes "\\xff" and re-encodes (surrogateescape) to
    b"\\xc3\\xbf" -- never equal to the raw byte b"\\xff" a surrogate secret
    encodes to. The property this test locks in is therefore the one the
    finding actually asks for: enforce mode with a byte-invalid secret must
    reject with the normal 403 envelope, never crash with a 500 that bypasses
    it entirely.
    """
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    patched_environ = dict(os.environ)
    patched_environ[ORIGIN_VERIFY_SECRET_ENV] = "sec\udcffret"
    monkeypatch.setattr(os, "environ", patched_environ)

    response = _client().get("/v1/me", headers={ORIGIN_VERIFY_HEADER: "sec?ret"})

    assert response.status_code == 403
    assert response.json()["code"] == "origin_verification_failed"


def test_enforce_with_no_secret_configured_fails_open_and_logs_an_error(monkeypatch, caplog):
    """A misconfigured secret must not black-hole the whole API -- including
    the SCIM endpoint an IdP is driving. The network control is CloudFront
    being the only path (disable_execute_api_endpoint); this header is defense
    in depth on top of it, not the load-bearing gate."""
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.delenv(ORIGIN_VERIFY_SECRET_ENV, raising=False)

    with caplog.at_level("ERROR"):
        response = _client().get("/v1/me")

    assert response.status_code == 200
    assert "origin_verify.misconfigured" in caplog.text


def test_the_app_registers_origin_verify_outermost():
    """Ordering is load-bearing: add_middleware inserts at index 0 and
    build_middleware_stack wraps in reversed() order, so the LAST registered
    middleware is OUTERMOST. Origin verify must be outside CORS, so a forged
    request is rejected before CORS answers a preflight."""
    from starlette.middleware.cors import CORSMiddleware

    from src.api.app import create_app

    app = create_app()
    classes = [m.cls for m in app.user_middleware]

    assert OriginVerifyMiddleware in classes
    # user_middleware index 0 == outermost.
    assert classes.index(OriginVerifyMiddleware) < classes.index(CORSMiddleware)


def test_enforce_mode_403_envelope_carries_the_real_request_id(monkeypatch):
    """Against the REAL create_app(), not the bare-Starlette harness above --
    locks in the _CorrelationIdApp interaction (src/api/app.py): it wraps the
    entire middleware stack (OriginVerifyMiddleware included) and stamps
    request.state.request_id from any incoming x-request-id header before
    OriginVerifyMiddleware.dispatch ever reads it, so a caller-supplied
    x-request-id must round-trip into the 403 error envelope, not "unknown"."""
    monkeypatch.setenv(ORIGIN_VERIFY_MODE_ENV, "enforce")
    monkeypatch.setenv(ORIGIN_VERIFY_SECRET_ENV, "s3cret")

    from src.api.app import create_app

    app = create_app()
    client = TestClient(app)

    response = client.get("/v1/me", headers={"x-request-id": "req-abc123"})

    assert response.status_code == 403
    body = response.json()
    assert body["code"] == "origin_verification_failed"
    assert body["request_id"] == "req-abc123"
    assert response.headers["x-request-id"] == "req-abc123"
