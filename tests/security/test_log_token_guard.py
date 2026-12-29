"""The token-namespace guard: unit behaviour (route-family tests live with the boundary's)."""

from __future__ import annotations

import io
import logging

from src.security.log_token_guard import (
    ALARM_TOKEN_EXTRA,
    NAMESPACE,
    TokenNamespaceGuard,
    install_token_namespace_guard,
)

PHRASE = "cloud_access.scim.request_authenticated token_id=x"


def _emit(level_fn, *args, **kwargs) -> str:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(TokenNamespaceGuard())
    log = logging.getLogger("guard.test")
    log.addHandler(handler)
    log.setLevel(logging.DEBUG)
    log.propagate = False
    try:
        getattr(log, level_fn)(*args, **kwargs)
    finally:
        log.removeHandler(handler)
    return stream.getvalue()


def test_an_unmarked_record_with_args_is_neutralised_and_still_formats():
    out = _emit("warning", "client_id=%s count=%d", PHRASE, 3)
    assert NAMESPACE not in out
    assert out.strip() == "client_id=cloud_access_scim_request_authenticated token_id=x count=3"


def test_an_unmarked_record_naming_the_token_in_its_format_string_is_neutralised():
    assert NAMESPACE not in _emit("info", "oops " + PHRASE)


def test_a_marked_record_passes_untouched():
    out = _emit("info", "%s token_id=%s", "cloud_access.scim.request_authenticated", "abc", extra=ALARM_TOKEN_EXTRA)
    assert out.strip() == "cloud_access.scim.request_authenticated token_id=abc"


def test_a_marker_that_is_not_exactly_true_does_not_pass():
    assert NAMESPACE not in _emit("info", "%s", NAMESPACE + "x", extra={"scim_alarm_token": "yes"})


def test_a_traceback_quoting_the_token_is_neutralised_even_on_a_marked_record():
    try:
        raise ValueError(PHRASE)
    except ValueError:
        out = _emit("exception", "%s stage=x", "cloud_access.scim.deprovision_lost", extra=ALARM_TOKEN_EXTRA)
    assert "cloud_access.scim.deprovision_lost stage=x" in out
    assert NAMESPACE + "request_authenticated" not in out
    assert "cloud_access_scim_request_authenticated" in out


def test_a_malformed_format_does_not_break_logging():
    stream = io.StringIO()
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "%d", ("not-a-number",), None)
    assert TokenNamespaceGuard().filter(record) is True
    assert stream.getvalue() == ""


def test_install_is_idempotent_and_covers_every_root_handler():
    root = logging.getLogger()
    handler = logging.StreamHandler(io.StringIO())
    root.addHandler(handler)
    try:
        install_token_namespace_guard()
        install_token_namespace_guard()
        assert sum(isinstance(f, TokenNamespaceGuard) for f in handler.filters) == 1
        assert all(any(isinstance(f, TokenNamespaceGuard) for f in h.filters) for h in root.handlers)
    finally:
        root.removeHandler(handler)


def test_both_lambdas_install_the_guard_at_module_level():
    import ast
    from pathlib import Path

    for rel in ("app_identity_boundary.py", "app_revoke.py"):
        tree = ast.parse((Path(__file__).resolve().parents[2] / "src" / rel).read_text())
        calls = [
            n
            for n in tree.body
            if isinstance(n, ast.Expr)
            and isinstance(n.value, ast.Call)
            and getattr(n.value.func, "id", "") == "install_token_namespace_guard"
        ]
        assert len(calls) == 1, rel


def test_the_marker_spelled_in_scim_deprovision_is_the_guards_own():
    from src.services.scim_deprovision import ALARM_TOKEN_EXTRA as spelled

    assert spelled == ALARM_TOKEN_EXTRA


def test_a_message_whose_str_raises_does_not_crash_the_caller_and_is_replaced():
    class Hostile:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    record = logging.LogRecord("guard.test", logging.INFO, __file__, 1, Hostile(), (), None)
    assert TokenNamespaceGuard().filter(record) is True
    assert NAMESPACE not in str(record.msg)
    assert record.getMessage() == "log record could not be rendered safely"
