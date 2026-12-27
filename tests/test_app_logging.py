"""The main Lambda must actually emit INFO logs in the Lambda runtime.

pytest's caplog forces levels, so it MASKS this bug entirely -- a test written
against caplog stays green while production logs nothing. These tests instead
reproduce the awslambdaric condition (a root handler pre-installed at WARNING)
and assert on real emission. Mirrors tests/test_app_revoke_logging.py.
"""

import importlib
import logging

import pytest


@pytest.fixture
def lambda_like_root():
    """Reproduce awslambdaric's bootstrap: a root handler already attached at
    WARNING before our module is imported. This is what makes a bare
    basicConfig(level=INFO) a documented no-op.
    """
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level

    records = []

    class Capture(logging.Handler):
        def emit(self, record):
            records.append(record)

    root.handlers = [Capture()]
    root.setLevel(logging.WARNING)
    try:
        yield records
    finally:
        root.handlers = saved_handlers
        root.setLevel(saved_level)


def test_importing_app_raises_the_root_level_to_info(lambda_like_root):
    """The fix itself: importing the module must lift root off WARNING.

    Without an explicit setLevel, awslambdaric's handler keeps root at WARNING
    and every logger.info in this module is silently dropped in production.
    """
    import src.app as app_module

    importlib.reload(app_module)

    assert logging.getLogger().level <= logging.INFO, (
        "root logger is still above INFO after importing src.app -- logger.info(...) will be silently dropped in Lambda"
    )


def test_module_logger_actually_emits_info_under_a_lambda_like_root(lambda_like_root):
    """End-to-end on the logging path: an INFO record must reach a handler."""
    import src.app as app_module

    importlib.reload(app_module)
    app_module.logger.info("main lambda probe")

    assert any(r.getMessage() == "main lambda probe" for r in lambda_like_root), (
        "no INFO record reached the root handler"
    )


def test_app_configures_logging_like_the_api_handler():
    """Pin the shape, so a future refactor cannot silently drop the setLevel
    while leaving the (insufficient) basicConfig call behind.
    """
    from pathlib import Path

    source = Path("src/app.py").read_text()

    assert "logging.getLogger().setLevel(logging.INFO)" in source, (
        "src/app.py must set the ROOT level explicitly -- basicConfig alone is a no-op under awslambdaric"
    )
