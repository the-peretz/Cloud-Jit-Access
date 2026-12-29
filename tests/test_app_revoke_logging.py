"""The revoke Lambda must actually emit INFO logs in the Lambda runtime.

pytest's caplog forces levels, so it MASKS this bug entirely -- a test written
against caplog stays green while production logs nothing. These tests instead
reproduce the awslambdaric condition (a root handler pre-installed at WARNING)
and assert on real emission.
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
    # The tests reload src.app_revoke in place; restore its namespace so other modules' references stay valid.
    import src.app_revoke as revoke_module

    saved_namespace = dict(vars(revoke_module))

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
        vars(revoke_module).clear()
        vars(revoke_module).update(saved_namespace)


def test_importing_app_revoke_raises_the_root_level_to_info(lambda_like_root):
    """The fix itself: importing the module must lift root off WARNING.

    Without an explicit setLevel, awslambdaric's handler keeps root at WARNING
    and every logger.info in this module is silently dropped in production.
    """
    import src.app_revoke as revoke_module

    importlib.reload(revoke_module)

    assert logging.getLogger().level <= logging.INFO, (
        "root logger is still above INFO after importing src.app_revoke -- "
        "logger.info(...) will be silently dropped in Lambda"
    )


def test_module_logger_actually_emits_info_under_a_lambda_like_root(lambda_like_root):
    """End-to-end on the logging path: an INFO record must reach a handler."""
    import src.app_revoke as revoke_module

    importlib.reload(revoke_module)
    revoke_module.logger.info("revocation probe")

    assert any(r.getMessage() == "revocation probe" for r in lambda_like_root), (
        "no INFO record reached the root handler"
    )


def test_app_revoke_configures_logging_like_the_api_handler():
    """Pin the shape, so a future refactor cannot silently drop the setLevel
    while leaving the (insufficient) basicConfig call behind.
    """
    from pathlib import Path

    source = Path("src/app_revoke.py").read_text()

    assert "logging.getLogger().setLevel(logging.INFO)" in source, (
        "src/app_revoke.py must set the ROOT level explicitly -- basicConfig alone is a no-op under awslambdaric"
    )


class TestRevokeObservability:
    """A silent success is indistinguishable from a silent failure in ops, so
    the success path must name what it acted on -- without logging PII.
    """

    def _run(self, caplog):
        from unittest.mock import MagicMock, patch

        import src.app_revoke as revoke_module
        from tests.test_app_revoke import _make_request

        request = _make_request(request_id="req-observability")
        request.scheduler_name = "revoke-req-observability"
        request.expires_at = "2026-07-14T08:00:00+00:00"
        provider = MagicMock()
        provider.revoke_role.return_value = {"success": True}
        event = {
            "request_id": request.request_id,
            "account_id": request.account_id,
            "user_email": "private-user@example.com",
            "role_name": request.permission,
            "cloud_provider": request.cloud_provider,
            "schedule_name": request.scheduler_name,
            "expires_at": request.expires_at,
        }
        with (
            caplog.at_level(logging.INFO, logger="src.app_revoke"),
            patch("src.app_revoke.get_access_request", return_value=request),
            patch("src.app_revoke.get_provider", return_value=provider),
            patch("src.app_revoke.expire_request_for_matching_schedule", return_value=True),
            patch("src.app_revoke._get_slack_client", return_value=MagicMock()),
            patch(
                "src.core.grants.get_account",
                return_value={
                    "account_id": request.account_id,
                    "account_name": "test-account",
                    "cloud_provider": request.cloud_provider,
                },
            ),
        ):
            result = revoke_module.lambda_handler(event, {})
        return result, caplog.text, request

    def test_success_path_names_the_request_provider_and_account(self, caplog):
        result, text, request = self._run(caplog)

        assert result == {"statusCode": 200, "body": "ok"}
        assert request.cloud_provider in text
        assert request.account_id in text

    def test_success_path_omits_the_request_id(self, caplog):
        """Repo-wide convention: request/operation ids stay out of logs (23
        assertions across the suite, incl. this module's own
        ..._alerts_without_identifier_leak). account_id + role + the
        CloudWatch request-id prefix are enough to correlate a run; adding
        request_id here is a live decision pending with Alexm.
        """
        _, text, request = self._run(caplog)

        assert request.request_id not in text

    def test_success_path_records_that_it_finished(self, caplog):
        """Start-only logging cannot distinguish 'completed' from 'died
        halfway'. The billed duration in REPORT does not say which.
        """
        _, text, _ = self._run(caplog)

        assert "Executing scheduled access revocation" in text
        assert "Completed scheduled access revocation" in text

    def test_success_path_never_logs_the_user_email(self, caplog):
        """PII stays out of CloudWatch -- the existing identifier-leak test
        pins the same rule for the pending-expiry path, and the SCIM wirelog
        PII caveat is an open trim item, not a precedent to extend.
        """
        _, text, _ = self._run(caplog)

        assert "private-user@example.com" not in text
        assert "@example.com" not in text
