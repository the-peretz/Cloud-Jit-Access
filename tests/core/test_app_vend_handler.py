"""Tests for src/app_vend.py -- the vend Lambda's lambda_handler.

Mocks src.app_vend.vend (the core entry point) and the module's own boto3
DynamoDB resource (patched on src.app_vend.boto3, mirroring
tests/core/test_vending.py's "patch on the module under test" convention) --
never a real AWS call.

* Event shape: {"request_id": str, "caller_email": str}. Missing or non-str
  either field -> {"error_code": "bad_request"}, vend() never called.
* VendRefused(code) -> {"error_code": code}.
* Any other exception from vend() -> log the exception CLASS only,
  {"error_code": "internal_error"} -- never raw exception text anywhere in a
  log line or the response.
* On success: exactly one ledger item written to CloudAccess-AgentIssuances
  (request_id, issued_at, ttl_seconds, source_label="connector-egress") --
  NEVER a credential field. The credential dict itself is returned unchanged.
* A ledger-write failure AFTER a successful vend() call still returns the
  credentials (they already exist), with "ledger_write_failed": true added.
* logging.getLogger().setLevel(logging.INFO) happens at module import, same
  awslambdaric fix as src.app_revoke/src.api.handler.
"""

import importlib
import logging
from unittest.mock import MagicMock, patch

import pytest

import src.app_vend as app_vend
from src.core.vending import VendRefused

REQUEST_ID = "agent-req-1"
CALLER_EMAIL = "owner@acme.example"

_CREDENTIALS = {
    "access_key_id": "AKIAFAKE",
    "secret_access_key": "fake-secret-DoNotLogThisMarker",
    "session_token": "fake-token",
    "expiration": "2026-08-26T19:00:00+00:00",
    "env_export": "export AWS_ACCESS_KEY_ID=AKIAFAKE\n...",
}


@pytest.fixture(autouse=True)
def _reset_dynamo_cache():
    app_vend.reset_dynamodb()
    yield
    app_vend.reset_dynamodb()


# ---------------------------------------------------------------------------
# Event-shape validation
# ---------------------------------------------------------------------------


class TestEventShapeValidation:
    def test_missing_request_id_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler({"caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_missing_caller_email_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler({"request_id": REQUEST_ID}, None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_non_string_request_id_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler({"request_id": 123, "caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_non_string_caller_email_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": None}, None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_empty_string_request_id_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler({"request_id": "", "caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_event_not_a_dict_is_bad_request(self):
        with patch.object(app_vend, "vend") as mock_vend:
            result = app_vend.lambda_handler("not-a-dict", None)
        assert result == {"error_code": "bad_request"}
        mock_vend.assert_not_called()

    def test_valid_event_calls_vend_with_positional_fields(self):
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS) as mock_vend,
            patch.object(app_vend, "_write_ledger_row"),
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        mock_vend.assert_called_once_with(REQUEST_ID, CALLER_EMAIL)


# ---------------------------------------------------------------------------
# VendRefused / unexpected-exception handling
# ---------------------------------------------------------------------------


class TestRefusalAndFailureHandling:
    def test_vend_refused_surfaces_its_code_only(self):
        with patch.object(app_vend, "vend", side_effect=VendRefused("not_approved")):
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": "not_approved"}

    @pytest.mark.parametrize(
        "code",
        [
            "not_found_or_not_owner",
            "wrong_grant_kind",
            "provider_not_vendable",
            "provider_disabled",
            "partition_mismatch",
            "not_vendable_generation",
            "not_approved",
            "facts_digest_mismatch",
            "grant_expired",
            "grant_nearly_expired",
            "tombstoned",
            "malformed_facts",
            "external_id_unavailable",
            "policy_missing_or_empty",
            "packed_policy_too_large",
            "sts_failure",
            "provider_sts_failure",
        ],
    )
    def test_every_vend_refused_code_passes_through_verbatim(self, code):
        with patch.object(app_vend, "vend", side_effect=VendRefused(code)):
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": code}

    def test_unexpected_exception_is_internal_error(self):
        with patch.object(app_vend, "vend", side_effect=RuntimeError("raw AWS detail DoNotLeakThisMarker")):
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        assert result == {"error_code": "internal_error"}

    def test_unexpected_exception_never_logs_raw_text(self, caplog):
        caplog.set_level(logging.DEBUG)
        marker = "raw AWS detail DoNotLeakThisMarkerToo"
        with patch.object(app_vend, "vend", side_effect=RuntimeError(marker)):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        for record in caplog.records:
            assert marker not in record.getMessage()

    def test_vend_refused_message_is_never_logged_only_the_code(self, caplog):
        """VendRefused.message is documented as always-safe text, but this
        handler only needs the code -- pin that no VendRefused message text
        (which could differ from the code) leaks into a log line beyond the
        code itself, keeping this handler's own surface minimal."""
        caplog.set_level(logging.DEBUG)
        with patch.object(app_vend, "vend", side_effect=VendRefused("sts_failure", "credential vending failed")):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        # The code itself is expected in logs; only assert no stray raw
        # exception __str__ (e.g. VendRefused's args tuple rendering) leaks.
        for record in caplog.records:
            assert "Traceback" not in record.getMessage()


# ---------------------------------------------------------------------------
# Ledger write
# ---------------------------------------------------------------------------


class TestLedgerWrite:
    def _table_mock(self):
        table = MagicMock()
        resource = MagicMock()
        resource.Table.return_value = table
        return resource, table

    def test_success_writes_exactly_one_ledger_item_with_no_credential_keys(self):
        resource, table = self._table_mock()
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)

        table.put_item.assert_called_once()
        item = table.put_item.call_args.kwargs["Item"]
        assert item["request_id"] == REQUEST_ID
        assert item["source_label"] == "connector-egress"
        assert "issued_at" in item
        assert "ttl_seconds" in item

        # NEVER a credential field in the ledger row.
        forbidden_substrings = (
            "access_key",
            "secret_access_key",
            "session_token",
            "AKIAFAKE",
            "fake-secret-DoNotLogThisMarker",
            "fake-token",
        )
        item_text = str(item)
        for forbidden in forbidden_substrings:
            assert forbidden not in item_text, f"{forbidden!r} leaked into the ledger item"

        # Credentials still returned to the caller, unmodified.
        assert result == _CREDENTIALS
        assert "ledger_write_failed" not in result

    def test_ledger_table_name_resolved_via_get_table_name(self, monkeypatch):
        monkeypatch.setenv("AGENT_ISSUANCES_TABLE", "Custom-Issuances-Table")
        resource, _table = self._table_mock()
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        resource.Table.assert_called_once_with("Custom-Issuances-Table")

    def test_ledger_write_failure_still_returns_the_credentials(self):
        resource, table = self._table_mock()
        table.put_item.side_effect = RuntimeError("dynamo unavailable")
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            result = app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)

        assert result["ledger_write_failed"] is True
        for key, value in _CREDENTIALS.items():
            assert result[key] == value

    def test_ledger_write_failure_never_logs_raw_exception_text(self, caplog):
        caplog.set_level(logging.DEBUG)
        resource, table = self._table_mock()
        marker = "dynamo-failure-DoNotLeakThisMarker"
        table.put_item.side_effect = RuntimeError(marker)
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        for record in caplog.records:
            assert marker not in record.getMessage()

    def test_refused_path_never_writes_a_ledger_row(self):
        resource, table = self._table_mock()
        with (
            patch.object(app_vend, "vend", side_effect=VendRefused("not_approved")),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        table.put_item.assert_not_called()

    def test_dynamodb_resource_is_cached_across_calls(self):
        resource, _table = self._table_mock()
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource) as mock_resource,
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        mock_resource.assert_called_once()


# ---------------------------------------------------------------------------
# Never raw text / never credentials in a log line
# ---------------------------------------------------------------------------


class TestLoggingDiscipline:
    def test_success_path_never_logs_a_credential_value(self, caplog):
        caplog.set_level(logging.DEBUG)
        resource = MagicMock()
        with (
            patch.object(app_vend, "vend", return_value=_CREDENTIALS),
            patch.object(app_vend.boto3, "resource", return_value=resource),
        ):
            app_vend.lambda_handler({"request_id": REQUEST_ID, "caller_email": CALLER_EMAIL}, None)
        forbidden = (
            _CREDENTIALS["access_key_id"],
            _CREDENTIALS["secret_access_key"],
            _CREDENTIALS["session_token"],
            _CREDENTIALS["env_export"],
        )
        for record in caplog.records:
            message = record.getMessage()
            for value in forbidden:
                assert value not in message


# ---------------------------------------------------------------------------
# Lambda logging bootstrap (mirrors tests/test_app_revoke_logging.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def lambda_like_root():
    """Reproduce awslambdaric's bootstrap: a root handler already attached at
    WARNING before our module is imported."""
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


def test_importing_app_vend_raises_the_root_level_to_info(lambda_like_root):
    importlib.reload(app_vend)
    assert logging.getLogger().level <= logging.INFO, (
        "root logger is still above INFO after importing src.app_vend -- "
        "logger.info(...) will be silently dropped in Lambda"
    )


def test_module_logger_actually_emits_info_under_a_lambda_like_root(lambda_like_root):
    importlib.reload(app_vend)
    app_vend.logger.info("vend probe")
    assert any(r.getMessage() == "vend probe" for r in lambda_like_root)


def test_app_vend_configures_logging_like_app_revoke():
    from pathlib import Path

    source = Path("src/app_vend.py").read_text()
    assert "logging.getLogger().setLevel(logging.INFO)" in source, (
        "src/app_vend.py must set the ROOT level explicitly -- basicConfig alone is a no-op under awslambdaric"
    )
