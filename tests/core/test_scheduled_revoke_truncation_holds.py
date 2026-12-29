"""revoke.coverage_truncation_holds: a truncated coverage walk holds the scheduled delete when ON."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core import flags, kill_switches
from src.core.grant_coverage import CoverageTruncated
from src.services.dynamo import ExpiryAttempt
from tests.core._scheduled_revoke_support import FAILED, TOKEN, _event, _fire, _provider, _row

HOLD = "cloud_access.revoke.coverage_hold"
CONTEXT = SimpleNamespace(
    invoked_function_arn="arn:aws:lambda:us-east-1:900000000007:function:cloud-access-bot-revoke:live"
)
SCHEDULER_ROLE = "arn:aws:iam::123:role/scheduler"


def _truncating_find(**kwargs):
    """Raises only when asked, like the real walk."""
    if kwargs.get("raise_on_truncation"):
        raise CoverageTruncated()
    return None


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", SCHEDULER_ROLE)
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.delenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", raising=False)
    kill_switches.reset_cache()
    yield
    kill_switches.reset_cache()


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_first_fire_truncation(caplog, monkeypatch, flag):
    if flag:
        monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", flag)
    provider = _provider({"success": True})
    schedule = MagicMock()
    with (
        patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find) as find,
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(caplog, provider=provider, context=CONTEXT)

    if flag:
        assert find.call_args.kwargs["raise_on_truncation"] is True
        provider.revoke_role.assert_not_called()
        assert result == {"statusCode": 202, "body": "retry_scheduled"}
        schedule.assert_called_once()
        assert schedule.call_args.kwargs["payload"]["attempt"] == 1
        assert HOLD in caplog.text and "attempt=" in caplog.text
    else:
        assert find.call_args.kwargs["raise_on_truncation"] is False
        provider.revoke_role.assert_called_once()
        schedule.assert_not_called()
        assert HOLD not in caplog.text


def test_first_fire_truncation_alerts_when_retry_is_off(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", "true")
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "false")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    with patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find):
        result, _, _ = _fire(caplog, provider=provider, notify=notify, context=CONTEXT)

    assert result == FAILED
    provider.revoke_role.assert_not_called()
    assert TOKEN in caplog.text and HOLD in caplog.text
    notify.assert_called_once()


def test_a_stale_fenced_first_fire_pages_instead_of_holding_into_a_silent_stale_exit(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()
    stale_event = {**_event(), "schedule_name": "revoke-older-schedule"}
    with (
        patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(caplog, provider=provider, notify=notify, context=CONTEXT, event=stale_event)

    assert result == FAILED
    schedule.assert_not_called()
    provider.revoke_role.assert_not_called()
    assert HOLD in caplog.text
    notify.assert_called_once()


def test_truncation_on_a_retry_alerts_without_deleting(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()
    claim = MagicMock(return_value=ExpiryAttempt("claimed", 1))
    with (
        patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find),
        patch("src.app_revoke.claim_expiry_attempt", claim),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(
            caplog, provider=provider, notify=notify, context=CONTEXT, event={**_event(), "attempt": 1}
        )

    assert result == FAILED
    claim.assert_called_once()
    provider.revoke_role.assert_not_called()
    schedule.assert_not_called()
    assert HOLD in caplog.text
    notify.assert_called_once()


def test_killed_flag_deletes_as_today(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: name == "revoke.coverage_truncation_holds")
    kill_switches.reset_cache()
    provider = _provider({"success": True})
    with patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find) as find:
        _fire(caplog, provider=provider, context=CONTEXT)

    assert find.call_args.kwargs["raise_on_truncation"] is False
    provider.revoke_role.assert_called_once()
    assert HOLD not in caplog.text


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_a_query_error_still_deletes_as_before_on_first_fire(caplog, monkeypatch, flag):
    from botocore.exceptions import ClientError

    if flag:
        monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", flag)
    provider = _provider({"success": True})
    error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "Query")
    with patch("src.app_revoke.find_covering_grant", side_effect=error):
        _fire(caplog, provider=provider, context=CONTEXT)

    provider.revoke_role.assert_called_once()
    assert HOLD not in caplog.text


def test_a_hold_first_fire_on_a_closed_row_pages_instead_of_a_silent_retry(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_COVERAGE_TRUNCATION_HOLDS", "true")
    provider = _provider({"success": True})
    notify = MagicMock(return_value=True)
    schedule = MagicMock()
    row = _row()
    row.status = "revoked"
    with (
        patch("src.app_revoke.find_covering_grant", side_effect=_truncating_find),
        patch("src.app_revoke.create_one_shot_schedule", schedule),
    ):
        result, _, _ = _fire(caplog, provider=provider, notify=notify, context=CONTEXT, row=row)

    assert result == FAILED
    schedule.assert_not_called()
    provider.revoke_role.assert_not_called()
    assert HOLD in caplog.text
    notify.assert_called_once()
    assert "cloud_access.revoke.expiry_delete_failed" in caplog.text
