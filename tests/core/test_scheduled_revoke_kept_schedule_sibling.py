from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests.core._scheduled_revoke_support import _event, _fire, _provider, _row

LIVE_CONTEXT = SimpleNamespace(invoked_function_arn="arn:aws:lambda:us-east-1:1:function:cloud-access-bot-revoke:live")
KEEP_FLAG = "FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE"


def _failed(provider="tencent"):
    return replace(_row(), status="failed", cloud_provider=provider)


def _run(caplog, row, *, sibling=None, probe=None, provider=None, event=None, schedule_error=None):
    provider = provider or _provider({"success": True})
    probe = probe if probe is not None else MagicMock(return_value=sibling)
    with (
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.transient_identical_sibling", probe),
        patch("src.app_revoke.create_one_shot_schedule", side_effect=schedule_error) as schedule,
    ):
        result, expire, _ = _fire(
            caplog,
            provider=provider,
            row=row,
            event=event or {**_event(), "cloud_provider": row.cloud_provider},
            context=LIVE_CONTEXT,
        )
    return result, provider, probe, schedule, expire


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::1:role/sched")


def test_a_failed_rows_first_fire_skips_the_delete_while_a_sibling_is_in_flight(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    row = _failed()
    sib = replace(row, request_id="sib", status="processing")
    result, provider, _, schedule, _ = _run(caplog, row, sibling=sib)
    provider.revoke_role.assert_not_called()
    assert result == {"statusCode": 202, "body": "retry_scheduled"}
    assert schedule.call_args.kwargs["payload"]["attempt"] == 1


def test_a_failed_rows_first_fire_deletes_when_retry_is_off(caplog, monkeypatch):
    monkeypatch.delenv("FLAG_REVOKE_EXPIRY_RETRY", raising=False)
    row = _failed()
    result, provider, _, schedule, _ = _run(caplog, row, sibling=replace(row, request_id="sib", status="processing"))
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()
    assert result["statusCode"] == 200


def test_a_failed_rows_first_fire_deletes_when_the_retry_cannot_be_scheduled(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    row = _failed()
    result, provider, _, _, _ = _run(
        caplog, row, sibling=replace(row, request_id="sib", status="processing"), schedule_error=RuntimeError("x")
    )
    provider.revoke_role.assert_called_once()
    assert result["statusCode"] == 200


def test_a_failed_rows_first_fire_deletes_when_the_probe_raises(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    result, provider, _, _, _ = _run(caplog, _failed(), probe=MagicMock(side_effect=RuntimeError("private")))
    provider.revoke_role.assert_called_once()
    assert result["statusCode"] == 200
    assert "kept_schedule.sibling_probe_failed" in caplog.text
    assert "private" not in caplog.text


@pytest.mark.parametrize("provider_id", ["oci", "aws"], ids=["oci_lane_row", "reclaimed_row"])
class TestFlagOffReachablePaths:
    """Flag off (default): OCI lane rows and reclaimed rows that failed pre-grant keep their schedule."""

    @pytest.fixture(autouse=True)
    def _flags(self, monkeypatch):
        monkeypatch.delenv(KEEP_FLAG, raising=False)
        monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")

    def test_live_identical_sibling_defers(self, caplog, provider_id):
        row = _failed(provider_id)
        result, provider, _, schedule, _ = _run(
            caplog, row, sibling=replace(row, request_id="sib", status="processing")
        )
        provider.revoke_role.assert_not_called()
        assert result == {"statusCode": 202, "body": "retry_scheduled"}
        assert schedule.call_args.kwargs["payload"]["attempt"] == 1

    def test_no_sibling_deletes(self, caplog, provider_id):
        result, provider, probe, schedule, _ = _run(caplog, _failed(provider_id), sibling=None)
        probe.assert_called_once()
        provider.revoke_role.assert_called_once()
        schedule.assert_not_called()


def test_a_failed_row_with_no_sibling_deletes_as_today(caplog, monkeypatch):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    result, provider, probe, schedule, _ = _run(caplog, _failed(), sibling=None)
    probe.assert_called_once()
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()


@pytest.mark.parametrize("retry", ["true", "false"])
@pytest.mark.parametrize("keep", ["true", "false"])
def test_an_approved_rows_first_fire_never_runs_the_probe(caplog, monkeypatch, retry, keep):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", retry)
    monkeypatch.setenv(KEEP_FLAG, keep)
    row = replace(_row(), cloud_provider="tencent")
    result, provider, probe, _, _ = _run(caplog, row, sibling=replace(row, request_id="sib", status="processing"))
    probe.assert_not_called()
    provider.revoke_role.assert_called_once()


@pytest.mark.parametrize("keep", ["true", "false"])
def test_a_failed_lane_row_never_runs_the_probe(caplog, monkeypatch, keep):
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    monkeypatch.setenv(KEEP_FLAG, keep)
    result, provider, probe, _, _ = _run(caplog, _failed("gcp"), sibling=object())
    probe.assert_not_called()
    provider.revoke_role.assert_called_once()


def test_a_failed_row_with_a_non_identical_or_terminal_sibling_still_deletes(caplog, monkeypatch):
    # The real probe: a different permission, and an identical but terminal row, are both ignored.
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    row = _failed()
    other_permission = replace(row, request_id="s1", status="processing", permission="Other")
    terminal = replace(row, request_id="s2", status="revoked")
    provider = _provider({"success": True})
    with (
        patch("src.core.processing_lease.processing_lease_is_live", return_value=True),
        patch(
            "src.core.grant_coverage.query_requests_by_status",
            side_effect=lambda status, **_: ([other_permission, terminal], None),
        ),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.create_one_shot_schedule") as schedule,
    ):
        _fire(
            caplog,
            provider=provider,
            row=row,
            event={**_event(), "cloud_provider": "tencent"},
            context=LIVE_CONTEXT,
        )
    provider.revoke_role.assert_called_once()
    schedule.assert_not_called()


def test_a_stale_fenced_first_fire_never_defers_to_a_retry_that_exits_silently(caplog, monkeypatch):
    # The retry would hit the stale exit (200 "stale") with no delete and no page. A stale-fenced fire
    # follows the pre-existing stale path instead: the access is removed, the stale row write is skipped.
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    row = _failed()
    stale_event = {**_event(), "cloud_provider": row.cloud_provider, "schedule_name": "revoke-older-schedule"}
    result, provider, probe, schedule, _ = _run(
        caplog, row, sibling=replace(row, request_id="sib", status="processing"), event=stale_event
    )
    schedule.assert_not_called()
    provider.revoke_role.assert_called_once()
    assert result["statusCode"] == 200
    assert result != {"statusCode": 202, "body": "retry_scheduled"}
