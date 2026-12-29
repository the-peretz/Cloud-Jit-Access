"""A failed expiry leaves one durable grant.expire_failed audit row (LIFE-9), through the REAL emit."""

from unittest.mock import MagicMock, patch

import src.app_revoke as revoke_module
from src.core import audit
from tests.core._scheduled_revoke_support import EXPIRES_AT, REQUEST_ID, _fire, _provider, _row


def _audit_rows(put):
    return [c.args[0] for c in put.call_args_list if c.args[0]["action"] == "grant.expire_failed"]


def _args(**over):
    base = dict(
        request_id="ef-1",
        cloud_provider="aws",
        account_id="111111111111",
        role_name="ReadOnly",
        expires_at=EXPIRES_AT,
        trigger="scheduled_expiry",
        error_code="Boom",
        exception_class=None,
    )
    base.update(over)
    return base


def test_expire_failed_is_in_the_allowlist():
    assert "grant.expire_failed" in audit.ACTIONS


def test_exhausted_scheduled_expiry_writes_one_expire_failed_audit(caplog):
    put = MagicMock()
    with (
        patch("src.core.audit.put_audit_event", put),
        patch("src.app_revoke.mark_expiry_failed", return_value=True) as mark,
    ):
        _fire(
            caplog,
            provider=_provider({"success": False, "error_code": "Boom", "error": "secret prose"}),
            notify=MagicMock(return_value=True),
            audit=audit.emit,
        )
    rows = _audit_rows(put)
    assert len(rows) == 1
    row = rows[0]
    assert row["request_id"] == REQUEST_ID
    assert row["actor"] == audit.SYSTEM_ACTOR and row["actor_type"] == "system"
    assert row["provider"] == "aws"
    assert row["details"] == {
        "account_id": "900000000006",
        "role": "DevAdministratorAccess",
        "trigger": "scheduled_expiry",
        "error_code": "Boom",
        "exception_class": None,
    }
    assert "secret prose" not in str(row)
    assert mark.call_args.args == (REQUEST_ID,)
    assert mark.call_args.kwargs["expires_at"] == EXPIRES_AT


def test_a_second_failure_for_the_same_expiry_writes_no_second_audit(moto_access_requests_table):
    from src.services.dynamo import save_access_request

    save_access_request(_row())
    put = MagicMock()
    rid = _row().request_id
    with patch("src.core.audit.put_audit_event", put):
        for _ in range(2):
            revoke_module._record_expiry_failed(**_args(request_id=rid))
    assert len(_audit_rows(put)) == 1


def test_a_new_expires_at_audits_again(moto_access_requests_table):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb, save_access_request

    save_access_request(_row())
    rid = _row().request_id
    put = MagicMock()
    with patch("src.core.audit.put_audit_event", put):
        revoke_module._record_expiry_failed(**_args(request_id=rid))
        _get_dynamodb().Table(get_table_name("access_requests")).update_item(
            Key={"request_id": rid},
            UpdateExpression="SET expires_at = :e",
            ExpressionAttributeValues={":e": "2026-12-09T09:00:00+00:00"},
        )
        revoke_module._record_expiry_failed(**_args(request_id=rid, expires_at="2026-12-09T09:00:00+00:00"))
    assert len(_audit_rows(put)) == 2


def test_sweep_failure_audits_with_trigger_sweep_expiry(caplog):
    from src.core.grant_coverage import Coverage

    put = MagicMock()
    with (
        patch("src.core.audit.put_audit_event", put),
        patch("src.app_revoke.mark_expiry_failed", return_value=True),
        patch("src.app_revoke.classify_coverage", return_value=Coverage("uncovered", None)),
    ):
        _fire(
            caplog,
            origin="sweep",
            provider=_provider({"success": False, "error_code": "Boom"}),
            notify=MagicMock(return_value=True),
            audit=audit.emit,
        )
    rows = _audit_rows(put)
    assert len(rows) == 1
    assert rows[0]["details"]["trigger"] == "sweep_expiry"
    assert rows[0]["details"]["error_code"] == "Boom"


def test_mark_failure_still_audits_and_never_raises():
    put = MagicMock()
    with (
        patch("src.core.audit.put_audit_event", put),
        patch("src.app_revoke.mark_expiry_failed", side_effect=RuntimeError("x")),
    ):
        revoke_module._record_expiry_failed(**_args())
    assert len(_audit_rows(put)) == 1


def test_legacy_event_without_expires_at_audits_without_marking():
    put = MagicMock()
    with patch("src.core.audit.put_audit_event", put), patch("src.app_revoke.mark_expiry_failed") as mark:
        revoke_module._record_expiry_failed(**_args(expires_at=None))
    mark.assert_not_called()
    assert len(_audit_rows(put)) == 1


def test_a_lost_mark_race_emits_nothing():
    put = MagicMock()
    with patch("src.core.audit.put_audit_event", put), patch("src.app_revoke.mark_expiry_failed", return_value=False):
        revoke_module._record_expiry_failed(**_args())
    assert _audit_rows(put) == []


def test_emit_failure_never_raises():
    with (
        patch("src.core.audit.emit", side_effect=RuntimeError("x")),
        patch("src.app_revoke.mark_expiry_failed", return_value=True),
    ):
        revoke_module._record_expiry_failed(**_args())


def test_audit_details_carry_no_email():
    put = MagicMock()
    with patch("src.core.audit.put_audit_event", put), patch("src.app_revoke.mark_expiry_failed", return_value=True):
        revoke_module._record_expiry_failed(**_args())
    assert "@" not in str(_audit_rows(put)[0])
