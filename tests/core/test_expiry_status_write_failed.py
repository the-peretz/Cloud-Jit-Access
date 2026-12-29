"""The four expiry exits that return 500 without raising log ONE fixed, alarmed token (Task 7)."""

import ast
import inspect
from unittest.mock import MagicMock, patch

import pytest

import src.app_revoke as revoke_module
from tests.core._scheduled_revoke_support import ACCOUNT, EMAIL, REQUEST_ID, _assert_no_leak, _fire, _provider, _row

TOKEN = "cloud_access.revoke.expiry_status_write_failed"
UNCHANGED = {"statusCode": 500, "body": "status update failed"}
STAGES = ["post_revoke_read", "pending_mark", "pending_reread", "expire_write"]
OK_RESULT = {"success": True}


def _drive(caplog, stage, origin, **extra):
    boom = RuntimeError(f"boom {EMAIL}")
    pending = _row()
    pending.status = "grant_pending"
    kwargs = {"provider": _provider(OK_RESULT), "origin": origin, **extra}
    patches = []
    if stage == "post_revoke_read":
        kwargs["get_access_request_side_effect"] = [_row(), boom]
    elif stage == "pending_mark":
        kwargs["row"] = pending
        patches.append(patch("src.app_revoke.mark_grant_expiry_due", side_effect=boom))
    elif stage == "pending_reread":
        kwargs["get_access_request_side_effect"] = [pending, pending, boom]
        patches.append(patch("src.app_revoke.mark_grant_expiry_due", return_value=True))
    else:
        kwargs["expire_side_effect"] = boom
    for p in patches:
        p.start()
    try:
        return _fire(caplog, **kwargs)
    finally:
        for p in patches:
            p.stop()


@pytest.mark.parametrize("origin", ["schedule", "sweep"])
@pytest.mark.parametrize("stage", STAGES)
def test_each_status_write_exit_logs_the_token(caplog, stage, origin):
    result, _, _ = _drive(caplog, stage, origin)
    assert result == UNCHANGED
    lines = [r.getMessage() for r in caplog.records if TOKEN in r.getMessage()]
    assert len(lines) == 1, lines
    assert f"stage={stage}" in lines[0]
    assert "provider=aws" in lines[0] and f"account_id={ACCOUNT}" in lines[0]
    assert "exception_class=RuntimeError" in lines[0]
    assert "boom" not in lines[0]
    _assert_no_leak(lines[0])


def test_the_token_constant_is_the_alarmed_string():
    assert revoke_module.EXPIRY_STATUS_WRITE_FAILED_EVENT == TOKEN


def _is_status_500(node):
    if not (isinstance(node, ast.Return) and isinstance(node.value, ast.Dict)):
        return False
    d = {
        k.value: v.value
        for k, v in zip(node.value.keys, node.value.values)
        if isinstance(k, ast.Constant) and isinstance(v, ast.Constant)
    }
    return d.get("statusCode") == 500 and d.get("body") == "status update failed"


def _emits_token(stmt):
    """The previous statement calls the helper that owns the token emission (checked below)."""
    return any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_alert_expiry_status_write_failed"
        for n in ast.walk(stmt)
    )


def test_the_helper_emits_the_token():
    tree = ast.parse(inspect.getsource(revoke_module))
    fn = next(
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_alert_expiry_status_write_failed"
    )
    assert any(isinstance(n, ast.Name) and n.id == "EXPIRY_STATUS_WRITE_FAILED_EVENT" for n in ast.walk(fn))


def test_every_status_update_500_return_is_preceded_by_the_token_emission():
    """A future fifth silent exit fails here instead of staying un-alarmed."""
    tree = ast.parse(inspect.getsource(revoke_module))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "run_scheduled_expiry")
    found = 0
    for parent in ast.walk(fn):
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(parent, field, None)
            if not isinstance(stmts, list):
                continue
            for i, stmt in enumerate(stmts):
                if _is_status_500(stmt):
                    found += 1
                    assert i > 0 and _emits_token(stmts[i - 1]), f"line {stmt.lineno} returns 500 without the token"
    assert found == 4


def _ops_alerts(notify):
    return [
        c.kwargs["detail"]
        for c in notify.call_args_list
        if c.kwargs["reason"] == "scheduled_expiry_status_write_failed"
    ]


@pytest.mark.parametrize("origin", ["schedule", "sweep"])
@pytest.mark.parametrize("stage", STAGES)
def test_each_exit_sends_one_ops_alert_with_the_request_id(caplog, stage, origin):
    notify = MagicMock(return_value=True)
    with (
        patch("src.app_revoke.mark_expiry_status_alert", return_value=True) as mark,
        patch("src.core.audit.put_audit_event") as put,
        patch("src.app_revoke.mark_expiry_failed") as failed_mark,
    ):
        result, _, _ = _drive(caplog, stage, origin, notify=notify)
    assert result == UNCHANGED
    alerts = _ops_alerts(notify)
    assert len(alerts) == 1
    assert f"request={REQUEST_ID}" in alerts[0] and f"stage={stage}" in alerts[0]
    assert "provider=aws" in alerts[0] and f"account={ACCOUNT}" in alerts[0]
    assert EMAIL not in alerts[0] and "boom" not in alerts[0]
    assert mark.call_args.args == (REQUEST_ID,)
    failed_mark.assert_not_called()
    assert not [c for c in put.call_args_list if c.args[0]["action"] == "grant.expire_failed"]
    _assert_no_leak("\n".join(r.getMessage() for r in caplog.records if TOKEN in r.getMessage()))


@pytest.mark.parametrize("stage", STAGES)
def test_a_repeat_for_the_same_request_sends_no_second_alert(caplog, stage):
    notify = MagicMock(return_value=True)
    with patch("src.app_revoke.mark_expiry_status_alert", return_value=False):
        result, _, _ = _drive(caplog, stage, "schedule", notify=notify)
    assert result == UNCHANGED
    assert _ops_alerts(notify) == []
    assert any(TOKEN in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("stage", STAGES)
def test_an_alert_send_failure_keeps_the_same_500_and_the_token(caplog, stage):
    notify = MagicMock(side_effect=RuntimeError("slack down"))
    with patch("src.app_revoke.mark_expiry_status_alert", return_value=True):
        result, _, _ = _drive(caplog, stage, "schedule", notify=notify)
    assert result == UNCHANGED
    assert [r for r in caplog.records if TOKEN in r.getMessage()]


def test_the_status_alert_marker_fires_once_per_expiry(moto_access_requests_table):
    from src.services.dynamo import mark_expiry_status_alert, save_access_request

    row = _row()
    save_access_request(row)
    assert mark_expiry_status_alert(row.request_id, expires_at=row.expires_at, alerted_at="t") is True
    assert mark_expiry_status_alert(row.request_id, expires_at=row.expires_at, alerted_at="t") is False


def test_the_expiry_marks_are_stubbed_by_default():
    """Guard: without an opt-out the autouse stub is active, so no test reaches DynamoDB through these writes."""
    import src.services.dynamo as dynamo

    for module in (dynamo, revoke_module):
        for name in ("mark_expiry_failed", "mark_expiry_status_alert"):
            fn = getattr(module, name)
            assert isinstance(fn, MagicMock), f"{module.__name__}.{name} is the real function"
            assert fn("rid", expires_at="e", **{"failed_at" if "failed" in name else "alerted_at": "t"}) is True


@pytest.mark.real_expiry_marks
def test_the_opt_out_marker_restores_the_real_functions():
    import src.services.dynamo as dynamo

    assert not isinstance(dynamo.mark_expiry_failed, MagicMock)
    assert not isinstance(revoke_module.mark_expiry_status_alert, MagicMock)


@pytest.mark.parametrize("stage", STAGES)
def test_each_status_write_exit_posts_through_the_real_notifier(caplog, stage):
    """Only the Slack client and the config read are stubbed: an unregistered reason would raise in the notifier."""
    slack = MagicMock()
    result, _, _ = _drive(caplog, stage, "schedule", slack=slack)
    assert result == UNCHANGED
    posts = {call.kwargs["channel"]: call.kwargs["text"] for call in slack.chat_postMessage.call_args_list}
    assert set(posts) == {"C_OPS", "U_ADMIN"}
    assert REQUEST_ID not in posts["C_OPS"] and EMAIL not in posts["C_OPS"] and ACCOUNT not in posts["C_OPS"]
    assert f"request={REQUEST_ID}" in posts["U_ADMIN"] and f"stage={stage}" in posts["U_ADMIN"]
